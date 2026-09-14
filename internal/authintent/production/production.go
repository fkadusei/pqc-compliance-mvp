// Package production composes durable authentication-intent metadata with a
// separately approved confidential-material custody adapter. PostgreSQL and
// custody remain independent trust boundaries.
package production

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName                = "production-authentication-intents"
	MaximumPendingIntents      = 4096
	MaximumReconciliationBatch = 1000
)

type State string

const (
	StateAuthorized      State = "AUTHORIZED"
	StateReady           State = "READY"
	StateClaimed         State = "CLAIMED"
	StateCleanupRequired State = "CLEANUP_REQUIRED"
	StateClosed          State = "CLOSED"
)

type ClosureCode string

const (
	ClosureConsumed         ClosureCode = "CONSUMED"
	ClosureStoreFailed      ClosureCode = "STORE_FAILED"
	ClosureActivationFailed ClosureCode = "ACTIVATION_FAILED"
	ClosureTakeFailed       ClosureCode = "TAKE_FAILED"
	ClosureInvalidMaterial  ClosureCode = "INVALID_MATERIAL"
	ClosureExpired          ClosureCode = "EXPIRED"
)

type Record struct {
	Authority         webaccess.AuthenticationIntentMaterialAuthority
	Reference         webaccess.AuthenticationIntentCustodyReference
	State             State
	AuthorizedAt      time.Time
	ReadyAt           *time.Time
	ClaimedAt         *time.Time
	CleanupRequiredAt *time.Time
	ClosedAt          *time.Time
	ClosureCode       ClosureCode
}

func ValidateRecord(record Record) error {
	if webaccess.ValidateAuthenticationIntentMaterialAuthority(record.Authority) != nil ||
		webaccess.ValidateAuthenticationIntentCustodyReference(record.Reference) != nil ||
		!canonical(record.AuthorizedAt) || record.AuthorizedAt.Before(record.Authority.RequestedAt) ||
		record.AuthorizedAt.After(record.Authority.ExpiresAt) || !optionalChronology(record) {
		return webaccess.ErrInvalidContract
	}
	switch record.State {
	case StateAuthorized:
		if record.ReadyAt != nil || record.ClaimedAt != nil || record.CleanupRequiredAt != nil || record.ClosedAt != nil || record.ClosureCode != "" {
			return webaccess.ErrInvalidContract
		}
	case StateReady:
		if record.ReadyAt == nil || record.ClaimedAt != nil || record.CleanupRequiredAt != nil || record.ClosedAt != nil || record.ClosureCode != "" ||
			!record.ReadyAt.Before(record.Authority.ExpiresAt) {
			return webaccess.ErrInvalidContract
		}
	case StateClaimed:
		if record.ReadyAt == nil || record.ClaimedAt == nil || record.CleanupRequiredAt != nil || record.ClosedAt != nil || record.ClosureCode != "" ||
			!record.ClaimedAt.Before(record.Authority.ExpiresAt) {
			return webaccess.ErrInvalidContract
		}
	case StateCleanupRequired:
		if record.CleanupRequiredAt == nil || record.ClosedAt != nil || !cleanupCode(record.ClosureCode) {
			return webaccess.ErrInvalidContract
		}
	case StateClosed:
		if record.ClosedAt == nil || !validClosureCode(record.ClosureCode) ||
			(record.ClosureCode == ClosureConsumed && (record.ReadyAt == nil || record.ClaimedAt == nil || record.CleanupRequiredAt != nil)) ||
			(record.ClosureCode != ClosureConsumed && record.CleanupRequiredAt == nil) {
			return webaccess.ErrInvalidContract
		}
	default:
		return webaccess.ErrInvalidContract
	}
	return nil
}

func optionalChronology(record Record) bool {
	previous := record.AuthorizedAt
	for _, value := range []*time.Time{record.ReadyAt, record.ClaimedAt, record.CleanupRequiredAt, record.ClosedAt} {
		if value == nil {
			continue
		}
		if !canonical(*value) || value.Before(previous) {
			return false
		}
		previous = *value
	}
	return true
}

func validClosureCode(code ClosureCode) bool { return code == ClosureConsumed || cleanupCode(code) }
func cleanupCode(code ClosureCode) bool {
	return code == ClosureStoreFailed || code == ClosureActivationFailed || code == ClosureTakeFailed ||
		code == ClosureInvalidMaterial || code == ClosureExpired
}

func ValidateCleanupCode(code ClosureCode) error {
	if !cleanupCode(code) {
		return webaccess.ErrInvalidContract
	}
	return nil
}

type Ledger interface {
	Descriptor() webaccess.AdapterDescriptor
	Scope() webaccess.AuthenticationIntentScope
	Authorize(context.Context, Record) error
	MarkReady(context.Context, webaccess.CorrelationDigest, time.Time) (Record, error)
	Claim(context.Context, webaccess.CorrelationDigest, webaccess.CorrelationDigest, time.Time) (Record, error)
	RequireCleanup(context.Context, webaccess.CorrelationDigest, ClosureCode, time.Time) (Record, error)
	Close(context.Context, webaccess.CorrelationDigest, ClosureCode, time.Time) error
	Expired(context.Context, time.Time, int) ([]Record, error)
}

type Store struct {
	ledger            Ledger
	custody           webaccess.AuthenticationIntentMaterialCustody
	scope             webaccess.AuthenticationIntentScope
	ledgerDescriptor  webaccess.AdapterDescriptor
	custodyDescriptor webaccess.AdapterDescriptor
	now               func() time.Time
	operationTimeout  time.Duration
}

func New(ledger Ledger, custody webaccess.AuthenticationIntentMaterialCustody, now func() time.Time,
	cleanupTimeout time.Duration) (*Store, error) {
	if interfaceIsNil(ledger) || now == nil || cleanupTimeout < time.Second || cleanupTimeout > 30*time.Second ||
		webaccess.ValidateAuthenticationIntentMaterialCustody(custody) != nil {
		return nil, webaccess.ErrInvalidContract
	}
	ledgerDescriptor, custodyDescriptor, scope := ledger.Descriptor(), custody.Descriptor(), ledger.Scope()
	if webaccess.ValidateAdapterDescriptor(ledgerDescriptor) != nil || ledgerDescriptor.Class != webaccess.ClassProduction ||
		webaccess.ValidateAuthenticationIntentScope(scope) != nil || ledgerDescriptor.Name == custodyDescriptor.Name ||
		ledgerDescriptor.Name == AdapterName || custodyDescriptor.Name == AdapterName {
		return nil, webaccess.ErrInvalidContract
	}
	return &Store{ledger: ledger, custody: custody, scope: scope, ledgerDescriptor: ledgerDescriptor,
		custodyDescriptor: custodyDescriptor, now: now, operationTimeout: cleanupTimeout}, nil
}

func (*Store) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassProduction}
}
func (store *Store) Scope() webaccess.AuthenticationIntentScope { return store.scope }

func (store *Store) Put(ctx context.Context, intent webaccess.AuthenticationIntent) error {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() {
		return webaccess.ErrUnavailable
	}
	authority, err := webaccess.IntentMaterialAuthority(store.scope, intent)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	now := canonicalNow(store.now)
	if now.IsZero() || now.Before(intent.RequestedAt) || now.Sub(intent.RequestedAt) > 30*time.Second || !now.Before(intent.ExpiresAt) {
		return webaccess.ErrInvalidContract
	}
	material, err := webaccess.IntentMaterialFromIntent(intent)
	if err != nil {
		return webaccess.ErrInvalidContract
	}
	reference := webaccess.AuthenticationIntentCustodyReference{Adapter: store.custodyDescriptor.Name,
		Value: "auth-intent:" + authority.StateDigest.Value, Version: 1}
	record := Record{Authority: authority, Reference: reference, State: StateAuthorized, AuthorizedAt: now}
	if ValidateRecord(record) != nil {
		return webaccess.ErrInvalidContract
	}
	operationContext, cancel := context.WithTimeout(ctx, store.operationTimeout)
	defer cancel()
	if err := store.ledger.Authorize(operationContext, record); err != nil {
		return closedLedgerError(err)
	}
	if err := store.custody.Put(operationContext, authority, reference, material); err != nil {
		_ = store.cleanup(ctx, record, ClosureStoreFailed, now)
		return webaccess.ErrUnavailable
	}
	readyAt := later(now, canonicalNow(store.now))
	if readyAt.IsZero() || !readyAt.Before(intent.ExpiresAt) {
		_ = store.cleanup(ctx, record, ClosureActivationFailed, now)
		return webaccess.ErrUnavailable
	}
	if _, err := store.ledger.MarkReady(operationContext, authority.StateDigest, readyAt); err != nil {
		_ = store.cleanup(ctx, record, ClosureActivationFailed, readyAt)
		return webaccess.ErrUnavailable
	}
	return nil
}

func (store *Store) Consume(ctx context.Context, state, binding webaccess.OpaqueValue,
	now time.Time) (webaccess.AuthenticationIntent, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnavailable
	}
	now = now.UTC()
	if !canonical(now) {
		return webaccess.AuthenticationIntent{}, webaccess.ErrInvalidContract
	}
	stateDigest, stateErr := webaccess.DigestOpaque(state, webaccess.PurposeOAuthState)
	bindingDigest, bindingErr := webaccess.DigestOpaque(binding, webaccess.PurposeLoginBinding)
	if stateErr != nil || bindingErr != nil {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	operationContext, cancel := context.WithTimeout(ctx, store.operationTimeout)
	defer cancel()
	record, err := store.ledger.Claim(operationContext, stateDigest, bindingDigest, now)
	if err != nil {
		return webaccess.AuthenticationIntent{}, closedConsumeError(err)
	}
	material, err := store.custody.Take(operationContext, record.Authority, record.Reference)
	if err != nil {
		_ = store.cleanup(ctx, record, ClosureTakeFailed, now)
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	if webaccess.ValidateAuthenticationIntentMaterial(material, record.Authority) != nil {
		_ = store.cleanup(ctx, record, ClosureInvalidMaterial, now)
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	intent, err := webaccess.RestoreAuthenticationIntent(record.Authority, state, material)
	if err != nil {
		_ = store.cleanup(ctx, record, ClosureInvalidMaterial, now)
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnauthenticated
	}
	if err := store.ledger.Close(operationContext, stateDigest, ClosureConsumed, later(now, canonicalNow(store.now))); err != nil {
		return webaccess.AuthenticationIntent{}, webaccess.ErrUnavailable
	}
	return intent, nil
}

type ReconciliationResult struct {
	Inspected int
	Closed    int
	Pending   int
}

func (store *Store) ReconcileExpired(ctx context.Context, now time.Time, maximum int) (ReconciliationResult, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() || !canonical(now) || maximum < 1 || maximum > MaximumReconciliationBatch {
		return ReconciliationResult{}, webaccess.ErrInvalidContract
	}
	records, err := store.ledger.Expired(ctx, now, maximum)
	if err != nil {
		return ReconciliationResult{}, closedLedgerError(err)
	}
	result := ReconciliationResult{Inspected: len(records)}
	for _, record := range records {
		if ValidateRecord(record) != nil || record.Authority.Scope != store.scope {
			return result, webaccess.ErrUnavailable
		}
		if err := store.cleanup(ctx, record, ClosureExpired, now); err != nil {
			result.Pending++
			continue
		}
		result.Closed++
	}
	if result.Pending != 0 {
		return result, webaccess.ErrUnavailable
	}
	return result, nil
}

func (store *Store) cleanup(parent context.Context, record Record, code ClosureCode, now time.Time) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), store.operationTimeout)
	defer cancel()
	if record.State == StateCleanupRequired {
		code = record.ClosureCode
	}
	current, err := store.ledger.RequireCleanup(ctx, record.Authority.StateDigest, code, now)
	if err != nil {
		return webaccess.ErrUnavailable
	}
	if current.State == StateClosed && current.ClosureCode == code {
		return nil
	}
	if err := store.custody.Delete(ctx, current.Authority, current.Reference); err != nil && !errors.Is(err, webaccess.ErrNotFound) {
		return webaccess.ErrUnavailable
	}
	if err := store.ledger.Close(ctx, current.Authority.StateDigest, code, now); err != nil {
		return webaccess.ErrUnavailable
	}
	return nil
}

func closedLedgerError(err error) error {
	if errors.Is(err, webaccess.ErrInvalidContract) || errors.Is(err, webaccess.ErrConflict) || errors.Is(err, webaccess.ErrUnavailable) {
		return err
	}
	return webaccess.ErrUnavailable
}

func closedConsumeError(err error) error {
	if errors.Is(err, webaccess.ErrInvalidContract) {
		return webaccess.ErrInvalidContract
	}
	if errors.Is(err, webaccess.ErrUnauthenticated) || errors.Is(err, webaccess.ErrNotFound) || errors.Is(err, webaccess.ErrConflict) {
		return webaccess.ErrUnauthenticated
	}
	return webaccess.ErrUnavailable
}

func canonicalNow(now func() time.Time) time.Time {
	if now == nil {
		return time.Time{}
	}
	return now().UTC().Truncate(time.Microsecond)
}

func canonical(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}

func later(first, second time.Time) time.Time {
	if second.After(first) {
		return second
	}
	return first
}

func interfaceIsNil(value any) bool {
	if value == nil {
		return true
	}
	reflected := reflect.ValueOf(value)
	switch reflected.Kind() {
	case reflect.Chan, reflect.Func, reflect.Interface, reflect.Map, reflect.Pointer, reflect.Slice:
		return reflected.IsNil()
	default:
		return false
	}
}

func (store *Store) adaptersCurrent() bool {
	return store != nil && store.ledger.Scope() == store.scope && store.ledger.Descriptor() == store.ledgerDescriptor &&
		store.custody.Descriptor() == store.custodyDescriptor
}

var _ webaccess.ScopedAuthenticationIntentStore = (*Store)(nil)
