// Package production coordinates safe session-token lifecycle metadata with a
// separately approved confidential-material custody adapter.
package production

import (
	"context"
	"errors"
	"reflect"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName                = "production-session-token-custody"
	MaximumPendingRecords      = 4096
	MaximumReconciliationBatch = 1000
	MaximumBindingDelay        = 30 * time.Second
)

type State string

const (
	StateAuthorized      State = "AUTHORIZED"
	StateReady           State = "READY"
	StateBound           State = "BOUND"
	StateCleanupRequired State = "CLEANUP_REQUIRED"
	StateClosed          State = "CLOSED"
)

type ClosureCode string

const (
	ClosureStoreFailed      ClosureCode = "STORE_FAILED"
	ClosureActivationFailed ClosureCode = "ACTIVATION_FAILED"
	ClosureBindingFailed    ClosureCode = "BINDING_FAILED"
	ClosureMaterialInvalid  ClosureCode = "MATERIAL_INVALID"
	ClosureRevoked          ClosureCode = "REVOKED"
	ClosureRotated          ClosureCode = "ROTATED"
	ClosureExpired          ClosureCode = "EXPIRED"
)

type Record struct {
	Authority         webaccess.SessionTokenMaterialAuthority
	Reference         webaccess.CustodyReference
	MaterialReference webaccess.SessionTokenMaterialReference
	State             State
	AuthorizedAt      time.Time
	ReadyAt           *time.Time
	BoundAt           *time.Time
	CleanupRequiredAt *time.Time
	ClosedAt          *time.Time
	ClosureCode       ClosureCode
}

func (record Record) DefensiveCopy() Record {
	copyRecord := record
	copyRecord.Authority = record.Authority.DefensiveCopy()
	for source, target := range map[*time.Time]**time.Time{record.ReadyAt: &copyRecord.ReadyAt,
		record.BoundAt: &copyRecord.BoundAt, record.CleanupRequiredAt: &copyRecord.CleanupRequiredAt,
		record.ClosedAt: &copyRecord.ClosedAt} {
		if source != nil {
			value := *source
			*target = &value
		}
	}
	return copyRecord
}

func ValidateRecord(record Record) error {
	if webaccess.ValidateSessionTokenMaterialAuthority(record.Authority) != nil ||
		webaccess.ValidateCustodyReference(record.Reference) != nil || record.Reference.Adapter != AdapterName ||
		webaccess.ValidateSessionTokenMaterialReference(record.MaterialReference) != nil ||
		record.MaterialReference.Value != record.Reference.Value || record.MaterialReference.Version != record.Reference.Version ||
		!canonical(record.AuthorizedAt) || record.AuthorizedAt.After(record.Authority.TokenExpiresAt) ||
		record.Authority.TokenExpiresAt.Sub(record.AuthorizedAt) > webaccess.MaximumAbsoluteTTL || !optionalChronology(record) {
		return webaccess.ErrInvalidContract
	}
	switch record.State {
	case StateAuthorized:
		if record.ReadyAt != nil || record.BoundAt != nil || record.CleanupRequiredAt != nil || record.ClosedAt != nil || record.ClosureCode != "" {
			return webaccess.ErrInvalidContract
		}
	case StateReady:
		if record.ReadyAt == nil || record.BoundAt != nil || record.CleanupRequiredAt != nil || record.ClosedAt != nil || record.ClosureCode != "" ||
			!record.ReadyAt.Before(record.Authority.TokenExpiresAt) {
			return webaccess.ErrInvalidContract
		}
	case StateBound:
		if record.ReadyAt == nil || record.BoundAt == nil || record.CleanupRequiredAt != nil || record.ClosedAt != nil || record.ClosureCode != "" ||
			!record.BoundAt.Before(record.Authority.TokenExpiresAt) {
			return webaccess.ErrInvalidContract
		}
	case StateCleanupRequired:
		if record.CleanupRequiredAt == nil || record.ClosedAt != nil || validateClosureCode(record.ClosureCode) != nil {
			return webaccess.ErrInvalidContract
		}
	case StateClosed:
		if record.CleanupRequiredAt == nil || record.ClosedAt == nil || validateClosureCode(record.ClosureCode) != nil {
			return webaccess.ErrInvalidContract
		}
	default:
		return webaccess.ErrInvalidContract
	}
	return nil
}

func optionalChronology(record Record) bool {
	previous := record.AuthorizedAt
	for _, value := range []*time.Time{record.ReadyAt, record.BoundAt, record.CleanupRequiredAt, record.ClosedAt} {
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

func validateClosureCode(code ClosureCode) error {
	switch code {
	case ClosureStoreFailed, ClosureActivationFailed, ClosureBindingFailed, ClosureMaterialInvalid,
		ClosureRevoked, ClosureRotated, ClosureExpired:
		return nil
	default:
		return webaccess.ErrInvalidContract
	}
}

type Ledger interface {
	Descriptor() webaccess.AdapterDescriptor
	Scope() webaccess.SessionTokenCustodyScope
	Authorize(context.Context, Record) error
	MarkReady(context.Context, webaccess.CorrelationDigest, time.Time) (Record, error)
	Bind(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference, time.Time) (Record, error)
	LoadBound(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference, time.Time) (Record, error)
	RequireCleanup(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference, ClosureCode, time.Time) (Record, error)
	Close(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference, ClosureCode, time.Time) error
	ReconciliationCandidates(context.Context, time.Time, int) ([]Record, error)
}

type Store struct {
	ledger             Ledger
	material           webaccess.SessionTokenMaterialCustody
	scope              webaccess.SessionTokenCustodyScope
	ledgerDescriptor   webaccess.AdapterDescriptor
	materialDescriptor webaccess.AdapterDescriptor
	now                func() time.Time
	operationTimeout   time.Duration
}

func New(ledger Ledger, material webaccess.SessionTokenMaterialCustody, now func() time.Time,
	operationTimeout time.Duration) (*Store, error) {
	if interfaceIsNil(ledger) || now == nil || operationTimeout < time.Second || operationTimeout > 30*time.Second ||
		webaccess.ValidateSessionTokenMaterialCustody(material) != nil {
		return nil, webaccess.ErrInvalidContract
	}
	ledgerDescriptor, materialDescriptor, scope := ledger.Descriptor(), material.Descriptor(), ledger.Scope()
	if webaccess.ValidateAdapterDescriptor(ledgerDescriptor) != nil || ledgerDescriptor.Class != webaccess.ClassProduction ||
		webaccess.ValidateSessionTokenCustodyScope(scope) != nil || ledgerDescriptor.Name == materialDescriptor.Name ||
		ledgerDescriptor.Name == AdapterName || materialDescriptor.Name == AdapterName {
		return nil, webaccess.ErrInvalidContract
	}
	return &Store{ledger: ledger, material: material, scope: scope, ledgerDescriptor: ledgerDescriptor,
		materialDescriptor: materialDescriptor, now: now, operationTimeout: operationTimeout}, nil
}

func (*Store) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: AdapterName, Class: webaccess.ClassProduction}
}
func (store *Store) Scope() webaccess.SessionTokenCustodyScope { return store.scope }

func (store *Store) Store(ctx context.Context, authority webaccess.CustodyAuthority,
	bundle webaccess.TokenBundle) (webaccess.CustodyReference, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() {
		return webaccess.CustodyReference{}, webaccess.ErrUnavailable
	}
	materialAuthority, err := webaccess.NewSessionTokenMaterialAuthority(store.scope, authority, bundle)
	if err != nil {
		return webaccess.CustodyReference{}, webaccess.ErrInvalidContract
	}
	now := canonicalNow(store.now)
	if now.IsZero() || !bundle.ExpiresAt.After(now) || bundle.ExpiresAt.Sub(now) > webaccess.MaximumAbsoluteTTL {
		return webaccess.CustodyReference{}, webaccess.ErrInvalidContract
	}
	value := "session-token:" + authority.SessionKey.Value
	reference := webaccess.CustodyReference{Adapter: AdapterName, Value: value, Version: 1}
	materialReference := webaccess.SessionTokenMaterialReference{Adapter: store.materialDescriptor.Name, Value: value, Version: 1}
	record := Record{Authority: materialAuthority.DefensiveCopy(), Reference: reference, MaterialReference: materialReference,
		State: StateAuthorized, AuthorizedAt: now}
	if ValidateRecord(record) != nil {
		return webaccess.CustodyReference{}, webaccess.ErrInvalidContract
	}
	operationContext, cancel := context.WithTimeout(ctx, store.operationTimeout)
	defer cancel()
	if err := store.ledger.Authorize(operationContext, record.DefensiveCopy()); err != nil {
		return webaccess.CustodyReference{}, closedLedgerError(err)
	}
	if err := store.material.Put(operationContext, materialAuthority.DefensiveCopy(), materialReference, bundle.DefensiveCopy()); err != nil {
		_ = store.cleanup(ctx, record, ClosureStoreFailed, now)
		return webaccess.CustodyReference{}, webaccess.ErrUnavailable
	}
	readyAt := later(now, canonicalNow(store.now))
	if readyAt.IsZero() || !readyAt.Before(bundle.ExpiresAt) {
		_ = store.cleanup(ctx, record, ClosureActivationFailed, now)
		return webaccess.CustodyReference{}, webaccess.ErrUnavailable
	}
	if _, err := store.ledger.MarkReady(operationContext, authority.SessionKey, readyAt); err != nil {
		_ = store.cleanup(ctx, record, ClosureActivationFailed, readyAt)
		return webaccess.CustodyReference{}, webaccess.ErrUnavailable
	}
	return reference, nil
}

func (store *Store) Bind(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, at time.Time) error {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() || !canonical(at) {
		return webaccess.ErrInvalidContract
	}
	operationContext, cancel := context.WithTimeout(ctx, store.operationTimeout)
	defer cancel()
	_, err := store.ledger.Bind(operationContext, authority, reference, at)
	return closedLedgerError(err)
}

func (store *Store) Validate(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference) error {
	_, err := store.load(ctx, authority, reference, false)
	return err
}

func (store *Store) Load(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference) (webaccess.TokenBundle, error) {
	return store.load(ctx, authority, reference, true)
}

func (store *Store) load(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, includeMaterial bool) (webaccess.TokenBundle, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() ||
		webaccess.ValidateCustodyAuthority(authority) != nil || webaccess.ValidateCustodyReference(reference) != nil {
		return webaccess.TokenBundle{}, webaccess.ErrInvalidContract
	}
	now := canonicalNow(store.now)
	if now.IsZero() {
		return webaccess.TokenBundle{}, webaccess.ErrUnavailable
	}
	operationContext, cancel := context.WithTimeout(ctx, store.operationTimeout)
	defer cancel()
	record, err := store.ledger.LoadBound(operationContext, authority, reference, now)
	if err != nil {
		return webaccess.TokenBundle{}, closedUseError(err)
	}
	if includeMaterial {
		bundle, err := store.material.Load(operationContext, record.Authority.DefensiveCopy(), record.MaterialReference, now)
		if err != nil {
			if errors.Is(err, webaccess.ErrUnavailable) {
				return webaccess.TokenBundle{}, webaccess.ErrUnavailable
			}
			_ = store.cleanup(ctx, record, ClosureMaterialInvalid, now)
			return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
		}
		if webaccess.ValidateTokenBundleForMaterialAuthority(bundle, record.Authority) != nil {
			_ = store.cleanup(ctx, record, ClosureMaterialInvalid, now)
			return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
		}
		return bundle.DefensiveCopy(), nil
	}
	if err := store.material.Validate(operationContext, record.Authority.DefensiveCopy(), record.MaterialReference, now); err != nil {
		if errors.Is(err, webaccess.ErrUnavailable) {
			return webaccess.TokenBundle{}, webaccess.ErrUnavailable
		}
		_ = store.cleanup(ctx, record, ClosureMaterialInvalid, now)
		return webaccess.TokenBundle{}, webaccess.ErrUnauthenticated
	}
	return webaccess.TokenBundle{}, nil
}

func (store *Store) Delete(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference) error {
	return store.deleteWithCode(ctx, authority, reference, ClosureRevoked, canonicalNow(store.now))
}

func (store *Store) deleteWithCode(ctx context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, code ClosureCode, at time.Time) error {
	if store == nil || ctx == nil || !store.adaptersCurrent() || !canonical(at) || validateClosureCode(code) != nil {
		return webaccess.ErrInvalidContract
	}
	record := Record{Authority: webaccess.SessionTokenMaterialAuthority{Session: authority}, Reference: reference}
	return store.cleanup(ctx, record, code, at)
}

type ReconciliationResult struct {
	Inspected int
	Closed    int
	Pending   int
}

func (store *Store) ReconcileExpired(ctx context.Context, now time.Time, maximum int) (ReconciliationResult, error) {
	if store == nil || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() || !canonical(now) ||
		maximum < 1 || maximum > MaximumReconciliationBatch {
		return ReconciliationResult{}, webaccess.ErrInvalidContract
	}
	records, err := store.ledger.ReconciliationCandidates(ctx, now, maximum)
	if err != nil {
		return ReconciliationResult{}, closedLedgerError(err)
	}
	result := ReconciliationResult{Inspected: len(records)}
	for _, record := range records {
		if ValidateRecord(record) != nil || !sameScope(record.Authority.Scope, store.scope) {
			return result, webaccess.ErrUnavailable
		}
		code := ClosureExpired
		if record.State == StateCleanupRequired {
			code = record.ClosureCode
		} else if record.Authority.TokenExpiresAt.After(now) && record.State == StateAuthorized {
			code = ClosureActivationFailed
		} else if record.Authority.TokenExpiresAt.After(now) && record.State == StateReady {
			code = ClosureBindingFailed
		} else if record.Authority.TokenExpiresAt.After(now) && record.State == StateBound {
			code = ClosureRevoked
		}
		if err := store.cleanup(ctx, record, code, now); err != nil {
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

type RotationResult struct {
	Next                   webaccess.SessionRecord
	PreviousCleanupPending bool
}

// Rotate prepares new custody, atomically rotates session metadata, binds the
// new custody record, then retires the previous material. Partial failure never
// restores the old session; it may require reauthentication.
func (store *Store) Rotate(ctx context.Context, sessions webaccess.SessionStore, current webaccess.SessionRecord,
	request webaccess.RotationRequest, nextBundle webaccess.TokenBundle,
	policy webaccess.SessionPolicy) (RotationResult, error) {
	if store == nil || interfaceIsNil(sessions) || ctx == nil || ctx.Err() != nil || !store.adaptersCurrent() ||
		webaccess.ValidateSessionRecord(current, policy) != nil || request.Next.CustodyReference != (webaccess.CustodyReference{}) ||
		request.Next.OrganizationID != current.OrganizationID || request.Next.ProviderID != current.ProviderID ||
		webaccess.ValidateTokenBundle(nextBundle) != nil {
		return RotationResult{}, webaccess.ErrInvalidContract
	}
	nextAuthority := webaccess.CustodyAuthority{OrganizationID: request.Next.OrganizationID,
		SessionKey: request.Next.Key, ProviderID: request.Next.ProviderID}
	nextReference, err := store.Store(ctx, nextAuthority, nextBundle)
	if err != nil {
		return RotationResult{}, err
	}
	request.Next.CustodyReference = nextReference
	if webaccess.ValidateRotationRequest(current, request, policy) != nil || sessions.Rotate(ctx,
		current.OrganizationID, current.Key, request, policy) != nil {
		_ = store.Delete(context.WithoutCancel(ctx), nextAuthority, nextReference)
		return RotationResult{}, webaccess.ErrUnavailable
	}
	if err := store.Bind(ctx, nextAuthority, nextReference, request.RequestedAt); err != nil {
		cleanupContext := context.WithoutCancel(ctx)
		_, _ = sessions.Revoke(cleanupContext, request.Next.OrganizationID, request.Next.Key,
			webaccess.RevocationRequest{RequestID: "custody-bind-" + request.Next.Key.Value[:32],
				ExpectedVersion: request.Next.Version, Reason: webaccess.RevocationSecurity,
				RequestedAt: request.RequestedAt}, policy)
		_ = store.Delete(cleanupContext, nextAuthority, nextReference)
		return RotationResult{}, webaccess.ErrUnavailable
	}
	previousAuthority := webaccess.CustodyAuthority{OrganizationID: current.OrganizationID,
		SessionKey: current.Key, ProviderID: current.ProviderID}
	cleanupErr := store.deleteWithCode(context.WithoutCancel(ctx), previousAuthority,
		current.CustodyReference, ClosureRotated, request.RequestedAt)
	return RotationResult{Next: request.Next.DefensiveCopy(), PreviousCleanupPending: cleanupErr != nil}, nil
}

func (store *Store) cleanup(parent context.Context, partial Record, code ClosureCode, at time.Time) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(parent), store.operationTimeout)
	defer cancel()
	current, err := store.ledger.RequireCleanup(ctx, partial.Authority.Session, partial.Reference, code, at)
	if err != nil {
		return webaccess.ErrUnavailable
	}
	if current.State == StateClosed && current.ClosureCode == code {
		return nil
	}
	if err := store.material.Delete(ctx, current.Authority.DefensiveCopy(), current.MaterialReference); err != nil && !errors.Is(err, webaccess.ErrNotFound) {
		return webaccess.ErrUnavailable
	}
	if err := store.ledger.Close(ctx, current.Authority.Session, current.Reference, code, at); err != nil {
		return webaccess.ErrUnavailable
	}
	return nil
}

func (store *Store) adaptersCurrent() bool {
	return store != nil && sameScope(store.ledger.Scope(), store.scope) && store.ledger.Descriptor() == store.ledgerDescriptor &&
		store.material.Descriptor() == store.materialDescriptor
}

func sameScope(first, second webaccess.SessionTokenCustodyScope) bool { return first == second }

func closedLedgerError(err error) error {
	if err == nil || errors.Is(err, webaccess.ErrInvalidContract) || errors.Is(err, webaccess.ErrConflict) ||
		errors.Is(err, webaccess.ErrUnavailable) || errors.Is(err, webaccess.ErrNotFound) || errors.Is(err, webaccess.ErrForbidden) {
		return err
	}
	return webaccess.ErrUnavailable
}

func closedUseError(err error) error {
	if errors.Is(err, webaccess.ErrInvalidContract) {
		return webaccess.ErrInvalidContract
	}
	if errors.Is(err, webaccess.ErrNotFound) || errors.Is(err, webaccess.ErrConflict) || errors.Is(err, webaccess.ErrForbidden) ||
		errors.Is(err, webaccess.ErrUnauthenticated) {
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

var _ webaccess.BoundTokenCustody = (*Store)(nil)
