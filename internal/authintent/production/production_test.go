package production

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type ledgerFixture struct {
	mu         sync.Mutex
	scope      webaccess.AuthenticationIntentScope
	descriptor webaccess.AdapterDescriptor
	records    map[string]Record
}

func newLedgerFixture(scope webaccess.AuthenticationIntentScope) *ledgerFixture {
	return &ledgerFixture{scope: scope, records: map[string]Record{}}
}

func (ledger *ledgerFixture) Descriptor() webaccess.AdapterDescriptor {
	if ledger.descriptor.Name != "" {
		return ledger.descriptor
	}
	return webaccess.AdapterDescriptor{Name: "production-intent-ledger-fixture", Class: webaccess.ClassProduction}
}
func (ledger *ledgerFixture) Scope() webaccess.AuthenticationIntentScope { return ledger.scope }
func (ledger *ledgerFixture) Authorize(_ context.Context, record Record) error {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	key := record.Authority.StateDigest.Value
	if ValidateRecord(record) != nil {
		return webaccess.ErrInvalidContract
	}
	if _, exists := ledger.records[key]; exists {
		return webaccess.ErrConflict
	}
	ledger.records[key] = cloneRecord(record)
	return nil
}
func (ledger *ledgerFixture) MarkReady(_ context.Context, digest webaccess.CorrelationDigest, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[digest.Value]
	if !exists || record.State != StateAuthorized || !at.Before(record.Authority.ExpiresAt) {
		return Record{}, webaccess.ErrConflict
	}
	record.State, record.ReadyAt = StateReady, timePointer(at)
	ledger.records[digest.Value] = cloneRecord(record)
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) Claim(_ context.Context, digest, binding webaccess.CorrelationDigest, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[digest.Value]
	if !exists || record.State != StateReady || record.Authority.LoginBinding != binding || at.Before(record.Authority.RequestedAt) || !at.Before(record.Authority.ExpiresAt) {
		return Record{}, webaccess.ErrUnauthenticated
	}
	record.State, record.ClaimedAt = StateClaimed, timePointer(at)
	ledger.records[digest.Value] = cloneRecord(record)
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) RequireCleanup(_ context.Context, digest webaccess.CorrelationDigest,
	code ClosureCode, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[digest.Value]
	if !exists || !cleanupCode(code) {
		return Record{}, webaccess.ErrConflict
	}
	if record.State == StateClosed {
		if record.ClosureCode == code {
			return cloneRecord(record), nil
		}
		return Record{}, webaccess.ErrConflict
	}
	if record.State == StateCleanupRequired {
		if record.ClosureCode != code {
			return Record{}, webaccess.ErrConflict
		}
		return cloneRecord(record), nil
	}
	record.State, record.CleanupRequiredAt, record.ClosureCode = StateCleanupRequired, timePointer(at), code
	ledger.records[digest.Value] = cloneRecord(record)
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) Close(_ context.Context, digest webaccess.CorrelationDigest, code ClosureCode, at time.Time) error {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[digest.Value]
	if exists && record.State == StateClosed && record.ClosureCode == code {
		return nil
	}
	if !exists || (code == ClosureConsumed && record.State != StateClaimed) ||
		(code != ClosureConsumed && (record.State != StateCleanupRequired || record.ClosureCode != code)) {
		return webaccess.ErrConflict
	}
	record.State, record.ClosedAt, record.ClosureCode = StateClosed, timePointer(at), code
	ledger.records[digest.Value] = cloneRecord(record)
	return nil
}
func (ledger *ledgerFixture) Expired(_ context.Context, now time.Time, maximum int) ([]Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	output := make([]Record, 0, maximum)
	for _, record := range ledger.records {
		if record.State != StateClosed && !record.Authority.ExpiresAt.After(now) {
			output = append(output, cloneRecord(record))
			if len(output) == maximum {
				break
			}
		}
	}
	return output, nil
}

type custodyFixture struct {
	mu            sync.Mutex
	values        map[string]webaccess.AuthenticationIntentMaterial
	putFailure    bool
	takeChange    bool
	deleteFailure bool
	descriptor    webaccess.AdapterDescriptor
}

func newCustodyFixture() *custodyFixture {
	return &custodyFixture{values: map[string]webaccess.AuthenticationIntentMaterial{}}
}

func (custody *custodyFixture) Descriptor() webaccess.AdapterDescriptor {
	if custody.descriptor.Name != "" {
		return custody.descriptor
	}
	return webaccess.AdapterDescriptor{Name: "production-intent-custody-fixture", Class: webaccess.ClassProduction}
}
func (custody *custodyFixture) Put(_ context.Context, authority webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference, material webaccess.AuthenticationIntentMaterial) error {
	custody.mu.Lock()
	defer custody.mu.Unlock()
	if custody.putFailure {
		return webaccess.ErrUnavailable
	}
	if webaccess.ValidateAuthenticationIntentMaterial(material, authority) != nil || reference.Adapter != custody.Descriptor().Name {
		return webaccess.ErrInvalidContract
	}
	if _, exists := custody.values[reference.Value]; exists {
		return webaccess.ErrConflict
	}
	custody.values[reference.Value] = material
	return nil
}
func (custody *custodyFixture) Take(_ context.Context, _ webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference) (webaccess.AuthenticationIntentMaterial, error) {
	custody.mu.Lock()
	defer custody.mu.Unlock()
	material, exists := custody.values[reference.Value]
	if !exists {
		return webaccess.AuthenticationIntentMaterial{}, webaccess.ErrNotFound
	}
	delete(custody.values, reference.Value)
	if custody.takeChange {
		return webaccess.AuthenticationIntentMaterial{}, nil
	}
	return material, nil
}
func (custody *custodyFixture) Delete(_ context.Context, _ webaccess.AuthenticationIntentMaterialAuthority,
	reference webaccess.AuthenticationIntentCustodyReference) error {
	custody.mu.Lock()
	defer custody.mu.Unlock()
	if custody.deleteFailure {
		return webaccess.ErrUnavailable
	}
	if _, exists := custody.values[reference.Value]; !exists {
		return webaccess.ErrNotFound
	}
	delete(custody.values, reference.Value)
	return nil
}

func TestProductionIntentStoreSurvivesReconstructionAndConsumesOnce(t *testing.T) {
	now := time.Date(2026, 9, 13, 20, 0, 0, 0, time.UTC)
	scope := intentScope()
	ledger, custody := newLedgerFixture(scope), newCustodyFixture()
	store, err := New(ledger, custody, func() time.Time { return now }, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := webaccess.SelectAuthenticationIntentStore(AdapterName, webaccess.ModeProduction,
		[]webaccess.AuthenticationIntentStore{store})
	if err != nil || selected != store || store.Scope() != scope {
		t.Fatalf("selected=%T scope=%+v error=%v", selected, store.Scope(), err)
	}
	intent, binding := productionIntent(t, now)
	if err := store.Put(t.Context(), intent); err != nil {
		t.Fatal(err)
	}
	record := ledger.records[intent.StateDigest.Value]
	body, _ := json.Marshal(record)
	for _, secret := range []string{intent.Nonce.Reveal(), intent.CodeVerifier.Reveal(), intent.State.Reveal(), binding.Reveal()} {
		if strings.Contains(string(body), secret) {
			t.Fatal("durable record serialized confidential intent material")
		}
	}
	reconstructed, err := New(ledger, custody, func() time.Time { return now.Add(time.Minute) }, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	wrongBinding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if _, err := reconstructed.Consume(t.Context(), intent.State, wrongBinding, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong binding error=%v", err)
	}
	consumed, err := reconstructed.Consume(t.Context(), intent.State, binding, now.Add(time.Minute))
	if err != nil || consumed.RequestID != intent.RequestID || consumed.Nonce.Reveal() != intent.Nonce.Reveal() ||
		consumed.CodeVerifier.Reveal() != intent.CodeVerifier.Reveal() {
		t.Fatalf("consumed=%+v error=%v", consumed, err)
	}
	if _, err := reconstructed.Consume(t.Context(), intent.State, binding, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("replay error=%v", err)
	}
	closed := ledger.records[intent.StateDigest.Value]
	if closed.State != StateClosed || closed.ClosureCode != ClosureConsumed || len(custody.values) != 0 {
		t.Fatalf("closed=%+v custody=%d", closed, len(custody.values))
	}
}

func TestProductionIntentStoreHasOneConcurrentClaimWinner(t *testing.T) {
	now := time.Date(2026, 9, 13, 21, 0, 0, 0, time.UTC)
	ledger, custody := newLedgerFixture(intentScope()), newCustodyFixture()
	store, _ := New(ledger, custody, func() time.Time { return now }, 2*time.Second)
	intent, binding := productionIntent(t, now)
	if err := store.Put(t.Context(), intent); err != nil {
		t.Fatal(err)
	}
	var winners atomic.Int32
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := store.Consume(t.Context(), intent.State, binding, now.Add(time.Minute)); err == nil {
				winners.Add(1)
			}
		}()
	}
	wait.Wait()
	if winners.Load() != 1 {
		t.Fatalf("concurrent winners=%d", winners.Load())
	}
}

func TestProductionIntentStoreClosesFailedAndExpiredCustody(t *testing.T) {
	now := time.Date(2026, 9, 13, 22, 0, 0, 0, time.UTC)
	scope := intentScope()
	ledger, custody := newLedgerFixture(scope), newCustodyFixture()
	current := now
	store, _ := New(ledger, custody, func() time.Time { return current }, 2*time.Second)
	failed, _ := productionIntent(t, now)
	custody.putFailure = true
	if err := store.Put(t.Context(), failed); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("failed put error=%v", err)
	}
	if record := ledger.records[failed.StateDigest.Value]; record.State != StateClosed || record.ClosureCode != ClosureStoreFailed {
		t.Fatalf("failed record=%+v", record)
	}
	custody.putFailure = false
	expiring, _ := productionIntent(t, now.Add(time.Second))
	expiring.RequestID = "login-expiring"
	current = now.Add(time.Second)
	if err := store.Put(t.Context(), expiring); err != nil {
		t.Fatal(err)
	}
	result, err := store.ReconcileExpired(t.Context(), expiring.ExpiresAt, 10)
	if err != nil || result.Inspected != 1 || result.Closed != 1 || result.Pending != 0 {
		t.Fatalf("reconcile=%+v error=%v", result, err)
	}
	if record := ledger.records[expiring.StateDigest.Value]; record.State != StateClosed || record.ClosureCode != ClosureExpired {
		t.Fatalf("expired record=%+v", record)
	}
}

func TestProductionIntentStoreReconcilesPreviouslyFailedCleanup(t *testing.T) {
	now := time.Date(2026, 9, 13, 22, 30, 0, 0, time.UTC)
	ledger, custody := newLedgerFixture(intentScope()), newCustodyFixture()
	store, _ := New(ledger, custody, func() time.Time { return now }, 2*time.Second)
	intent, _ := productionIntent(t, now)
	custody.putFailure, custody.deleteFailure = true, true
	if err := store.Put(t.Context(), intent); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("failed put error=%v", err)
	}
	if record := ledger.records[intent.StateDigest.Value]; record.State != StateCleanupRequired || record.ClosureCode != ClosureStoreFailed {
		t.Fatalf("cleanup-required record=%+v", record)
	}
	custody.putFailure, custody.deleteFailure = false, false
	result, err := store.ReconcileExpired(t.Context(), intent.ExpiresAt, 10)
	if err != nil || result.Closed != 1 || result.Pending != 0 {
		t.Fatalf("reconcile=%+v error=%v", result, err)
	}
	if record := ledger.records[intent.StateDigest.Value]; record.State != StateClosed || record.ClosureCode != ClosureStoreFailed {
		t.Fatalf("reconciled record=%+v", record)
	}
}

func TestProductionIntentStoreConcurrentReconciliationIsExactAndIdempotent(t *testing.T) {
	now := time.Date(2026, 9, 13, 22, 45, 0, 0, time.UTC)
	ledger, custody := newLedgerFixture(intentScope()), newCustodyFixture()
	store, _ := New(ledger, custody, func() time.Time { return now }, 2*time.Second)
	intent, _ := productionIntent(t, now)
	if err := store.Put(t.Context(), intent); err != nil {
		t.Fatal(err)
	}
	var failures atomic.Int32
	var wait sync.WaitGroup
	for range 10 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := store.ReconcileExpired(t.Context(), intent.ExpiresAt, 10); err != nil {
				failures.Add(1)
			}
		}()
	}
	wait.Wait()
	if failures.Load() != 0 {
		t.Fatalf("concurrent reconciliation failures=%d", failures.Load())
	}
	if record := ledger.records[intent.StateDigest.Value]; record.State != StateClosed || record.ClosureCode != ClosureExpired {
		t.Fatalf("concurrently reconciled record=%+v", record)
	}
}

func TestProductionIntentStoreRejectsChangedMaterialAndUnsafeComposition(t *testing.T) {
	now := time.Date(2026, 9, 13, 23, 0, 0, 0, time.UTC)
	scope := intentScope()
	ledger, custody := newLedgerFixture(scope), newCustodyFixture()
	store, _ := New(ledger, custody, func() time.Time { return now }, 2*time.Second)
	intent, binding := productionIntent(t, now)
	if err := store.Put(t.Context(), intent); err != nil {
		t.Fatal(err)
	}
	custody.takeChange = true
	if _, err := store.Consume(t.Context(), intent.State, binding, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("changed material error=%v", err)
	}
	if record := ledger.records[intent.StateDigest.Value]; record.State != StateClosed || record.ClosureCode != ClosureInvalidMaterial {
		t.Fatalf("changed material record=%+v", record)
	}
	var typedNilLedger *ledgerFixture
	if _, err := New(typedNilLedger, custody, time.Now, time.Second); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("typed nil ledger error=%v", err)
	}
	var typedNilCustody *custodyFixture
	if _, err := New(ledger, typedNilCustody, time.Now, time.Second); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("typed nil custody error=%v", err)
	}
	evaluation := newCustodyFixture()
	if _, err := New(ledger, &evaluationCustody{custodyFixture: evaluation}, time.Now, time.Second); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("evaluation custody error=%v", err)
	}
}

func TestProductionIntentStoreRejectsMutableAdapterAuthority(t *testing.T) {
	now := time.Date(2026, 9, 13, 23, 30, 0, 0, time.UTC)
	ledger, custody := newLedgerFixture(intentScope()), newCustodyFixture()
	store, err := New(ledger, custody, func() time.Time { return now }, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	custody.descriptor = webaccess.AdapterDescriptor{Name: "changed-production-custody", Class: webaccess.ClassProduction}
	intent, _ := productionIntent(t, now)
	if err := store.Put(t.Context(), intent); !errors.Is(err, webaccess.ErrUnavailable) || len(ledger.records) != 0 {
		t.Fatalf("mutable adapter error=%v records=%d", err, len(ledger.records))
	}
}

type evaluationCustody struct{ *custodyFixture }

func (*evaluationCustody) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: "evaluation-intent-custody", Class: webaccess.ClassEvaluation}
}

func intentScope() webaccess.AuthenticationIntentScope {
	return webaccess.AuthenticationIntentScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}
}

func productionIntent(t *testing.T, now time.Time) (webaccess.AuthenticationIntent, webaccess.OpaqueValue) {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: "oidc-main",
		RequestID: "login-001", CallbackID: "oidc-callback", ReturnRouteID: "portfolio", State: state,
		StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: bindingDigest,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, binding
}

func timePointer(value time.Time) *time.Time { return &value }
func cloneRecord(record Record) Record {
	copy := record
	for source, target := range map[*time.Time]**time.Time{record.ReadyAt: &copy.ReadyAt, record.ClaimedAt: &copy.ClaimedAt,
		record.CleanupRequiredAt: &copy.CleanupRequiredAt, record.ClosedAt: &copy.ClosedAt} {
		if source != nil {
			value := *source
			*target = &value
		}
	}
	return copy
}

var _ Ledger = (*ledgerFixture)(nil)
var _ webaccess.AuthenticationIntentMaterialCustody = (*custodyFixture)(nil)
