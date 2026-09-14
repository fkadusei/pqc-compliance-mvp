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
	scope      webaccess.SessionTokenCustodyScope
	descriptor webaccess.AdapterDescriptor
	records    map[string]Record
}

func newLedgerFixture(scope webaccess.SessionTokenCustodyScope) *ledgerFixture {
	return &ledgerFixture{scope: scope, records: map[string]Record{}}
}
func (ledger *ledgerFixture) Descriptor() webaccess.AdapterDescriptor {
	if ledger.descriptor.Name != "" {
		return ledger.descriptor
	}
	return webaccess.AdapterDescriptor{Name: "production-session-ledger-fixture", Class: webaccess.ClassProduction}
}
func (ledger *ledgerFixture) Scope() webaccess.SessionTokenCustodyScope { return ledger.scope }
func (ledger *ledgerFixture) Authorize(_ context.Context, record Record) error {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	key := record.Authority.Session.SessionKey.Value
	if ValidateRecord(record) != nil {
		return webaccess.ErrInvalidContract
	}
	if _, exists := ledger.records[key]; exists {
		return webaccess.ErrConflict
	}
	ledger.records[key] = cloneRecord(record)
	return nil
}
func (ledger *ledgerFixture) MarkReady(_ context.Context, key webaccess.CorrelationDigest, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[key.Value]
	if !exists || record.State != StateAuthorized || !at.Before(record.Authority.TokenExpiresAt) {
		return Record{}, webaccess.ErrConflict
	}
	record.State, record.ReadyAt = StateReady, timePointer(at)
	ledger.records[key.Value] = cloneRecord(record)
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) Bind(_ context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[authority.SessionKey.Value]
	if !exists || !recordAuthorityMatches(record, authority, reference) {
		return Record{}, webaccess.ErrForbidden
	}
	if record.State == StateBound {
		return cloneRecord(record), nil
	}
	if record.State != StateReady || !at.Before(record.Authority.TokenExpiresAt) {
		return Record{}, webaccess.ErrConflict
	}
	record.State, record.BoundAt = StateBound, timePointer(at)
	ledger.records[authority.SessionKey.Value] = cloneRecord(record)
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) LoadBound(_ context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[authority.SessionKey.Value]
	if !exists || !recordAuthorityMatches(record, authority, reference) || record.State != StateBound ||
		!at.Before(record.Authority.TokenExpiresAt) {
		return Record{}, webaccess.ErrUnauthenticated
	}
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) RequireCleanup(_ context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, code ClosureCode, at time.Time) (Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[authority.SessionKey.Value]
	if !exists || !recordAuthorityMatches(record, authority, reference) || validateClosureCode(code) != nil {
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
	ledger.records[authority.SessionKey.Value] = cloneRecord(record)
	return cloneRecord(record), nil
}
func (ledger *ledgerFixture) Close(_ context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference, code ClosureCode, at time.Time) error {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	record, exists := ledger.records[authority.SessionKey.Value]
	if exists && record.State == StateClosed && record.ClosureCode == code {
		return nil
	}
	if !exists || !recordAuthorityMatches(record, authority, reference) || record.State != StateCleanupRequired || record.ClosureCode != code {
		return webaccess.ErrConflict
	}
	record.State, record.ClosedAt = StateClosed, timePointer(at)
	ledger.records[authority.SessionKey.Value] = cloneRecord(record)
	return nil
}
func (ledger *ledgerFixture) ReconciliationCandidates(_ context.Context, now time.Time, maximum int) ([]Record, error) {
	ledger.mu.Lock()
	defer ledger.mu.Unlock()
	output := make([]Record, 0, maximum)
	for _, record := range ledger.records {
		candidate := record.State == StateCleanupRequired || !record.Authority.TokenExpiresAt.After(now) ||
			(record.State == StateAuthorized && !record.AuthorizedAt.Add(MaximumBindingDelay).After(now)) ||
			(record.State == StateReady && record.ReadyAt != nil && !record.ReadyAt.Add(MaximumBindingDelay).After(now))
		if record.State != StateClosed && candidate {
			output = append(output, cloneRecord(record))
			if len(output) == maximum {
				break
			}
		}
	}
	return output, nil
}

type materialFixture struct {
	mu            sync.Mutex
	descriptor    webaccess.AdapterDescriptor
	values        map[string]materialEntry
	deleteFailure bool
	loadChange    bool
	loadError     error
	validateError error
}

type materialEntry struct {
	authority webaccess.SessionTokenMaterialAuthority
	bundle    webaccess.TokenBundle
}

func newMaterialFixture() *materialFixture {
	return &materialFixture{values: map[string]materialEntry{}}
}
func (material *materialFixture) Descriptor() webaccess.AdapterDescriptor {
	if material.descriptor.Name != "" {
		return material.descriptor
	}
	return webaccess.AdapterDescriptor{Name: "production-session-material-fixture", Class: webaccess.ClassProduction}
}
func (material *materialFixture) Put(_ context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, bundle webaccess.TokenBundle) error {
	material.mu.Lock()
	defer material.mu.Unlock()
	if webaccess.ValidateTokenBundleForMaterialAuthority(bundle, authority) != nil || reference.Adapter != material.Descriptor().Name {
		return webaccess.ErrInvalidContract
	}
	if _, exists := material.values[reference.Value]; exists {
		return webaccess.ErrConflict
	}
	material.values[reference.Value] = materialEntry{authority: authority.DefensiveCopy(), bundle: bundle.DefensiveCopy()}
	return nil
}
func (material *materialFixture) Validate(_ context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) error {
	material.mu.Lock()
	defer material.mu.Unlock()
	if material.validateError != nil {
		return material.validateError
	}
	entry, exists := material.values[reference.Value]
	if !exists {
		return webaccess.ErrNotFound
	}
	if !materialAuthorityEqual(entry.authority, authority) || !at.Before(authority.TokenExpiresAt) {
		return webaccess.ErrForbidden
	}
	return nil
}
func (material *materialFixture) Load(_ context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference, at time.Time) (webaccess.TokenBundle, error) {
	material.mu.Lock()
	defer material.mu.Unlock()
	if material.loadError != nil {
		return webaccess.TokenBundle{}, material.loadError
	}
	entry, exists := material.values[reference.Value]
	if !exists || !materialAuthorityEqual(entry.authority, authority) || !at.Before(authority.TokenExpiresAt) {
		return webaccess.TokenBundle{}, webaccess.ErrForbidden
	}
	if material.loadChange {
		changed := entry.bundle.DefensiveCopy()
		changed.TokenType = "DPoP"
		return changed, nil
	}
	return entry.bundle.DefensiveCopy(), nil
}
func (material *materialFixture) Delete(_ context.Context, authority webaccess.SessionTokenMaterialAuthority,
	reference webaccess.SessionTokenMaterialReference) error {
	material.mu.Lock()
	defer material.mu.Unlock()
	if material.deleteFailure {
		return webaccess.ErrUnavailable
	}
	entry, exists := material.values[reference.Value]
	if !exists {
		return webaccess.ErrNotFound
	}
	if !materialAuthorityEqual(entry.authority, authority) {
		return webaccess.ErrForbidden
	}
	delete(material.values, reference.Value)
	return nil
}

func TestProductionSessionCustodyBindsLoadsAndRevokesAcrossReconstruction(t *testing.T) {
	now := time.Date(2026, 9, 14, 12, 0, 0, 0, time.UTC)
	current := now
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	store, err := New(ledger, material, func() time.Time { return current }, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	if selected, err := webaccess.SelectTokenCustody(AdapterName, webaccess.ModeProduction,
		[]webaccess.TokenCustody{store}); err != nil || selected != store {
		t.Fatalf("selected=%T error=%v", selected, err)
	}
	authority := sessionAuthority(t, "org-001", "oidc-main")
	bundle := tokenBundle(t, now.Add(time.Hour), "access-token-canary", "refresh-token-canary")
	reference, err := store.Store(t.Context(), authority, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Validate(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("unbound validation error=%v", err)
	}
	if err := store.Bind(t.Context(), authority, reference, now); err != nil {
		t.Fatal(err)
	}
	record := ledger.records[authority.SessionKey.Value]
	body, _ := json.Marshal(record)
	for _, secret := range []string{bundle.AccessToken.Reveal(), bundle.RefreshToken.Reveal()} {
		if strings.Contains(string(body), secret) {
			t.Fatal("session custody ledger serialized token material")
		}
	}
	current = now.Add(time.Minute)
	reconstructed, _ := New(ledger, material, func() time.Time { return current }, 2*time.Second)
	if err := reconstructed.Validate(t.Context(), authority, reference); err != nil {
		t.Fatal(err)
	}
	loaded, err := reconstructed.Load(t.Context(), authority, reference)
	if err != nil || loaded.AccessToken.Reveal() != bundle.AccessToken.Reveal() {
		t.Fatalf("loaded=%+v error=%v", loaded, err)
	}
	other := authority
	other.OrganizationID = "org-002"
	if err := reconstructed.Validate(t.Context(), other, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("cross-tenant validation error=%v", err)
	}
	if err := reconstructed.Delete(t.Context(), authority, reference); err != nil {
		t.Fatal(err)
	}
	if err := reconstructed.Validate(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("revoked validation error=%v", err)
	}
	if record := ledger.records[authority.SessionKey.Value]; record.State != StateClosed || record.ClosureCode != ClosureRevoked {
		t.Fatalf("closed record=%+v", record)
	}
}

func TestProductionSessionCustodyConcurrentBindAndExpiryCleanupAreIdempotent(t *testing.T) {
	now := time.Date(2026, 9, 14, 13, 0, 0, 0, time.UTC)
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	store, _ := New(ledger, material, func() time.Time { return now }, 2*time.Second)
	authority := sessionAuthority(t, "org-001", "oidc-main")
	bundle := tokenBundle(t, now.Add(time.Minute), "access-token-canary", "refresh-token-canary")
	reference, _ := store.Store(t.Context(), authority, bundle)
	var failures atomic.Int32
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if err := store.Bind(t.Context(), authority, reference, now); err != nil {
				failures.Add(1)
			}
		}()
	}
	wait.Wait()
	if failures.Load() != 0 {
		t.Fatalf("concurrent bind failures=%d", failures.Load())
	}
	for range 10 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := store.ReconcileExpired(t.Context(), bundle.ExpiresAt, 10); err != nil {
				failures.Add(1)
			}
		}()
	}
	wait.Wait()
	if failures.Load() != 0 {
		t.Fatalf("concurrent cleanup failures=%d", failures.Load())
	}
	if record := ledger.records[authority.SessionKey.Value]; record.State != StateClosed || record.ClosureCode != ClosureExpired {
		t.Fatalf("expired record=%+v", record)
	}
}

func TestProductionSessionCustodyReconcilesUnboundMaterialAfterFixedDelay(t *testing.T) {
	now := time.Date(2026, 9, 14, 13, 30, 0, 0, time.UTC)
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	store, _ := New(ledger, material, func() time.Time { return now }, 2*time.Second)
	authority := sessionAuthority(t, "org-001", "oidc-main")
	bundle := tokenBundle(t, now.Add(time.Hour), "access-token-canary", "refresh-token-canary")
	reference, err := store.Store(t.Context(), authority, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if result, err := store.ReconcileExpired(t.Context(), now.Add(MaximumBindingDelay-time.Microsecond), 10); err != nil || result.Inspected != 0 {
		t.Fatalf("early reconciliation=%+v error=%v", result, err)
	}
	result, err := store.ReconcileExpired(t.Context(), now.Add(MaximumBindingDelay), 10)
	if err != nil || result.Closed != 1 || result.Pending != 0 {
		t.Fatalf("abandoned reconciliation=%+v error=%v", result, err)
	}
	if record := ledger.records[authority.SessionKey.Value]; record.State != StateClosed || record.ClosureCode != ClosureBindingFailed {
		t.Fatalf("abandoned record=%+v", record)
	}
	if err := store.Validate(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("abandoned reference remained valid: %v", err)
	}
}

func TestProductionSessionCustodyMaterialSubstitutionAndCleanupOutageClose(t *testing.T) {
	now := time.Date(2026, 9, 14, 14, 0, 0, 0, time.UTC)
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	store, _ := New(ledger, material, func() time.Time { return now }, 2*time.Second)
	authority := sessionAuthority(t, "org-001", "oidc-main")
	bundle := tokenBundle(t, now.Add(time.Hour), "access-token-canary", "refresh-token-canary")
	reference, _ := store.Store(t.Context(), authority, bundle)
	if err := store.Bind(t.Context(), authority, reference, now); err != nil {
		t.Fatal(err)
	}
	material.loadChange = true
	if _, err := store.Load(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("substituted material error=%v", err)
	}
	if record := ledger.records[authority.SessionKey.Value]; record.State != StateClosed || record.ClosureCode != ClosureMaterialInvalid {
		t.Fatalf("invalid-material record=%+v", record)
	}

	secondAuthority := sessionAuthority(t, "org-001", "oidc-main")
	secondReference, _ := store.Store(t.Context(), secondAuthority, bundle)
	material.deleteFailure = true
	if err := store.Delete(t.Context(), secondAuthority, secondReference); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("cleanup outage error=%v", err)
	}
	if record := ledger.records[secondAuthority.SessionKey.Value]; record.State != StateCleanupRequired || record.ClosureCode != ClosureRevoked {
		t.Fatalf("cleanup-pending record=%+v", record)
	}
	material.deleteFailure = false
	result, err := store.ReconcileExpired(t.Context(), bundle.ExpiresAt, 10)
	if err != nil || result.Pending != 0 || result.Closed != 1 {
		t.Fatalf("reconciliation=%+v error=%v", result, err)
	}
}

func TestProductionSessionCustodyDependencyOutageFailsClosedWithoutMisclassifyingMaterial(t *testing.T) {
	now := time.Date(2026, 9, 14, 14, 30, 0, 0, time.UTC)
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	store, _ := New(ledger, material, func() time.Time { return now }, 2*time.Second)
	authority := sessionAuthority(t, "org-001", "oidc-main")
	bundle := tokenBundle(t, now.Add(time.Hour), "access-token-canary", "refresh-token-canary")
	reference, _ := store.Store(t.Context(), authority, bundle)
	if err := store.Bind(t.Context(), authority, reference, now); err != nil {
		t.Fatal(err)
	}
	material.validateError = webaccess.ErrUnavailable
	if err := store.Validate(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("validation outage error=%v", err)
	}
	material.validateError, material.loadError = nil, webaccess.ErrUnavailable
	if _, err := store.Load(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("load outage error=%v", err)
	}
	if record := ledger.records[authority.SessionKey.Value]; record.State != StateBound || record.ClosureCode != "" {
		t.Fatalf("outage was misclassified as material corruption: %+v", record)
	}
}

func TestProductionSessionCustodyRotatesSessionWithoutRestoringOldAuthority(t *testing.T) {
	now := time.Date(2026, 9, 14, 15, 0, 0, 0, time.UTC)
	currentTime := now
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	store, _ := New(ledger, material, func() time.Time { return currentTime }, 2*time.Second)
	sessions := newSessionStoreFixture()
	current, currentCookie := sessionRecord(t, now, webaccess.CustodyReference{})
	currentAuthority := webaccess.CustodyAuthority{OrganizationID: current.OrganizationID, SessionKey: current.Key, ProviderID: current.ProviderID}
	currentBundle := tokenBundle(t, now.Add(time.Hour), "old-access-token", "old-refresh-token")
	currentReference, _ := store.Store(t.Context(), currentAuthority, currentBundle)
	current.CustodyReference = currentReference
	if err := sessions.Create(t.Context(), webaccess.CreateRequest{RequestID: "create-current", Record: current}, sessionPolicy()); err != nil {
		t.Fatal(err)
	}
	if err := store.Bind(t.Context(), currentAuthority, currentReference, now); err != nil {
		t.Fatal(err)
	}
	next, _ := sessionRecord(t, now.Add(time.Minute), webaccess.CustodyReference{})
	next.Subject, next.ProviderID, next.OrganizationID = current.Subject, current.ProviderID, current.OrganizationID
	next.Roles, next.Strength, next.RevocationVersion, next.Version = append([]webaccess.Role(nil), current.Roles...), current.Strength, current.RevocationVersion, current.Version+1
	next.AuthenticatedAt = current.AuthenticatedAt
	currentTime = now.Add(time.Minute)
	request := webaccess.RotationRequest{RequestID: "rotate-session", ExpectedVersion: current.Version,
		RequestedAt: currentTime, Next: next}
	nextBundle := tokenBundle(t, currentTime.Add(time.Hour), "new-access-token", "new-refresh-token")
	result, err := store.Rotate(t.Context(), sessions, current, request, nextBundle, sessionPolicy())
	if err != nil || result.PreviousCleanupPending || result.Next.CustodyReference == currentReference {
		t.Fatalf("rotation=%+v error=%v", result, err)
	}
	nextAuthority := webaccess.CustodyAuthority{OrganizationID: result.Next.OrganizationID,
		SessionKey: result.Next.Key, ProviderID: result.Next.ProviderID}
	if err := store.Validate(t.Context(), nextAuthority, result.Next.CustodyReference); err != nil {
		t.Fatal(err)
	}
	if err := store.Validate(t.Context(), currentAuthority, currentReference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("old session custody remained valid: %v", err)
	}
	if currentCookie.Reveal() == "" {
		t.Fatal("session fixture lost opaque cookie")
	}
}

func TestProductionSessionCustodyRejectsUnsafeAndMutableAdapters(t *testing.T) {
	now := time.Date(2026, 9, 14, 16, 0, 0, 0, time.UTC)
	ledger, material := newLedgerFixture(sessionScope()), newMaterialFixture()
	var typedNilLedger *ledgerFixture
	if _, err := New(typedNilLedger, material, time.Now, time.Second); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("typed nil ledger error=%v", err)
	}
	var typedNilMaterial *materialFixture
	if _, err := New(ledger, typedNilMaterial, time.Now, time.Second); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("typed nil material error=%v", err)
	}
	evaluation := newMaterialFixture()
	evaluation.descriptor = webaccess.AdapterDescriptor{Name: "evaluation-session-material", Class: webaccess.ClassEvaluation}
	if _, err := New(ledger, evaluation, time.Now, time.Second); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("evaluation material error=%v", err)
	}
	store, _ := New(ledger, material, func() time.Time { return now }, time.Second)
	material.descriptor = webaccess.AdapterDescriptor{Name: "changed-session-material", Class: webaccess.ClassProduction}
	if _, err := store.Store(t.Context(), sessionAuthority(t, "org-001", "oidc-main"),
		tokenBundle(t, now.Add(time.Hour), "access-token", "refresh-token")); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("mutable material error=%v", err)
	}
}

type sessionStoreFixture struct {
	mu      sync.Mutex
	records map[string]webaccess.SessionRecord
}

func newSessionStoreFixture() *sessionStoreFixture {
	return &sessionStoreFixture{records: map[string]webaccess.SessionRecord{}}
}
func (store *sessionStoreFixture) Create(_ context.Context, request webaccess.CreateRequest, policy webaccess.SessionPolicy) error {
	if webaccess.ValidateCreateRequest(request, policy) != nil {
		return webaccess.ErrInvalidContract
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.records[request.Record.Key.Value] = request.Record.DefensiveCopy()
	return nil
}
func (store *sessionStoreFixture) Load(_ context.Context, organizationID string,
	key webaccess.CorrelationDigest) (webaccess.SessionRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[key.Value]
	if !exists || record.OrganizationID != organizationID {
		return webaccess.SessionRecord{}, webaccess.ErrNotFound
	}
	return record.DefensiveCopy(), nil
}
func (store *sessionStoreFixture) Rotate(_ context.Context, organizationID string, key webaccess.CorrelationDigest,
	request webaccess.RotationRequest, policy webaccess.SessionPolicy) error {
	store.mu.Lock()
	defer store.mu.Unlock()
	current, exists := store.records[key.Value]
	if !exists || current.OrganizationID != organizationID || webaccess.ValidateRotationRequest(current, request, policy) != nil {
		return webaccess.ErrConflict
	}
	current.State = webaccess.SessionRevoked
	store.records[key.Value] = current
	store.records[request.Next.Key.Value] = request.Next.DefensiveCopy()
	return nil
}
func (store *sessionStoreFixture) Revoke(_ context.Context, organizationID string, key webaccess.CorrelationDigest,
	request webaccess.RevocationRequest, policy webaccess.SessionPolicy) (webaccess.SessionRecord, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	record, exists := store.records[key.Value]
	if !exists || record.OrganizationID != organizationID || webaccess.ValidateRevocationRequest(record, request, policy) != nil {
		return webaccess.SessionRecord{}, webaccess.ErrConflict
	}
	record.State, record.Version, record.RevocationVersion = webaccess.SessionRevoked, record.Version+1, record.RevocationVersion+1
	record.RevokedAt = timePointer(request.RequestedAt)
	store.records[key.Value] = record
	return record.DefensiveCopy(), nil
}

func sessionScope() webaccess.SessionTokenCustodyScope {
	return webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
		AccessPlane: webaccess.AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}
}
func sessionAuthority(t *testing.T, organizationID, providerID string) webaccess.CustodyAuthority {
	t.Helper()
	_, digest, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	return webaccess.CustodyAuthority{OrganizationID: organizationID, SessionKey: digest, ProviderID: providerID}
}
func tokenBundle(t *testing.T, expiresAt time.Time, accessValue, refreshValue string) webaccess.TokenBundle {
	t.Helper()
	access, _ := webaccess.NewSensitiveValue(accessValue)
	refresh, _ := webaccess.NewSensitiveValue(refreshValue)
	return webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer",
		Scopes: []string{"openid", "profile"}, ExpiresAt: expiresAt}
}
func sessionRecord(t *testing.T, now time.Time, reference webaccess.CustodyReference) (webaccess.SessionRecord, webaccess.OpaqueValue) {
	t.Helper()
	cookie, key, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrf, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	record := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrf,
		OrganizationID: "org-001", Subject: "user-001", ProviderID: "oidc-main",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, Strength: webaccess.StrengthAAL2,
		State: webaccess.SessionActive, CustodyReference: reference, AuthenticatedAt: now, IssuedAt: now,
		LastSeenAt: now, IdleExpiresAt: now.Add(30 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour),
		RevocationVersion: 1, Version: 1}
	return record, cookie
}
func sessionPolicy() webaccess.SessionPolicy {
	return webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
}
func recordAuthorityMatches(record Record, authority webaccess.CustodyAuthority, reference webaccess.CustodyReference) bool {
	return record.Authority.Session == authority && record.Reference == reference
}
func materialAuthorityEqual(first, second webaccess.SessionTokenMaterialAuthority) bool {
	return first.Scope == second.Scope && first.Session == second.Session && first.TokenType == second.TokenType &&
		first.TokenExpiresAt.Equal(second.TokenExpiresAt) && strings.Join(first.Scopes, "\x00") == strings.Join(second.Scopes, "\x00")
}
func cloneRecord(record Record) Record {
	return record.DefensiveCopy()
}
func timePointer(value time.Time) *time.Time { return &value }

var _ Ledger = (*ledgerFixture)(nil)
var _ webaccess.SessionTokenMaterialCustody = (*materialFixture)(nil)
var _ webaccess.SessionStore = (*sessionStoreFixture)(nil)
