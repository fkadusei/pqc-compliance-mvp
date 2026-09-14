package webaccess

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"
)

func testTime() time.Time { return time.Date(2026, 8, 26, 22, 0, 0, 0, time.UTC) }

func testSessionDigest(t *testing.T) CorrelationDigest {
	t.Helper()
	_, digest, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x42}, opaqueBytes)), PurposeSession)
	if err != nil {
		t.Fatal(err)
	}
	return digest
}

func TestCorrelationValuesAreDomainSeparatedAndRedacted(t *testing.T) {
	material := append(bytes.Repeat([]byte{0x41}, opaqueBytes), bytes.Repeat([]byte{0x42}, opaqueBytes)...)
	reader := bytes.NewReader(material)
	session, sessionDigest, err := issueCorrelation(reader, PurposeSession)
	if err != nil {
		t.Fatal(err)
	}
	state, stateDigest, err := issueCorrelation(reader, PurposeOAuthState)
	if err != nil {
		t.Fatal(err)
	}
	if len(session.Reveal()) != 43 || session.Reveal() == state.Reveal() || !MatchCorrelation(session, sessionDigest) || !MatchCorrelation(state, stateDigest) {
		t.Fatal("issued correlations did not retain exact authority")
	}
	if MatchCorrelation(session, CorrelationDigest{ProfileVersion: sessionDigest.ProfileVersion, Purpose: PurposeOAuthState, Value: sessionDigest.Value}) ||
		MatchCorrelation(state, sessionDigest) {
		t.Fatal("correlation purpose substitution accepted")
	}
	encoded, err := json.Marshal(struct {
		Value OpaqueValue `json:"value"`
	}{Value: session})
	if err != nil || bytes.Contains(encoded, []byte(session.Reveal())) || strings.Contains(fmt.Sprintf("%v %#v", session, session), session.Reveal()) {
		t.Fatalf("opaque correlation leaked: json=%s format=%s", encoded, fmt.Sprintf("%v", session))
	}
}

func TestCorrelationIssuanceFailsClosed(t *testing.T) {
	if _, _, err := issueCorrelation(nil, PurposeSession); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("nil entropy error=%v", err)
	}
	if _, _, err := issueCorrelation(bytes.NewReader(nil), PurposeSession); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("short entropy error=%v", err)
	}
	if _, _, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{1}, opaqueBytes)), "tenant-selected"); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unknown purpose error=%v", err)
	}
	digest := testSessionDigest(t)
	digest.ProfileVersion = "legacy"
	if ValidateCorrelationDigest(digest) == nil {
		t.Fatal("unknown correlation profile accepted")
	}
}

func validSessionRecord(t *testing.T) (SessionRecord, SessionPolicy) {
	t.Helper()
	now := testTime()
	policy := SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}
	_, csrf, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x43}, opaqueBytes)), PurposeCSRF)
	if err != nil {
		t.Fatal(err)
	}
	return SessionRecord{SchemaVersion: SessionSchemaVersion, Key: testSessionDigest(t), CSRF: csrf, OrganizationID: "org-001", Subject: "user-001",
		ProviderID: "oidc-main", Roles: []Role{RoleSecurityAnalyst}, Strength: StrengthAAL2, State: SessionActive,
		CustodyReference: CustodyReference{Adapter: "vault-session-custody", Value: "vault://sessions/ref-001", Version: 1}, AuthenticatedAt: now, IssuedAt: now, LastSeenAt: now,
		IdleExpiresAt: now.Add(30 * time.Minute), AbsoluteExpiresAt: now.Add(8 * time.Hour), RevocationVersion: 1, Version: 1}, policy
}

func TestSessionUseFailsClosedOnExpiryRevocationOrClockSubstitution(t *testing.T) {
	record, policy := validSessionRecord(t)
	if err := ValidateSessionForUse(record, policy, record.IssuedAt.Add(time.Minute), record.RevocationVersion); err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		now     time.Time
		version uint64
	}{
		"idle expiry":        {record.IdleExpiresAt, record.RevocationVersion},
		"absolute expiry":    {record.AbsoluteExpiresAt, record.RevocationVersion},
		"before issue":       {record.IssuedAt.Add(-time.Second), record.RevocationVersion},
		"revocation version": {record.IssuedAt.Add(time.Minute), record.RevocationVersion + 1},
	} {
		t.Run(name, func(t *testing.T) {
			if !errors.Is(ValidateSessionForUse(record, policy, test.now, test.version), ErrUnauthenticated) {
				t.Fatal("unusable session accepted")
			}
		})
	}
	if ValidateRevocationReason("target-selected") == nil {
		t.Fatal("unknown revocation reason accepted")
	}
}

func TestRotationAndRevocationRequestsAreVersionedAndIdempotencyBound(t *testing.T) {
	current, policy := validSessionRecord(t)
	_, nextKey, err := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x55}, opaqueBytes)), PurposeSession)
	if err != nil {
		t.Fatal(err)
	}
	requestedAt := current.IssuedAt.Add(5 * time.Minute)
	next := current.DefensiveCopy()
	next.Key, next.Version, next.IssuedAt, next.LastSeenAt = nextKey, current.Version+1, requestedAt, requestedAt
	next.CustodyReference = CustodyReference{Adapter: "vault-session-custody", Value: "vault://sessions/ref-002", Version: 1}
	_, next.CSRF, _ = issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x56}, opaqueBytes)), PurposeCSRF)
	next.IdleExpiresAt, next.AbsoluteExpiresAt = requestedAt.Add(policy.IdleTTL), requestedAt.Add(policy.AbsoluteTTL)
	rotation := RotationRequest{RequestID: "rotate-session-001", ExpectedVersion: current.Version, RequestedAt: requestedAt, Next: next}
	if err := ValidateRotationRequest(current, rotation, policy); err != nil {
		t.Fatal(err)
	}
	badRotation := rotation
	badRotation.Next.Key = current.Key
	if ValidateRotationRequest(current, badRotation, policy) == nil {
		t.Fatal("same-key rotation accepted")
	}
	badRotation = rotation
	badRotation.Next.CustodyReference = current.CustodyReference
	if ValidateRotationRequest(current, badRotation, policy) == nil {
		t.Fatal("rotation reused custody authority")
	}
	badRotation = rotation
	badRotation.Next.Roles = []Role{RoleAuditor}
	if ValidateRotationRequest(current, badRotation, policy) == nil {
		t.Fatal("role-changing rotation without revocation-version advance accepted")
	}
	revocation := RevocationRequest{RequestID: "revoke-session-001", ExpectedVersion: current.Version, Reason: RevocationAdmin, RequestedAt: requestedAt}
	if err := ValidateRevocationRequest(current, revocation, policy); err != nil {
		t.Fatal(err)
	}
	revocation.ExpectedVersion++
	if ValidateRevocationRequest(current, revocation, policy) == nil {
		t.Fatal("stale revocation version accepted")
	}
}

func TestSessionRecordValidationAndDefensiveCopy(t *testing.T) {
	record, policy := validSessionRecord(t)
	if err := ValidateSessionRecord(record, policy); err != nil {
		t.Fatal(err)
	}
	copyRecord := record.DefensiveCopy()
	copyRecord.Roles[0] = RoleExecutiveViewer
	if record.Roles[0] != RoleSecurityAnalyst {
		t.Fatal("session record retained caller-owned role slice")
	}
	mutations := map[string]func(*SessionRecord){
		"schema":         func(v *SessionRecord) { v.SchemaVersion = "2.0.0" },
		"organization":   func(v *SessionRecord) { v.OrganizationID = "bad org" },
		"purpose":        func(v *SessionRecord) { v.Key.Purpose = PurposeCSRF },
		"roles":          func(v *SessionRecord) { v.Roles = []Role{RoleSecurityAnalyst, RoleAuditor} },
		"strength":       func(v *SessionRecord) { v.Strength = "provider-admin" },
		"idle":           func(v *SessionRecord) { v.IdleExpiresAt = v.LastSeenAt.Add(policy.IdleTTL + time.Second) },
		"absolute":       func(v *SessionRecord) { v.AbsoluteExpiresAt = v.IssuedAt.Add(policy.AbsoluteTTL + time.Second) },
		"chronology":     func(v *SessionRecord) { v.LastSeenAt = v.IssuedAt.Add(-time.Second) },
		"active revoked": func(v *SessionRecord) { now := testTime(); v.RevokedAt = &now },
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := record.DefensiveCopy()
			mutate(&candidate)
			if ValidateSessionRecord(candidate, policy) == nil {
				t.Fatal("invalid session accepted")
			}
		})
	}
	revoked := record.DefensiveCopy()
	revoked.State = SessionRevoked
	revokedAt := testTime().Add(time.Minute)
	revoked.RevokedAt, revoked.RevocationVersion = &revokedAt, 2
	if err := ValidateSessionRecord(revoked, policy); err != nil {
		t.Fatalf("valid revocation rejected: %v", err)
	}
}

func TestSensitiveTokenBundleIsClosedAndRedacted(t *testing.T) {
	access, err := NewSensitiveValue("access-token-canary")
	if err != nil {
		t.Fatal(err)
	}
	refresh, err := NewSensitiveValue("refresh-token-canary")
	if err != nil {
		t.Fatal(err)
	}
	bundle := TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", Scopes: []string{"openid", "profile"}, ExpiresAt: testTime().Add(time.Hour)}
	if err := ValidateTokenBundle(bundle); err != nil {
		t.Fatal(err)
	}
	encoded, err := json.Marshal(bundle)
	if err != nil || bytes.Contains(encoded, []byte("token-canary")) || strings.Contains(fmt.Sprintf("%v", bundle), "token-canary") {
		t.Fatalf("token bundle leaked: json=%s formatted=%v", encoded, bundle)
	}
	if _, err := NewSensitiveValue("token with spaces"); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("unsafe token error=%v", err)
	}
	providerSessionValue, _ := NewSensitiveValue("provider-session-canary")
	providerSession, err := CorrelateSensitive(providerSessionValue, PurposeProviderSession)
	if err != nil || providerSession.Purpose != PurposeProviderSession || ValidateCorrelationDigest(providerSession) != nil {
		t.Fatalf("provider session correlation=%+v error=%v", providerSession, err)
	}
	if _, err := CorrelateSensitive(providerSessionValue, PurposeSession); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("sensitive correlation crossed purpose: %v", err)
	}
	duplicate := bundle.DefensiveCopy()
	duplicate.Scopes = []string{"openid", "openid"}
	if ValidateTokenBundle(duplicate) == nil {
		t.Fatal("duplicate token scope accepted")
	}
}

type fakeCustody struct {
	descriptor AdapterDescriptor
	scope      SessionTokenCustodyScope
}

func (f *fakeCustody) Descriptor() AdapterDescriptor { return f.descriptor }
func (*fakeCustody) Store(context.Context, CustodyAuthority, TokenBundle) (CustodyReference, error) {
	return CustodyReference{}, ErrUnavailable
}
func (*fakeCustody) Validate(context.Context, CustodyAuthority, CustodyReference) error {
	return ErrUnavailable
}
func (*fakeCustody) Load(context.Context, CustodyAuthority, CustodyReference) (TokenBundle, error) {
	return TokenBundle{}, ErrUnavailable
}
func (*fakeCustody) Delete(context.Context, CustodyAuthority, CustodyReference) error {
	return ErrUnavailable
}
func (custody *fakeCustody) Scope() SessionTokenCustodyScope { return custody.scope }
func (*fakeCustody) Bind(context.Context, CustodyAuthority, CustodyReference, time.Time) error {
	return ErrUnavailable
}

func TestTokenCustodySelectionHasNoFallback(t *testing.T) {
	evaluation := &fakeCustody{descriptor: AdapterDescriptor{Name: "development-memory", Class: ClassEvaluation}}
	production := &fakeCustody{descriptor: AdapterDescriptor{Name: "vault-session-custody", Class: ClassProduction},
		scope: SessionTokenCustodyScope{SchemaVersion: SchemaVersion, OrganizationID: "org-001",
			AccessPlane: AuthenticationPlaneUser, BrowserOrigin: "https://users.example.test", ProviderID: "oidc-main"}}
	selected, err := SelectTokenCustody(production.descriptor.Name, ModeProduction, []TokenCustody{evaluation, production})
	if err != nil || selected != production {
		t.Fatalf("production custody selection=%v error=%v", selected, err)
	}
	if _, err := SelectTokenCustody(evaluation.descriptor.Name, ModeProduction, []TokenCustody{evaluation, production}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("production selected evaluation custody: %v", err)
	}
	if _, err := SelectTokenCustody("missing", ModeProduction, []TokenCustody{evaluation, production}); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("missing configured custody fell back: %v", err)
	}
	if _, err := SelectTokenCustody(production.descriptor.Name, ModeProduction, []TokenCustody{production, production}); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("duplicate custody error=%v", err)
	}
}
