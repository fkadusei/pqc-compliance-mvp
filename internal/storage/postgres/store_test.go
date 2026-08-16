package postgres

import (
	"crypto/ed25519"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/discovery"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

func TestNewRequiresDatabase(t *testing.T) {
	if _, err := New(nil); err == nil {
		t.Fatal("nil database unexpectedly accepted")
	}
	if _, err := New(&sql.DB{}); err != nil {
		t.Fatal(err)
	}
}

func TestControlPlaneInputValidationFailsBeforeDatabaseAccess(t *testing.T) {
	store, err := New(&sql.DB{})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	policy := execution.CompatibilityPolicy{RunnerVersions: []string{"0.23.0"}}
	signers := execution.HybridSignatureKeyRefs("ml-key-001", "key-001")

	tests := []struct {
		name string
		run  func() error
		want string
	}{
		{"organization", func() error {
			return store.UpsertOrganization(t.Context(), Organization{ID: "bad id", Name: "Example"})
		}, "organization id"},
		{"organization name", func() error { return store.UpsertOrganization(t.Context(), Organization{ID: "org-001"}) }, "organization name"},
		{"asset owner", func() error {
			return store.UpsertAsset(t.Context(), "org-001", "user-001", execution.AssetContext{ID: "asset-001", Name: "Service", Type: "repository", Platform: "GitHub"})
		}, "owner"},
		{"manual attribute provenance", func() error {
			set := unitAttributeSet(now)
			set.Provenance.SourceID = "user-evil"
			_, err := store.RegisterAssetAttributeSet(t.Context(), "org-001", "user-001", set)
			return err
		}, "authenticated actor"},
		{"unknown relationship type", func() error {
			relationship := unitRelationship(now)
			relationship.TypeID = "runtime-invention"
			_, err := store.RegisterAssetRelationship(t.Context(), "org-001", "user-001", relationship)
			return err
		}, "unknown relationship type"},
		{"manual relationship provenance", func() error {
			relationship := unitRelationship(now)
			relationship.Provenance.SourceID = "user-evil"
			_, err := store.RegisterAssetRelationship(t.Context(), "org-001", "user-001", relationship)
			return err
		}, "authenticated actor"},
		{"relationship identity", func() error {
			_, err := store.GetAssetRelationship(t.Context(), "org-001", "BAD RELATIONSHIP", 1)
			return err
		}, "relationship identity"},
		{"organization policy issuer", func() error {
			profile := unitPolicyProfile(now)
			profile.Issuer.ID = "org-evil"
			_, err := store.RegisterPolicyProfile(t.Context(), "org-001", "user-001", profile)
			return err
		}, "issuer"},
		{"regional issuer impersonation", func() error {
			profile := unitPolicyProfile(now)
			profile.Issuer = policyprofile.Issuer{ID: "de-bsi", Name: "Claimed BSI", Type: policyprofile.AuthorityRegional}
			profile.Jurisdictions = []string{"DE"}
			_, err := store.RegisterPolicyProfile(t.Context(), "org-001", "user-001", profile)
			return err
		}, "organization profile"},
		{"policy profile identity", func() error {
			_, err := store.GetPolicyProfile(t.Context(), "org-001", "BAD PROFILE", "1.0.0")
			return err
		}, "profile id"},
		{"discovery tenant binding", func() error {
			observation := unitObservation(now)
			observation.OrganizationID = "org-evil"
			_, err := store.AcceptAssetObservation(t.Context(), "org-001", observation, now.Add(time.Minute))
			return err
		}, "authenticated organization"},
		{"lifecycle config bounds", func() error {
			config := unitLifecycleConfig()
			config.MissingAfterSeconds = config.StaleAfterSeconds
			_, err := store.RegisterDiscoveryLifecycleConfig(t.Context(), "org-001", "user-001", config)
			return err
		}, "invalid actor or config"},
		{"lifecycle reconciliation time", func() error {
			_, err := store.ReconcileNextDiscoveryLifecycle(t.Context(), "org-001", time.Time{})
			return err
		}, "non-zero UTC"},
		{"retirement closed reason", func() error {
			request := discovery.RetirementRequest{SchemaVersion: discovery.RetirementSchemaVersion, RequestID: "retire-001",
				AssetID: "payments", ReasonCode: "ARBITRARY", EffectiveAt: now}
			_, err := store.RetireDiscoveryAsset(t.Context(), "org-001", "user-001", request, now)
			return err
		}, "invalid actor, request, or time"},
		{"runner id", func() error {
			_, err := store.LeaseNextJob(t.Context(), "org-001", "bad runner", "0.23.0", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, time.Minute, policy)
			return err
		}, "runner id"},
		{"runner version", func() error {
			_, err := store.LeaseNextJob(t.Context(), "org-001", "runner-001", "9.9.9", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, time.Minute, policy)
			return err
		}, "not compatible"},
		{"lease duration", func() error {
			_, err := store.LeaseNextJob(t.Context(), "org-001", "runner-001", "0.23.0", execution.ExecutionManaged, execution.HybridSignatureProfile, signers[:], now, time.Second, policy)
			return err
		}, "lease duration"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			err := test.run()
			if err == nil || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("expected %q, got %v", test.want, err)
			}
			if !errors.Is(err, ErrInvalidInput) {
				t.Fatalf("validation error is not typed: %v", err)
			}
		})
	}
}

func unitObservation(now time.Time) discovery.Observation {
	return discovery.Observation{SchemaVersion: discovery.ObservationSchemaVersion, ObservationID: "event-001",
		OrganizationID: "org-001", AssetID: "payments",
		Source:     discovery.ObservationSource{Kind: "repository-webhook", IntegrationID: "github-001", DeliveryID: "delivery-001"},
		Target:     discovery.RepositoryTarget{Kind: "repository", RepositoryID: "github:example/payments", Ref: "refs/heads/main", CommitSHA: strings.Repeat("a", 40)},
		ObservedAt: now}
}

func unitLifecycleConfig() discovery.LifecycleConfig {
	return discovery.LifecycleConfig{SchemaVersion: discovery.LifecycleConfigSchemaVersion, AssetID: "payments", Version: 1,
		SourceKind: "repository-webhook", IntegrationID: "github-001", ScopeID: "payments-main",
		CadenceSeconds: 3600, StaleAfterSeconds: 7200, MissingAfterSeconds: 21600}
}

func unitAttributeSet(now time.Time) assetgraph.AttributeSet {
	return assetgraph.AttributeSet{
		SchemaVersion: assetgraph.SchemaVersion, AssetID: "payments", Version: 1,
		Attributes: map[string]any{"organization.business_criticality": "high"},
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: now, Confidence: "verified"},
		ValidFrom:  now,
	}
}

func unitRelationship(now time.Time) assetgraph.Relationship {
	return assetgraph.Relationship{
		SchemaVersion: assetgraph.SchemaVersion, ID: "payments-calls-identity", Version: 1,
		SourceAssetID: "payments", TargetAssetID: "identity", TypeID: "calls",
		Provenance: assetgraph.Provenance{Kind: "manual", SourceID: "user-001", ObservedAt: now, Confidence: "verified"},
		ValidFrom:  now,
	}
}

func unitPolicyProfile(now time.Time) policyprofile.Profile {
	expires := now.AddDate(1, 0, 0)
	return policyprofile.Profile{
		SchemaVersion: policyprofile.SchemaVersion, ID: "org-001.crypto", Version: "1.0.0",
		Name: "Organization policy", Description: "Unit-test policy profile.",
		Issuer: policyprofile.Issuer{ID: "org-001", Name: "Example", Type: policyprofile.AuthorityOrganization},
		Mode:   policyprofile.ModeEnforced, EffectiveAt: now, ExpiresAt: &expires,
		Source:        policyprofile.Source{Title: "Organization standard", URI: "urn:example:policy", PublishedAt: now},
		Compatibility: policyprofile.Compatibility{EngineVersions: []string{"0.24.0"}, JobSchemaVersions: []string{"1.0.0"}, ReportSchemaVersions: []string{"1.4.0"}},
		Rules: []policyprofile.Rule{{ID: "rsa-minimum", Title: "RSA minimum", Reference: "ORG-1",
			Selector:    policyprofile.Selector{CryptoRules: []string{"rsa"}},
			Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 3072}, Violation: model.ComplianceDisallowed}},
	}
}

func TestRunnerKeyValidation(t *testing.T) {
	now := time.Date(2026, 8, 10, 12, 0, 0, 0, time.UTC)
	valid := execution.RunnerVerificationKey{
		OrganizationID: "org-001",
		RunnerID:       "runner-001",
		KeyID:          "key-001",
		Algorithm:      execution.SignatureEd25519,
		PublicKey:      make(ed25519.PublicKey, ed25519.PublicKeySize),
		ValidFrom:      now,
		ValidUntil:     now.Add(time.Hour),
	}
	if err := validateRunnerKey(valid); err != nil {
		t.Fatal(err)
	}
	mlPublic, _, err := mldsa65.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	mlValid := valid
	mlValid.KeyID = "ml-key-001"
	mlValid.Algorithm = execution.SignatureMLDSA65
	mlValid.PublicKey = mlPublic.Bytes()
	if err := validateRunnerKey(mlValid); err != nil {
		t.Fatal(err)
	}
	invalid := valid
	invalid.PublicKey = invalid.PublicKey[:10]
	if err := validateRunnerKey(invalid); err == nil || !strings.Contains(err.Error(), "Ed25519") {
		t.Fatalf("invalid public key unexpectedly accepted: %v", err)
	}
	invalid = valid
	invalid.ValidUntil = invalid.ValidFrom
	if err := validateRunnerKey(invalid); err == nil || !strings.Contains(err.Error(), "validity") {
		t.Fatalf("invalid key chronology unexpectedly accepted: %v", err)
	}
	invalid = mlValid
	invalid.PublicKey = invalid.PublicKey[:100]
	if err := validateRunnerKey(invalid); err == nil || !strings.Contains(err.Error(), "ML-DSA-65") {
		t.Fatalf("invalid ML-DSA-65 public key unexpectedly accepted: %v", err)
	}
}

func TestHelperContracts(t *testing.T) {
	first, err := randomID("lease-")
	if err != nil {
		t.Fatal(err)
	}
	second, err := randomID("lease-")
	if err != nil {
		t.Fatal(err)
	}
	if len(first) != len("lease-")+32 || first == second {
		t.Fatalf("unexpected generated ids %q and %q", first, second)
	}
	if !isUTC(time.Date(2026, 1, 1, 0, 0, 0, 0, time.FixedZone("UTC-compatible", 0))) {
		t.Fatal("zero-offset UTC-compatible timestamp rejected")
	}
	if !errors.Is(ErrNoJobAvailable, ErrNoJobAvailable) || versionAllowed(nil, "0.23.0") || !versionAllowed([]string{" 0.23.0 "}, "0.23.0") {
		t.Fatal("helper contract failed")
	}
}

type testSQLStateError string

func (err testSQLStateError) Error() string    { return "database transaction failed" }
func (err testSQLStateError) SQLState() string { return string(err) }

func TestRetryableTransactionErrors(t *testing.T) {
	for _, state := range []string{"40001", "40P01"} {
		err := fmt.Errorf("wrapped: %w", testSQLStateError(state))
		if !isRetryableTransactionError(err) {
			t.Errorf("SQLSTATE %s should be retryable", state)
		}
	}
	if isRetryableTransactionError(testSQLStateError("23505")) || isRetryableTransactionError(errors.New("plain error")) {
		t.Fatal("non-transaction error was marked retryable")
	}
	if !hasSQLState(fmt.Errorf("wrapped: %w", testSQLStateError("23505")), "23505") || hasSQLState(testSQLStateError("23505"), "40001") || hasSQLState(errors.New("plain error"), "23505") {
		t.Fatal("SQLSTATE matching contract failed")
	}
	conflict := retryableDiscoveryConflict{cause: testSQLStateError("23505")}
	if !isRetryableTransactionError(conflict) || !hasSQLState(conflict, "40001") || !errors.Is(conflict, testSQLStateError("23505")) {
		t.Fatalf("discovery uniqueness race is not safely retryable: %v", conflict)
	}
}
