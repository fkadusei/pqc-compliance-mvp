package dispatch

import (
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

const testSHA256 = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestConfigValidationAndDigest(t *testing.T) {
	config := validConfig()
	first, err := DigestConfig(config)
	if err != nil || !strings.HasPrefix(first, "sha3-384:") {
		t.Fatalf("digest=%q error=%v", first, err)
	}
	second, err := DigestConfig(config)
	if err != nil || second != first {
		t.Fatalf("digest is not deterministic: first=%q second=%q error=%v", first, second, err)
	}

	tests := []struct {
		name   string
		mutate func(*Config)
	}{
		{"schema", func(value *Config) { value.SchemaVersion = "2.0.0" }},
		{"version gap", func(value *Config) { value.Version = 0 }},
		{"integration", func(value *Config) { value.Repository.IntegrationID = "../../tenant" }},
		{"repository whitespace", func(value *Config) { value.Repository.RepositoryID = " example/repo" }},
		{"repository URL", func(value *Config) { value.Repository.RepositoryID = "https://example.com/repo" }},
		{"repository traversal", func(value *Config) { value.Repository.RepositoryID = "example/../repo" }},
		{"short ref", func(value *Config) { value.Repository.Ref = "main" }},
		{"ambiguous ref", func(value *Config) { value.Repository.Ref = "refs/heads/release..candidate" }},
		{"policy", func(value *Config) { value.Policy.ProfileID = "Other Org" }},
		{"weak rules digest", func(value *Config) { value.Ruleset.Digest = "sha1:" + strings.Repeat("0", 40) }},
		{"unlabelled digest", func(value *Config) { value.Ruleset.Digest = strings.Repeat("0", 64) }},
		{"evidence", func(value *Config) {
			value.Evidence = execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly, MaxSnippetBytes: 1}
		}},
		{"mode", func(value *Config) { value.ExecutionMode = "browser" }},
		{"deadline", func(value *Config) { value.DeadlineSeconds = 30 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			candidate := config
			test.mutate(&candidate)
			if err := ValidateConfig(candidate); err == nil {
				t.Fatal("invalid config was accepted")
			}
		})
	}
}

func TestRecoveryPolicyUsesBoundedDeterministicBackoff(t *testing.T) {
	policy := RecoveryPolicy{MaxAttempts: 5, BaseDelay: 5 * time.Second, MaxDelay: 12 * time.Second}
	for attempt, want := range map[int]time.Duration{1: 5 * time.Second, 2: 10 * time.Second, 3: 12 * time.Second, 4: 12 * time.Second} {
		got, err := RetryDelay(policy, attempt)
		if err != nil || got != want {
			t.Fatalf("attempt=%d delay=%s want=%s error=%v", attempt, got, want, err)
		}
	}
	if _, err := RetryDelay(policy, policy.MaxAttempts); err == nil {
		t.Fatal("final dead-letter attempt incorrectly received a retry delay")
	}
	if ValidateRecoveryPolicy(RecoveryPolicy{MaxAttempts: 0, BaseDelay: time.Second, MaxDelay: time.Second}) == nil {
		t.Fatal("invalid recovery policy was accepted")
	}
}

func TestDispatchIdentityIsBoundAndCryptoAgile(t *testing.T) {
	config := validConfig()
	identity := Identity{OrganizationID: "org-001", AssetID: config.AssetID,
		StateDigest: "sha3-384:" + strings.Repeat("a", 96),
		Target: execution.RepositoryTarget{IntegrationID: config.Repository.IntegrationID,
			RepositoryID: config.Repository.RepositoryID, Ref: config.Repository.Ref, CommitSHA: strings.Repeat("b", 40)},
		Policy:  execution.PolicyRef{Name: config.Policy.ProfileID, Version: config.Policy.ProfileVersion, Digest: testSHA256},
		Ruleset: config.Ruleset, Evidence: config.Evidence, ExecutionMode: config.ExecutionMode,
		EngineVersion: config.EngineVersion, ReportSchemaVersion: config.ReportSchemaVersion, DeadlineSeconds: config.DeadlineSeconds}
	first, err := DispatchKey(identity)
	if err != nil || !strings.HasPrefix(first, "sha3-384:") {
		t.Fatalf("dispatch key=%q error=%v", first, err)
	}
	jobID, err := JobID(first)
	if err != nil || !strings.HasPrefix(jobID, "discovery-") || len(jobID) != len("discovery-")+40 {
		t.Fatalf("job id=%q error=%v", jobID, err)
	}
	changed := identity
	changed.ExecutionMode = execution.ExecutionConnector
	second, err := DispatchKey(changed)
	if err != nil || second == first {
		t.Fatalf("execution authority was not bound: first=%q second=%q error=%v", first, second, err)
	}
	changed = identity
	changed.Target.CommitSHA = strings.Repeat("c", 40)
	third, err := DispatchKey(changed)
	if err != nil || third == first {
		t.Fatalf("target state was not bound: first=%q third=%q error=%v", first, third, err)
	}
	changed = identity
	changed.EngineVersion = "0.26.0"
	fourth, err := DispatchKey(changed)
	if err != nil || fourth == first {
		t.Fatalf("engine compatibility was not bound: first=%q fourth=%q error=%v", first, fourth, err)
	}
	changed = identity
	changed.DeadlineSeconds++
	fifth, err := DispatchKey(changed)
	if err != nil || fifth == first {
		t.Fatalf("deadline authority was not bound: first=%q fifth=%q error=%v", first, fifth, err)
	}
}

func validConfig() Config {
	return Config{SchemaVersion: ConfigSchemaVersion, AssetID: "payments-api", Version: 1, Enabled: true,
		Repository: RepositoryAuthority{IntegrationID: "github-app-001", RepositoryID: "example/payments-api", Ref: "refs/heads/main"},
		Policy:     PolicySelection{ProfileID: "org-001.crypto-baseline", ProfileVersion: "2026.1"},
		Ruleset:    execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: testSHA256},
		Evidence:   execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, ExecutionMode: execution.ExecutionManaged,
		EngineVersion: "0.25.0", ReportSchemaVersion: "1.4.0", DeadlineSeconds: 900}
}
