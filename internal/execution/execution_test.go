package execution

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

const testDigest = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

func TestValidRepositoryJob(t *testing.T) {
	job := validJob()
	if err := ValidateJob(job); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJob(data)
	if err != nil {
		t.Fatal(err)
	}
	if parsed.Target.Repository.CommitSHA != job.Target.Repository.CommitSHA {
		t.Fatalf("commit changed: got %q", parsed.Target.Repository.CommitSHA)
	}
}

func TestExecutionModesUseTheSameContracts(t *testing.T) {
	for _, mode := range []ExecutionMode{ExecutionManaged, ExecutionConnector, ExecutionCI} {
		t.Run(string(mode), func(t *testing.T) {
			job := validJob()
			job.ExecutionMode = mode
			envelope := validResult()
			envelope.Runner.Mode = mode
			if err := ValidateResultForJob(job, envelope); err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestJobRejectsMutableOrCredentialBearingRepositoryTarget(t *testing.T) {
	data, err := json.Marshal(validJob())
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]any
	if err := json.Unmarshal(data, &raw); err != nil {
		t.Fatal(err)
	}
	target := raw["target"].(map[string]any)
	repository := target["repository"].(map[string]any)
	repository["clone_url"] = "https://token@example.test/organization/repository.git"
	repository["local_path"] = "/customer/source"
	data, err = json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJob(data); err == nil {
		t.Fatal("job with clone URL and local path unexpectedly passed")
	}
}

func TestJobSemanticValidation(t *testing.T) {
	t.Run("deadline", func(t *testing.T) {
		job := validJob()
		job.Deadline = job.RequestedAt
		if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "deadline") {
			t.Fatalf("expected deadline error, got %v", err)
		}
	})
	t.Run("commit", func(t *testing.T) {
		job := validJob()
		job.Target.Repository.CommitSHA = "main"
		if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "commit_sha") {
			t.Fatalf("expected commit error, got %v", err)
		}
	})
	t.Run("metadata evidence", func(t *testing.T) {
		job := validJob()
		job.Evidence.MaxSnippetBytes = 1
		if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "metadata-only") {
			t.Fatalf("expected evidence error, got %v", err)
		}
	})
	t.Run("bounded evidence", func(t *testing.T) {
		job := validJob()
		job.Evidence = EvidencePolicy{Mode: EvidenceBounded, MaxSnippetBytes: 161}
		if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "max_snippet_bytes") {
			t.Fatalf("expected evidence bound error, got %v", err)
		}
	})
	t.Run("asset target", func(t *testing.T) {
		job := validJob()
		job.Asset.Type = "tls-endpoint"
		if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "asset type") {
			t.Fatalf("expected asset/target error, got %v", err)
		}
	})
}

func TestValidTLSJob(t *testing.T) {
	job := validJob()
	job.Asset.Type = "tls-endpoint"
	job.Target = Target{Kind: "tls-endpoint", TLS: &TLSTarget{
		Endpoint: "example.com:443", ServerName: "example.com", AllowHosts: []string{"example.com"}, TimeoutSeconds: 5,
	}}
	if err := ValidateJob(job); err != nil {
		t.Fatal(err)
	}
	job.Target.TLS.AllowHosts = []string{"other.example"}
	if err := ValidateJob(job); err == nil || !strings.Contains(err.Error(), "allow_hosts") {
		t.Fatalf("expected TLS allowlist error, got %v", err)
	}
}

func TestJobStateTransitions(t *testing.T) {
	allowed := [][2]JobState{
		{JobQueued, JobRunning},
		{JobQueued, JobCancelled},
		{JobRunning, JobQueued},
		{JobRunning, JobCompleted},
		{JobRunning, JobPartial},
		{JobRunning, JobFailed},
		{JobRunning, JobCancelled},
	}
	for _, transition := range allowed {
		if !CanTransition(transition[0], transition[1]) {
			t.Errorf("expected %s -> %s", transition[0], transition[1])
		}
	}
	for _, terminal := range []JobState{JobCompleted, JobPartial, JobFailed, JobCancelled, JobDeadLettered} {
		if !terminal.Terminal() {
			t.Errorf("%s should be terminal", terminal)
		}
		if CanTransition(terminal, JobRunning) {
			t.Errorf("terminal state %s unexpectedly transitioned", terminal)
		}
	}
	if JobQueued.Terminal() || JobRunning.Terminal() || CanTransition(JobQueued, JobCompleted) {
		t.Fatal("invalid state-machine behavior")
	}
}

func TestValidResultEnvelope(t *testing.T) {
	envelope := validResult()
	if err := ValidateResult(envelope); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseResult(data); err != nil {
		t.Fatal(err)
	}
}

func TestResultEnvelopeBinding(t *testing.T) {
	t.Run("asset", func(t *testing.T) {
		envelope := validResult()
		envelope.AssetID = "another-asset"
		if err := ValidateResult(envelope); err == nil || !strings.Contains(err.Error(), "asset_id") {
			t.Fatalf("expected asset binding error, got %v", err)
		}
	})
	t.Run("runner version", func(t *testing.T) {
		envelope := validResult()
		envelope.Runner.Version = "9.9.9"
		if err := ValidateResult(envelope); err == nil || !strings.Contains(err.Error(), "runner version") {
			t.Fatalf("expected runner binding error, got %v", err)
		}
	})
	t.Run("chronology", func(t *testing.T) {
		envelope := validResult()
		envelope.CompletedAt = envelope.StartedAt.Add(-time.Second)
		if err := ValidateResult(envelope); err == nil || !strings.Contains(err.Error(), "completed_at") {
			t.Fatalf("expected chronology error, got %v", err)
		}
	})
	t.Run("metadata evidence", func(t *testing.T) {
		envelope := validResult()
		envelope.Report.Findings = []model.Finding{{
			ID: "finding-001", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "main.go", Line: 1}, Evidence: "rsa.GenerateKey(reader, 2048)",
		}}
		if err := ValidateResult(envelope); err == nil || !strings.Contains(err.Error(), "metadata-only") {
			t.Fatalf("expected metadata evidence error, got %v", err)
		}
	})
	t.Run("bounded evidence", func(t *testing.T) {
		envelope := validResult()
		envelope.Evidence = EvidencePolicy{Mode: EvidenceBounded, MaxSnippetBytes: 4}
		envelope.Report.Findings = []model.Finding{{
			ID: "finding-001", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", QuantumRisk: true, Status: model.Red, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "main.go", Line: 1}, Evidence: "12345",
		}}
		if err := ValidateResult(envelope); err == nil || !strings.Contains(err.Error(), "max_snippet_bytes") {
			t.Fatalf("expected bounded evidence error, got %v", err)
		}
	})
}

func TestResultIsBoundToAuthorizedJob(t *testing.T) {
	job := validJob()
	envelope := validResult()
	if err := ValidateResultForJob(job, envelope); err != nil {
		t.Fatal(err)
	}

	tests := []struct {
		name   string
		mutate func(*ScanResultEnvelope)
	}{
		{"organization", func(value *ScanResultEnvelope) { value.OrganizationID = "organization-002" }},
		{"mode", func(value *ScanResultEnvelope) { value.Runner.Mode = ExecutionConnector }},
		{"commit", func(value *ScanResultEnvelope) { value.Target.CommitSHA = "abcdef0123456789abcdef0123456789abcdef01" }},
		{"rules", func(value *ScanResultEnvelope) { value.Ruleset.Version = "2.0.0" }},
		{"owner", func(value *ScanResultEnvelope) { value.Report.Asset.Owner.Email = "other@example.com" }},
		{"target", func(value *ScanResultEnvelope) { value.Report.Target = "/tmp/another-checkout" }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			value := validResult()
			test.mutate(&value)
			if err := ValidateResultForJob(job, value); err == nil {
				t.Fatal("mismatched result unexpectedly passed")
			}
		})
	}
}

func TestDocumentedExecutionSchemasMatchEmbedded(t *testing.T) {
	tests := []struct {
		path     string
		embedded []byte
	}{
		{"../../docs/schema/scan-job.schema.json", jobSchemaBytes},
		{"../../docs/schema/scan-result-envelope.schema.json", resultSchemaBytes},
		{"../../docs/schema/scan-result-submission.schema.json", submissionSchemaBytes},
		{"../../docs/schema/scan-result-submission-hybrid.schema.json", hybridSubmissionSchemaBytes},
	}
	for _, test := range tests {
		documented, err := os.ReadFile(test.path)
		if err != nil {
			t.Fatal(err)
		}
		var got, want any
		if err := json.Unmarshal(documented, &got); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(test.embedded, &want); err != nil {
			t.Fatal(err)
		}
		if !reflect.DeepEqual(got, want) {
			t.Fatalf("documented schema %s differs from embedded schema", test.path)
		}
	}
}

func validJob() ScanJob {
	requested := time.Date(2026, time.August, 9, 12, 0, 0, 0, time.UTC)
	return ScanJob{
		SchemaVersion:  JobSchemaVersion,
		JobID:          "job-001",
		OrganizationID: "organization-001",
		RequestedAt:    requested,
		RequestedBy:    "user-001",
		Deadline:       requested.Add(15 * time.Minute),
		ExecutionMode:  ExecutionManaged,
		Asset: AssetContext{
			ID:       "payments-api",
			Name:     "Payments API",
			Type:     "repository",
			Platform: "Kubernetes",
			Owner: OwnerSnapshot{
				DirectoryID: "user-002",
				Name:        "Alex Morgan",
				Email:       "alex@example.com",
				Team:        "Payments",
			},
		},
		Target: Target{Kind: "repository", Repository: &RepositoryTarget{
			IntegrationID: "github-app-001",
			RepositoryID:  "example/payments-api",
			Ref:           "refs/heads/main",
			CommitSHA:     "0123456789abcdef0123456789abcdef01234567",
		}},
		Ruleset:  RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: testDigest},
		Policy:   PolicyRef{Name: "pqc-readiness", Version: "1.0.0", Digest: testDigest},
		Evidence: EvidencePolicy{Mode: EvidenceMetadataOnly, MaxSnippetBytes: 0},
	}
}

func validResult() ScanResultEnvelope {
	started := time.Date(2026, time.August, 9, 12, 1, 0, 0, time.UTC)
	completed := started.Add(time.Minute)
	report := model.Report{
		SchemaVersion: "1.4.0",
		ToolVersion:   "0.20.0",
		GeneratedAt:   completed,
		Target:        "example/payments-api@0123456789abcdef0123456789abcdef01234567",
		Asset: model.Asset{
			ID: "payments-api", Name: "Payments API", Type: "repository", Platform: "Kubernetes", LastScanned: completed,
			Owner: &model.Owner{Name: "Alex Morgan", Email: "alex@example.com", Team: "Payments"},
		},
		Status:   model.Gray,
		Summary:  map[model.Status]int{model.Gray: 0},
		Findings: []model.Finding{},
		CBOM:     []model.Component{},
		Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1},
	}
	return ScanResultEnvelope{
		SchemaVersion:  ResultSchemaVersion,
		JobID:          "job-001",
		OrganizationID: "organization-001",
		AssetID:        "payments-api",
		Outcome:        OutcomeCompleted,
		Runner:         RunnerIdentity{ID: "runner-001", Version: "0.20.0", Mode: ExecutionManaged},
		StartedAt:      started,
		CompletedAt:    completed,
		Target: TargetIdentity{
			Kind:         "repository",
			RepositoryID: "example/payments-api",
			CommitSHA:    "0123456789abcdef0123456789abcdef01234567",
		},
		Ruleset:  RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: testDigest},
		Policy:   PolicyRef{Name: "pqc-readiness", Version: "1.0.0", Digest: testDigest},
		Evidence: EvidencePolicy{Mode: EvidenceMetadataOnly, MaxSnippetBytes: 0},
		Report:   report,
	}
}
