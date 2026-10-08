package postgres

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

func TestSourceContextJobCannotBeQueuedBeforeIssuanceGate(t *testing.T) {
	now := time.Date(2026, 10, 8, 12, 0, 0, 0, time.UTC)
	digest := "sha256:" + strings.Repeat("0", 64)
	job := execution.ScanJob{
		SchemaVersion: execution.SourceContextJobSchemaVersion, JobID: "job-source-context",
		OrganizationID: "org-001", RequestedAt: now, RequestedBy: "admin-001",
		Deadline: now.Add(15 * time.Minute), ExecutionMode: execution.ExecutionManaged,
		Asset: execution.AssetContext{ID: "repo-001", Name: "Repository", Type: "repository", Platform: "GitHub",
			Owner: execution.OwnerSnapshot{DirectoryID: "owner-001", Name: "Alex", Email: "alex@example.com"}},
		Target: execution.Target{Kind: "repository", Repository: &execution.RepositoryTarget{
			IntegrationID: "github-001", RepositoryID: "example/repo", Ref: "refs/heads/main",
			CommitSHA: strings.Repeat("a", 40)}},
		Ruleset:  execution.RulesetRef{Name: "default", Version: "1.0.0", Digest: digest},
		Policy:   execution.PolicyRef{Name: "policy", Version: "1.0.0", Digest: digest},
		Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly},
		SourceContextCapability: &execution.SourceContextCapability{ReportSchemaVersion: "1.7.0",
			SourceContextSchemaVersion: "1.0.0", ResultSchemaVersion: execution.PolicyResultSchemaVersion},
	}
	if err := execution.ValidateJob(job); err != nil {
		t.Fatalf("dormant job contract was invalid: %v", err)
	}
	var store Store // A request must be denied before any database access.
	if err := store.CreateJob(t.Context(), job); !errors.Is(err, ErrInvalidInput) {
		t.Fatalf("dormant job reached persistence or returned the wrong denial: %v", err)
	}
}
