package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestManagedAcceptedReviewMissingProofDoesNotUseDatabase(t *testing.T) {
	s := &Store{db: &sql.DB{}}
	selection := CurrentJobSelection{JobID: "job-1", AssetID: "asset-1", SourceCommit: strings.Repeat("a", 40), Policy: execution.PolicyRef{Name: "org.policy", Version: "1", Digest: "sha256:" + strings.Repeat("a", 64)}, RegistryDigest: "sha3-384:" + strings.Repeat("b", 96)}
	compat := execution.CompatibilityPolicy{ResultSchemaVersions: []string{"1.0.0"}, ReportSchemaVersions: []string{"1.5.0"}, RunnerVersions: []string{"0.23.0"}}
	proof, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	for _, p := range []struct{ session, csrf webaccess.OpaqueValue }{{}, {session: proof}} {
		if err := s.CheckManagedAcceptedReview(context.Background(), "org-1", p.session, p.csrf, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
			t.Fatal("missing proof", err)
		}
	}
	compat.ReportSchemaVersions = append(compat.ReportSchemaVersions, "1.7.0")
	if err := s.CheckManagedAcceptedReview(context.Background(), "org-1", proof, proof, selection, compat); err != ErrManagedAcceptedReviewUnavailable {
		t.Fatal("dormant version admitted", err)
	}
	var nilStore *Store
	if err := nilStore.CheckManagedAcceptedReview(nil, "PRIVATE KEY CANARY", proof, proof, selection, compat); err != ErrManagedAcceptedReviewUnavailable || strings.Contains(err.Error(), "CANARY") {
		t.Fatal("non-closed failure", err)
	}
}
