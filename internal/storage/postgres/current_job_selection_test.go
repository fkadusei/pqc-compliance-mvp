package postgres

import (
	"context"
	"database/sql"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestCurrentJobSelectionShapeAndClosedErrors(t *testing.T) {
	valid := CurrentJobSelection{JobID: "job-1", AssetID: "asset-1", SourceCommit: strings.Repeat("a", 40),
		Policy: execution.PolicyRef{Name: "org.policy", Version: "1.0.0", Digest: "sha256:" + strings.Repeat("b", 64)}, RegistryDigest: "sha3-384:" + strings.Repeat("b", 96)}
	if !validCurrentJobSelection(valid) {
		t.Fatal("valid selection rejected")
	}
	for _, mutate := range []func(*CurrentJobSelection){
		func(s *CurrentJobSelection) { s.JobID = "../job" }, func(s *CurrentJobSelection) { s.AssetID = "PRIVATE KEY CANARY" },
		func(s *CurrentJobSelection) { s.SourceCommit = strings.Repeat("A", 40) }, func(s *CurrentJobSelection) { s.SourceCommit = "" },
		func(s *CurrentJobSelection) { s.Policy.Name = "other/path" }, func(s *CurrentJobSelection) { s.Policy.Version = strings.Repeat("v", 65) },
		func(s *CurrentJobSelection) { s.RegistryDigest = "sha256:" + strings.Repeat("b", 64) },
		func(s *CurrentJobSelection) { s.Policy.Digest = "sha3-384:" + strings.Repeat("B", 96) },
	} {
		s := valid
		mutate(&s)
		if validCurrentJobSelection(s) {
			t.Fatal("invalid selection admitted")
		}
	}
	var nilStore *Store
	for _, s := range []*Store{nilStore, {}} {
		if err := s.CheckCurrentManagedJobSelection(context.Background(), "org-1", webaccess.OpaqueValue{}, webaccess.OpaqueValue{}, valid); err != ErrCurrentJobSelectionUnavailable || strings.Contains(err.Error(), "CANARY") {
			t.Fatal("non-closed failure", err)
		}
	}
}

func TestCurrentManagedSelectionSessionRequiresProofAndFreshness(t *testing.T) {
	_, key, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, csrfKey, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	at := time.Date(2026, 10, 10, 0, 0, 0, 0, time.UTC)
	r := webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: key, CSRF: csrfKey, OrganizationID: "org-1", Subject: "admin-1",
		ProviderID: localmanaged.AdapterName, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1, State: webaccess.SessionActive,
		CustodyReference: webaccess.CustodyReference{Adapter: localmanaged.AdapterName, Value: "production-local-account:account-1", Version: 1},
		AuthenticatedAt:  at, IssuedAt: at, LastSeenAt: at, IdleExpiresAt: at.Add(time.Hour), AbsoluteExpiresAt: at.Add(2 * time.Hour), RevocationVersion: 1, Version: 1}
	if account, ok := currentManagedSelectionSession(r, csrf, at.Add(15*time.Minute)); !ok || account != "account-1" {
		t.Fatal("fresh boundary rejected")
	}
	if _, ok := currentManagedSelectionSession(r, csrf, at.Add(15*time.Minute+time.Second)); ok {
		t.Fatal("stale authentication admitted")
	}
	if _, ok := currentManagedSelectionSession(r, csrf, at.Add(15*time.Minute+time.Nanosecond)); ok {
		t.Fatal("freshness rounded into validity")
	}
	if _, ok := currentManagedSelectionSession(r, webaccess.OpaqueValue{}, at); ok {
		t.Fatal("missing CSRF admitted")
	}
	other, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	if _, ok := currentManagedSelectionSession(r, other, at); ok {
		t.Fatal("wrong CSRF admitted")
	}
	for _, mutate := range []func(*webaccess.SessionRecord){
		func(r *webaccess.SessionRecord) { r.SchemaVersion = "1.0.0" }, func(r *webaccess.SessionRecord) { r.State = webaccess.SessionExpired },
		func(r *webaccess.SessionRecord) { r.Roles = []webaccess.Role{webaccess.RoleSecurityAnalyst} }, func(r *webaccess.SessionRecord) { r.Roles = append(r.Roles, webaccess.RoleSecurityAnalyst) },
		func(r *webaccess.SessionRecord) { r.ProviderID = "oidc-provider" }, func(r *webaccess.SessionRecord) { r.CustodyReference.Adapter = "local-password-evaluation" },
		func(r *webaccess.SessionRecord) { r.CustodyReference.Value = "production-local-account:../account" }, func(r *webaccess.SessionRecord) { r.CustodyReference.Version = 0 },
		func(r *webaccess.SessionRecord) { r.Strength = webaccess.StrengthAAL2 }, func(r *webaccess.SessionRecord) { r.LastSeenAt = at.Add(time.Second) },
		func(r *webaccess.SessionRecord) { r.ProviderSession = &key }, func(r *webaccess.SessionRecord) { r.AuthenticatedAt = at.Add(time.Second) },
		func(r *webaccess.SessionRecord) { r.IdleExpiresAt = at },
	} {
		copy := r.DefensiveCopy()
		mutate(&copy)
		if _, ok := currentManagedSelectionSession(copy, csrf, at); ok {
			t.Fatal("invalid session admitted")
		}
	}
}

func TestCurrentJobSelectionMissingProofDoesNotUseDatabase(t *testing.T) {
	s := &Store{db: &sql.DB{}} // Uninitialized: touching it would panic.
	selection := CurrentJobSelection{JobID: "job-1", AssetID: "asset-1", SourceCommit: strings.Repeat("a", 40), Policy: execution.PolicyRef{Name: "org.policy", Version: "1", Digest: "sha256:" + strings.Repeat("a", 64)}, RegistryDigest: "sha3-384:" + strings.Repeat("b", 96)}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	for _, proof := range []struct{ session, csrf webaccess.OpaqueValue }{{webaccess.OpaqueValue{}, webaccess.OpaqueValue{}}, {session, webaccess.OpaqueValue{}}} {
		if err := s.CheckCurrentManagedJobSelection(context.Background(), "org-1", proof.session, proof.csrf, selection); err != ErrCurrentJobSelectionUnavailable {
			t.Fatal("missing proof", err)
		}
	}
}
