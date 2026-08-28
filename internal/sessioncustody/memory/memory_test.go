package memory

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestEvaluationCustodyBindsAuthorityBoundsCapacityAndDeletes(t *testing.T) {
	now := time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)
	store, err := New(1, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	_, session, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	authority := webaccess.CustodyAuthority{OrganizationID: "org-001", SessionKey: session, ProviderID: "oidc-main"}
	access, _ := webaccess.NewSensitiveValue("access-token-canary")
	refresh, _ := webaccess.NewSensitiveValue("refresh-token-canary")
	bundle := webaccess.TokenBundle{AccessToken: access, RefreshToken: refresh, TokenType: "Bearer", Scopes: []string{"openid"}, ExpiresAt: now.Add(time.Hour)}
	reference, err := store.Store(t.Context(), authority, bundle)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.Validate(t.Context(), authority, reference); err != nil {
		t.Fatalf("validate error=%v", err)
	}
	other := authority
	other.OrganizationID = "org-002"
	if err := store.Validate(t.Context(), other, reference); !errors.Is(err, webaccess.ErrForbidden) {
		t.Fatalf("cross-authority validate error=%v", err)
	}
	if _, err := store.Load(t.Context(), other, reference); !errors.Is(err, webaccess.ErrForbidden) {
		t.Fatalf("cross-authority load error=%v", err)
	}
	if _, err := store.Store(t.Context(), authority, bundle); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("capacity error=%v", err)
	}
	loaded, err := store.Load(t.Context(), authority, reference)
	if err != nil || loaded.AccessToken.Reveal() != access.Reveal() {
		t.Fatalf("load error=%v", err)
	}
	if err := store.Delete(context.Background(), authority, reference); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Load(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrNotFound) {
		t.Fatalf("deleted load error=%v", err)
	}
}

func TestEvaluationCustodyExpiresClosedAndProductionSelectionRejectsIt(t *testing.T) {
	now := time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)
	store, _ := New(2, func() time.Time { return now })
	_, session, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	authority := webaccess.CustodyAuthority{OrganizationID: "org-001", SessionKey: session, ProviderID: "oidc-main"}
	access, _ := webaccess.NewSensitiveValue("access-token-canary")
	reference, err := store.Store(t.Context(), authority, webaccess.TokenBundle{AccessToken: access, TokenType: "Bearer", ExpiresAt: now.Add(time.Minute)})
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(time.Minute)
	if err := store.Validate(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("expired validate error=%v", err)
	}
	if _, err := store.Load(t.Context(), authority, reference); !errors.Is(err, webaccess.ErrNotFound) {
		t.Fatalf("expired reference retained after validation: %v", err)
	}
	if _, err := webaccess.SelectTokenCustody(AdapterName, webaccess.ModeProduction, []webaccess.TokenCustody{store}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("production selected evaluation custody: %v", err)
	}
}
