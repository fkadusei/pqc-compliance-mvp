package webgovernance

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestStaticEvaluationResolverBindsAuthenticatedIdentityAndSession(t *testing.T) {
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 3}
	resolver, err := NewStaticEvaluationResolver(webaccess.ModeEvaluation, []Mapping{{ProviderID: "evaluation-oidc", Issuer: "https://id.example.test", ProviderSubject: "provider-user-001", Principal: principal}})
	if err != nil {
		t.Fatal(err)
	}
	subject, _ := webaccess.NewSensitiveValue("provider-user-001")
	identity := webaccess.ExternalIdentity{ProviderID: "evaluation-oidc", Protocol: webaccess.ProtocolOIDC, Issuer: "https://id.example.test",
		Subject: subject, AuthenticatedAt: time.Now().UTC().Truncate(time.Microsecond), Strength: webaccess.StrengthAAL2}
	resolved, err := resolver.Resolve(t.Context(), identity)
	if err != nil || !principalEqual(resolved, principal) {
		t.Fatalf("resolved=%+v error=%v", resolved, err)
	}
	resolved.Roles[0] = webaccess.RoleOrganizationAdministrator
	again, err := resolver.ResolveSession(t.Context(), "org-001", "user-001")
	if err != nil || again.Roles[0] != webaccess.RoleSecurityAnalyst {
		t.Fatalf("defensive session resolution=%+v error=%v", again, err)
	}
}

func TestStaticEvaluationResolverFailsClosed(t *testing.T) {
	principal := webaccess.GovernedPrincipal{OrganizationID: "org-001", Subject: "user-001", Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RevocationVersion: 1}
	mapping := Mapping{ProviderID: "evaluation-oidc", Issuer: "https://id.example.test", ProviderSubject: "provider-user-001", Principal: principal}
	if _, err := NewStaticEvaluationResolver(webaccess.ModeProduction, []Mapping{mapping}); !errors.Is(err, webaccess.ErrInvalidContract) {
		t.Fatalf("production selected static evaluation resolver: %v", err)
	}
	if _, err := NewStaticEvaluationResolver(webaccess.ModeEvaluation, []Mapping{mapping, mapping}); !errors.Is(err, webaccess.ErrConflict) {
		t.Fatalf("duplicate mapping error=%v", err)
	}
	resolver, _ := NewStaticEvaluationResolver(webaccess.ModeEvaluation, []Mapping{mapping})
	wrong, _ := webaccess.NewSensitiveValue("substituted")
	identity := webaccess.ExternalIdentity{ProviderID: "evaluation-oidc", Protocol: webaccess.ProtocolOIDC, Issuer: "https://id.example.test",
		Subject: wrong, AuthenticatedAt: time.Now().UTC().Truncate(time.Microsecond), Strength: webaccess.StrengthAAL2}
	if _, err := resolver.Resolve(t.Context(), identity); !errors.Is(err, webaccess.ErrForbidden) {
		t.Fatalf("substituted subject error=%v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := resolver.ResolveSession(cancelled, "org-001", "user-001"); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("cancelled context error=%v", err)
	}
}
