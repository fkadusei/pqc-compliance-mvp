package providermanagement

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

type managedSessionSourceFixture struct {
	descriptor webaccess.AdapterDescriptor
	calls      int
	err        error
}

func (source *managedSessionSourceFixture) Descriptor() webaccess.AdapterDescriptor {
	return source.descriptor
}
func (source *managedSessionSourceFixture) ValidateManagedSession(_ context.Context,
	_ webaccess.CustodyAuthority, _ webaccess.CustodyReference) error {
	source.calls++
	return source.err
}

type tokenCustodyFixture struct {
	descriptor webaccess.AdapterDescriptor
	scope      webaccess.SessionTokenCustodyScope
	calls      int
	err        error
	authority  webaccess.CustodyAuthority
	reference  webaccess.CustodyReference
}

func (source *tokenCustodyFixture) Descriptor() webaccess.AdapterDescriptor { return source.descriptor }
func (*tokenCustodyFixture) Store(context.Context, webaccess.CustodyAuthority, webaccess.TokenBundle) (webaccess.CustodyReference, error) {
	return webaccess.CustodyReference{}, webaccess.ErrUnavailable
}
func (source *tokenCustodyFixture) Validate(_ context.Context, authority webaccess.CustodyAuthority,
	reference webaccess.CustodyReference) error {
	source.calls++
	if source.err != nil {
		return source.err
	}
	if authority != source.authority || reference != source.reference {
		return webaccess.ErrForbidden
	}
	return nil
}
func (*tokenCustodyFixture) Load(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) (webaccess.TokenBundle, error) {
	return webaccess.TokenBundle{}, webaccess.ErrUnavailable
}
func (*tokenCustodyFixture) Delete(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error {
	return webaccess.ErrUnavailable
}

func (source *tokenCustodyFixture) Scope() webaccess.SessionTokenCustodyScope {
	if source.scope.OrganizationID != "" {
		return source.scope
	}
	return webaccess.SessionTokenCustodyScope{SchemaVersion: webaccess.SchemaVersion, OrganizationID: "org-001",
		AccessPlane: webaccess.AuthenticationPlaneAdministration, BrowserOrigin: "https://admin.example.test", ProviderID: "corporate-oidc"}
}
func (*tokenCustodyFixture) Bind(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference, time.Time) error {
	return webaccess.ErrUnavailable
}

func browserCustodyRecord(t *testing.T, providerID, adapter, reference string, at time.Time) webaccess.SessionRecord {
	t.Helper()
	_, session, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	_, csrf, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	return webaccess.SessionRecord{SchemaVersion: webaccess.SessionSchemaVersion, Key: session, CSRF: csrf,
		OrganizationID: "org-001", Subject: "administrator-subject", ProviderID: providerID,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, Strength: webaccess.StrengthAAL1,
		State: webaccess.SessionActive, CustodyReference: webaccess.CustodyReference{Adapter: adapter, Value: reference, Version: 1},
		AuthenticatedAt: at.Add(-time.Minute), IssuedAt: at.Add(-time.Minute), LastSeenAt: at.Add(-time.Minute),
		IdleExpiresAt: at.Add(time.Minute), AbsoluteExpiresAt: at.Add(time.Hour), RevocationVersion: 1, Version: 1}
}

func TestProductionBrowserSessionCustodyRoutesExactlyWithoutFallback(t *testing.T) {
	now := time.Date(2026, 9, 12, 20, 0, 0, 0, time.UTC)
	managed := &managedSessionSourceFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-managed-validator", Class: webaccess.ClassProduction}}
	external := &tokenCustodyFixture{descriptor: webaccess.AdapterDescriptor{Name: "production-vault-token-custody", Class: webaccess.ClassProduction}}
	custody, err := NewProductionBrowserSessionCustody(managed, []webaccess.TokenCustody{external})
	if err != nil || custody.Descriptor().Class != webaccess.ClassProduction {
		t.Fatalf("custody=%+v error=%v", custody, err)
	}
	localRecord := browserCustodyRecord(t, InstalledManagedLocalProviderID, InstalledManagedLocalProviderID,
		"production-local-account:account-001", now)
	if err := custody.ValidateBrowserSession(t.Context(), localRecord, now); err != nil || managed.calls != 1 || external.calls != 0 {
		t.Fatalf("managed route error=%v managed=%d external=%d", err, managed.calls, external.calls)
	}
	externalRecord := browserCustodyRecord(t, "corporate-oidc", external.descriptor.Name, "vault://session/reference-001", now)
	external.authority = webaccess.CustodyAuthority{OrganizationID: externalRecord.OrganizationID,
		SessionKey: externalRecord.Key, ProviderID: externalRecord.ProviderID}
	external.reference = externalRecord.CustodyReference
	if err := custody.ValidateBrowserSession(t.Context(), externalRecord, now); err != nil || external.calls != 1 || managed.calls != 1 {
		t.Fatalf("external route error=%v managed=%d external=%d", err, managed.calls, external.calls)
	}
	external.err = webaccess.ErrUnavailable
	if err := custody.ValidateBrowserSession(t.Context(), externalRecord, now); err == nil || managed.calls != 1 {
		t.Fatal("external custody failure fell back to managed-local")
	}
	external.err = nil
	external.scope = external.Scope()
	external.scope.OrganizationID = "org-002"
	if err := custody.ValidateBrowserSession(t.Context(), externalRecord, now); err == nil {
		t.Fatal("cross-tenant external custody scope accepted")
	}
	external.scope.OrganizationID = "org-001"

	missing, _ := NewProductionBrowserSessionCustody(managed, nil)
	if err := missing.ValidateBrowserSession(t.Context(), externalRecord, now); err == nil {
		t.Fatal("missing external custody fell back to managed-local")
	}
	substituted := externalRecord
	substituted.CustodyReference.Adapter = InstalledManagedLocalProviderID
	if err := custody.ValidateBrowserSession(t.Context(), substituted, now); err == nil {
		t.Fatal("external session used managed-local custody")
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if err := custody.ValidateBrowserSession(cancelled, localRecord, now); err == nil {
		t.Fatal("cancelled custody validation reached a source")
	}
}

func TestProductionBrowserSessionCustodyRejectsUnsafeComposition(t *testing.T) {
	production := func(name string) webaccess.AdapterDescriptor {
		return webaccess.AdapterDescriptor{Name: name, Class: webaccess.ClassProduction}
	}
	managed := &managedSessionSourceFixture{descriptor: production("production-managed-validator")}
	external := &tokenCustodyFixture{descriptor: production("production-external-custody")}
	if _, err := NewProductionBrowserSessionCustody(managed, []webaccess.TokenCustody{external}); err != nil {
		t.Fatal(err)
	}
	unsafe := []struct {
		name    string
		managed ManagedBrowserSessionSource
		tokens  []webaccess.TokenCustody
	}{
		{"missing managed", nil, nil},
		{"evaluation managed", &managedSessionSourceFixture{descriptor: webaccess.AdapterDescriptor{Name: "evaluation-managed", Class: webaccess.ClassEvaluation}}, nil},
		{"evaluation external", managed, []webaccess.TokenCustody{&tokenCustodyFixture{descriptor: webaccess.AdapterDescriptor{Name: "evaluation-token", Class: webaccess.ClassEvaluation}}}},
		{"duplicate external", managed, []webaccess.TokenCustody{external, external}},
		{"managed name external", managed, []webaccess.TokenCustody{&tokenCustodyFixture{descriptor: production(InstalledManagedLocalProviderID)}}},
	}
	for _, test := range unsafe {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewProductionBrowserSessionCustody(test.managed, test.tokens); err == nil {
				t.Fatal("unsafe custody composition accepted")
			}
		})
	}
	var typedNil *tokenCustodyFixture
	if _, err := NewProductionBrowserSessionCustody(managed, []webaccess.TokenCustody{typedNil}); err == nil {
		t.Fatal("typed-nil external custody accepted")
	}
	var typedNilManaged *managedSessionSourceFixture
	if _, err := NewProductionBrowserSessionCustody(typedNilManaged, nil); err == nil {
		t.Fatal("typed-nil managed custody accepted")
	}
}

func TestExternalAdministratorGrantRequestIsExactAndClosed(t *testing.T) {
	now := time.Date(2026, 9, 12, 20, 0, 0, 0, time.UTC)
	valid := ExternalAdministratorGrantRequest{SchemaVersion: SchemaVersion, OrganizationID: "org-001",
		ProviderID: "corporate-oidc", ProviderVersion: 2, ConfigurationDigest: "sha3-384:" + strings.Repeat("a", 96),
		Plane: identityprofile.PlaneAdministration, IdentityProfile: identityprofile.IdentityOIDC,
		Subject: "immutable-subject", GroupID: "stable-group-object-001",
		RequestedAt: now}
	if ValidateExternalAdministratorGrantRequest(valid) != nil {
		t.Fatal("valid external grant request rejected")
	}
	for name, mutate := range map[string]func(*ExternalAdministratorGrantRequest){
		"tenant":   func(value *ExternalAdministratorGrantRequest) { value.OrganizationID = "" },
		"provider": func(value *ExternalAdministratorGrantRequest) { value.ProviderID = InstalledManagedLocalProviderID },
		"version":  func(value *ExternalAdministratorGrantRequest) { value.ProviderVersion = 0 },
		"digest": func(value *ExternalAdministratorGrantRequest) {
			value.ConfigurationDigest = "sha256:" + strings.Repeat("a", 64)
		},
		"profile": func(value *ExternalAdministratorGrantRequest) {
			value.IdentityProfile = identityprofile.IdentityLocalManaged
		},
		"plane":   func(value *ExternalAdministratorGrantRequest) { value.Plane = identityprofile.PlaneUser },
		"subject": func(value *ExternalAdministratorGrantRequest) { value.Subject = " mutable-subject" },
		"group":   func(value *ExternalAdministratorGrantRequest) { value.GroupID = "" },
		"time":    func(value *ExternalAdministratorGrantRequest) { value.RequestedAt = now.Add(time.Nanosecond) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := valid
			mutate(&changed)
			if ValidateExternalAdministratorGrantRequest(changed) == nil {
				t.Fatal("unsafe external grant request accepted")
			}
		})
	}
}
