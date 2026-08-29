package localpassword

import (
	"context"
	"errors"
	"net/netip"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

type fakeStore struct {
	principal localpasswordPrincipalFixture
	provision ProvisionRequest
	activated bool
	verified  bool
}

type localpasswordPrincipalFixture struct{ value Principal }

func (store *fakeStore) Provision(_ context.Context, request ProvisionRequest) (Principal, error) {
	store.provision = request
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) Activate(_ context.Context, _ ActivationRequest, record VerifierRecord) (Principal, error) {
	if ValidateVerifierRecord(record) != nil {
		return Principal{}, webaccess.ErrUnauthenticated
	}
	store.activated = true
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) Authenticate(_ context.Context, _ AuthenticationRequest, _ VerifierRecord, verify func(VerifierRecord) bool) (Principal, error) {
	password, _ := NewPassword([]byte("correct horse battery staple 2026"))
	record, _ := newVerifier().create(password, "admin.one")
	password.Destroy()
	store.verified = verify(record)
	if !store.verified {
		return Principal{}, webaccess.ErrUnauthenticated
	}
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) ResolveSession(context.Context, string, string) (webaccess.GovernedPrincipal, error) {
	value := store.principal.value
	return webaccess.GovernedPrincipal{OrganizationID: value.OrganizationID, Subject: value.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), value.Roles...), RevocationVersion: value.RevocationVersion}, nil
}

func (*fakeStore) ValidateSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error {
	return nil
}

func (store *fakeStore) BeginRecovery(context.Context, RecoveryProvisionRequest) (Principal, error) {
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) CompleteRecovery(context.Context, RecoveryRequest, VerifierRecord) (Principal, error) {
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) ChangePassword(_ context.Context, _ PasswordChangeRequest, _, _ VerifierRecord,
	verifyCurrent, _ func(VerifierRecord) bool) (Principal, error) {
	password, _ := NewPassword([]byte("correct horse battery staple 2026"))
	record, _ := newVerifier().create(password, "admin.one")
	password.Destroy()
	if !verifyCurrent(record) {
		return Principal{}, webaccess.ErrUnauthenticated
	}
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) ApplyLifecycle(context.Context, LifecycleRequest) (Principal, error) {
	return store.principal.value.DefensiveCopy(), nil
}

func (store *fakeStore) AccountStatus(context.Context, string, string) (AccountStatus, error) {
	value := store.principal.value
	return AccountStatus{OrganizationID: value.OrganizationID, AccountID: value.AccountID, Username: value.Username,
		ApplicationSubject: value.ApplicationSubject, State: value.State, CredentialVersion: value.CredentialVersion,
		LifecycleVersion: value.LifecycleVersion, RevocationVersion: value.RevocationVersion}, nil
}

func (store *fakeStore) ListAdministrators(context.Context, string, int) ([]AccountStatus, error) {
	status, _ := store.AccountStatus(context.Background(), "", "")
	return []AccountStatus{status}, nil
}

func (store *fakeStore) ApplyAdministratorMutation(_ context.Context, _ AdministratorMutationRequest) (AdministratorMutationResult, error) {
	status, _ := store.AccountStatus(context.Background(), "", "")
	return AdministratorMutationResult{Status: status}, nil
}

func TestProviderAuthenticatesAndActivatesWithoutProductionFallback(t *testing.T) {
	if _, err := New(webaccess.ModeProduction, &fakeStore{}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("production error=%v", err)
	}
	now := time.Date(2026, 8, 28, 18, 0, 0, 0, time.UTC)
	principal := Principal{OrganizationID: "org-001", AccountID: "account-001", Username: "admin.one", ApplicationSubject: "admin-001",
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1, CredentialVersion: 1, LifecycleVersion: 2, State: AccountActive}
	store := &fakeStore{principal: localpasswordPrincipalFixture{value: principal}}
	provider, err := New(webaccess.ModeEvaluation, store)
	if err != nil || provider.Descriptor().Class != webaccess.ClassEvaluation {
		t.Fatal(err)
	}
	password, _ := NewPassword([]byte("correct horse battery staple 2026"))
	defer password.Destroy()
	source, _ := DigestLoginSource(netip.MustParseAddr("127.0.0.1"))
	result, err := provider.Authenticate(t.Context(), AuthenticationRequest{SchemaVersion: SchemaVersion, OrganizationID: "org-001",
		Username: "ADMIN.ONE", Password: password, SourceDigest: source, RequestedAt: now})
	if err != nil || ValidateAuthenticationResult(result) != nil || !store.verified || result.Principal.Subject != "admin-001" {
		t.Fatalf("result=%+v verified=%t error=%v", result, store.verified, err)
	}
	activation, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	activated, err := provider.Activate(t.Context(), ActivationRequest{SchemaVersion: SchemaVersion, OrganizationID: "org-001", Username: "admin.one",
		Activation: activation, NewPassword: password, RequestedAt: now})
	if err != nil || !store.activated || ValidateAuthenticationResult(activated) != nil {
		t.Fatalf("result=%+v activated=%t error=%v", activated, store.activated, err)
	}
}
