package identityproof

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type proofAuthenticator struct {
	primary  localmanaged.StagedAuthenticationResult
	recovery localmanaged.StagedAuthenticationResult
	err      error
}

func (auth proofAuthenticator) ProveStaged(_ context.Context, request localmanaged.StagedAuthenticationRequest) (localmanaged.StagedAuthenticationResult, error) {
	if request.AccountID == auth.primary.Principal.AccountID {
		return auth.primary, auth.err
	}
	return auth.recovery, auth.err
}

type proofAuthority struct {
	primary  AuthorityState
	recovery AuthorityState
	err      error
}

type proofConfiguration struct {
	configuration Configuration
	err           error
}

func (configuration proofConfiguration) ResolveStagedIdentityConfiguration(context.Context, ConfigurationExpectation) (Configuration, error) {
	return configuration.configuration, configuration.err
}

func (authority proofAuthority) ResolveStagedAdministratorProof(_ context.Context, request AuthorityRequest) (AuthorityState, error) {
	if request.AccountID == authority.primary.Member.AccountID {
		return authority.primary, authority.err
	}
	return authority.recovery, authority.err
}

type proofRecorder struct {
	seen Set
	err  error
}

func (recorder *proofRecorder) RecordIdentityProofSet(_ context.Context, _ LocalManagedRequest, set Set) (Result, error) {
	recorder.seen = set.DefensiveCopy()
	return Result{Set: set.DefensiveCopy()}, recorder.err
}

func TestLocalManagedProofBindsExactAuthenticationGroupAssuranceAndRecovery(t *testing.T) {
	request, principal, authority := validLocalProofFixture(t)
	recorder := &proofRecorder{}
	authenticator, authorityReader := proofDependencies(request, principal, authority)
	service, err := NewService(authenticator, proofConfiguration{configuration: configurationFor(request)}, authorityReader, recorder)
	if err != nil {
		t.Fatal(err)
	}
	result, err := service.ProveLocalManaged(t.Context(), request)
	if err != nil || ValidateSet(result.Set) != nil || len(result.Set.Receipts) != 5 {
		t.Fatalf("proof=%+v error=%v", result, err)
	}
	if recorder.seen.Subject != request.Subject || recorder.seen.GroupVersion != request.ExpectedGroupVersion ||
		recorder.seen.Recovery != RecoveryLocalPeerAdministrator {
		t.Fatalf("recorded proof=%+v", recorder.seen)
	}
	copySet := result.Set.DefensiveCopy()
	copySet.Receipts[0].Kind = ProofAuthentication
	if result.Set.Receipts[0].Kind == copySet.Receipts[0].Kind {
		t.Fatal("proof set defensive copy shares receipt storage")
	}
}

func TestLocalManagedProofFailsClosed(t *testing.T) {
	request, principal, authority := validLocalProofFixture(t)
	tests := map[string]struct {
		changeRequest   func(*LocalManagedRequest)
		changePrincipal func(*localmanaged.Principal)
		changeAuthority func(*AuthorityState)
		want            error
	}{
		"provider substitution": {changeRequest: func(value *LocalManagedRequest) { value.ProviderID = "oidc-main" }, want: ErrInvalidContract},
		"expired":               {changeRequest: func(value *LocalManagedRequest) { value.ExpiresAt = value.RequestedAt }, want: ErrInvalidContract},
		"same recovery account": {changeRequest: func(value *LocalManagedRequest) {
			value.RecoveryAccountID, value.RecoverySubject = value.AccountID, value.Subject
		}, want: ErrInvalidContract},
		"stale credential":     {changePrincipal: func(value *localmanaged.Principal) { value.CredentialVersion++ }, want: webaccess.ErrUnauthenticated},
		"subject substitution": {changePrincipal: func(value *localmanaged.Principal) { value.ApplicationSubject = "other-admin" }, want: webaccess.ErrUnauthenticated},
		"group active":         {changeAuthority: func(value *AuthorityState) { value.Group.State = adminauthority.GroupActive }, want: ErrConflict},
		"group version":        {changeAuthority: func(value *AuthorityState) { value.Group.Version++ }, want: ErrConflict},
		"member removed":       {changeAuthority: func(value *AuthorityState) { value.Member.State = adminauthority.MembershipRemoved }, want: ErrConflict},
		"recovery unavailable": {changeAuthority: func(value *AuthorityState) { value.RecoveryEligibleMembers = 1 }, want: ErrConflict},
	}
	for name, test := range tests {
		t.Run(name, func(t *testing.T) {
			candidateRequest, candidatePrincipal, candidateAuthority := request, principal.DefensiveCopy(), authority
			candidateAuthority.Group = authority.Group.DefensiveCopy()
			candidateAuthority.Member = authority.Member.DefensiveCopy()
			if test.changeRequest != nil {
				test.changeRequest(&candidateRequest)
			}
			if test.changePrincipal != nil {
				test.changePrincipal(&candidatePrincipal)
			}
			if test.changeAuthority != nil {
				test.changeAuthority(&candidateAuthority)
			}
			authenticator, authorityReader := proofDependencies(candidateRequest, candidatePrincipal, candidateAuthority)
			service, _ := NewService(authenticator, proofConfiguration{configuration: configurationFor(candidateRequest)}, authorityReader, &proofRecorder{})
			_, err := service.ProveLocalManaged(t.Context(), candidateRequest)
			if !errors.Is(err, test.want) {
				t.Fatalf("error=%v want=%v", err, test.want)
			}
		})
	}
}

func TestLocalManagedProofRejectsStagedConfigurationSubstitution(t *testing.T) {
	request, principal, authority := validLocalProofFixture(t)
	authenticator, authorityReader := proofDependencies(request, principal, authority)
	configuration := configurationFor(request)
	configuration.ProviderConfigDigest = "sha3-384:" + strings.Repeat("f", 96)
	service, _ := NewService(authenticator, proofConfiguration{configuration: configuration}, authorityReader, &proofRecorder{})
	if _, err := service.ProveLocalManaged(t.Context(), request); !errors.Is(err, ErrConflict) {
		t.Fatalf("configuration substitution error=%v", err)
	}
}

func TestProofSetRejectsMissingDuplicateAndSecretShapedData(t *testing.T) {
	request, _, _ := validLocalProofFixture(t)
	set := newLocalManagedSet(request)
	if ValidateSet(set) != nil {
		t.Fatal("valid set rejected")
	}
	set.Receipts = set.Receipts[:4]
	if ValidateSet(set) == nil {
		t.Fatal("incomplete proof set accepted")
	}
	set = newLocalManagedSet(request)
	set.Receipts[1].Kind = set.Receipts[0].Kind
	if ValidateSet(set) == nil {
		t.Fatal("duplicate proof kind accepted")
	}
	formatted := strings.ToLower(strings.TrimSpace(set.ProviderConfigDigest + set.Subject))
	for _, canary := range []string{"password", "token", "assertion", "recovery capability", "private key"} {
		if strings.Contains(formatted, canary) {
			t.Fatalf("proof contains forbidden canary %q", canary)
		}
	}
}

func proofDependencies(request LocalManagedRequest, principal localmanaged.Principal, authority AuthorityState) (proofAuthenticator, proofAuthority) {
	recoveryPrincipal := localmanaged.Principal{OrganizationID: request.OrganizationID, AccountID: request.RecoveryAccountID,
		Username: request.RecoveryUsername, ApplicationSubject: request.RecoverySubject,
		Roles: []webaccess.Role{webaccess.RoleAuditor}, RevocationVersion: request.ExpectedRecoveryRevocationVersion,
		CredentialVersion: request.ExpectedRecoveryCredentialVersion, LifecycleVersion: request.ExpectedRecoveryLifecycleVersion,
		State: localmanaged.AccountStaged}
	recoveryAuthority := AuthorityState{Group: authority.Group.DefensiveCopy(), RecoveryEligibleMembers: authority.RecoveryEligibleMembers,
		Member: adminauthority.LocalMembership{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: request.OrganizationID,
			GroupID: request.GroupID, AccountID: request.RecoveryAccountID, Subject: request.RecoverySubject,
			State: adminauthority.MembershipActive, Version: 1, CreatedAt: authority.Member.CreatedAt, UpdatedAt: authority.Member.UpdatedAt}}
	return proofAuthenticator{primary: localmanaged.StagedAuthenticationResult{Principal: principal,
			ProviderID: localmanaged.AdapterName, AuthenticatedAt: request.RequestedAt, Strength: webaccess.StrengthAAL1},
			recovery: localmanaged.StagedAuthenticationResult{Principal: recoveryPrincipal,
				ProviderID: localmanaged.AdapterName, AuthenticatedAt: request.RequestedAt, Strength: webaccess.StrengthAAL1}},
		proofAuthority{primary: authority, recovery: recoveryAuthority}
}

func configurationFor(request LocalManagedRequest) Configuration {
	return Configuration{SchemaVersion: SchemaVersion, OrganizationID: request.OrganizationID,
		IdentityProfile: identityprofile.IdentityLocalManaged, ProviderID: request.ProviderID,
		ProviderConfigVersion: request.ProviderConfigVersion, ProviderConfigDigest: request.ProviderConfigDigest,
		MFA: request.MFA, Assurance: request.Assurance, State: identityprofile.ActivationIdentityStaged,
		CreatedAt: request.RequestedAt.Add(-time.Minute)}
}

func validLocalProofFixture(t *testing.T) (LocalManagedRequest, localmanaged.Principal, AuthorityState) {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	password, err := localmanaged.NewPassword([]byte("identity proof password only in caller memory 2026"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(password.Destroy)
	recoveryPassword, err := localmanaged.NewPassword([]byte("identity recovery proof password only in caller memory 2026"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(recoveryPassword.Destroy)
	request := LocalManagedRequest{SchemaVersion: SchemaVersion, RequestID: "prove-local-admins", ProofSetID: "proof-local-admins-v1",
		OrganizationID: "org-001", ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1,
		ProviderConfigDigest: "sha3-384:" + strings.Repeat("a", 96), GroupID: adminauthority.BuiltInGroupID,
		ExpectedGroupVersion: 2, ExpectedMembershipVersion: 2, AccountID: "admin-001", Username: "admin.one",
		Subject: "employee-104982", ExpectedCredentialVersion: 1, ExpectedLifecycleVersion: 1,
		ExpectedRevocationVersion: 1, SourceDigest: strings.Repeat("b", 96), Password: password,
		RecoveryAccountID: "admin-002", RecoveryUsername: "205781", RecoverySubject: "employee-205781",
		ExpectedRecoveryCredentialVersion: 1, ExpectedRecoveryLifecycleVersion: 1, ExpectedRecoveryRevocationVersion: 1,
		RecoverySourceDigest: strings.Repeat("d", 96), RecoveryPassword: recoveryPassword,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
		RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
	principal := localmanaged.Principal{OrganizationID: request.OrganizationID, AccountID: request.AccountID,
		Username: request.Username, ApplicationSubject: request.Subject, Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst},
		RevocationVersion: 1, CredentialVersion: 1, LifecycleVersion: 1, State: localmanaged.AccountStaged}
	group := adminauthority.Group{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: request.OrganizationID,
		GroupID: request.GroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source: adminauthority.Source{Kind: adminauthority.SourceLocalMembership, ProviderID: localmanaged.AdapterName},
		Role:   webaccess.RoleOrganizationAdministrator, State: adminauthority.GroupStaged, Version: 2, MembershipVersion: 2,
		CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Second)}
	member := adminauthority.LocalMembership{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: request.OrganizationID,
		GroupID: request.GroupID, AccountID: request.AccountID, Subject: request.Subject,
		State: adminauthority.MembershipActive, Version: 1, CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
	return request, principal, AuthorityState{Group: group, Member: member, RecoveryEligibleMembers: 2}
}
