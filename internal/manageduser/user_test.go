package manageduser

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

type userStoreStub struct {
	invitation Invitation
	replayed   bool
	activation ActivationResult
	found      bool
	err        error
}

func (store *userStoreStub) LookupManagedUserProvision(_ context.Context, request ProvisionRequest) (Invitation, bool, error) {
	if store.replayed {
		return invitationFromRequest(request), true, store.err
	}
	return Invitation{}, false, store.err
}

func (store *userStoreStub) ProvisionManagedUser(_ context.Context, command ProvisionCommand) (Invitation, bool, error) {
	if store.err != nil {
		return Invitation{}, false, store.err
	}
	invitation := invitationFromRequest(command.Request)
	store.invitation = invitation
	return invitation, store.replayed, nil
}
func (store *userStoreStub) ResolveManagedUserInvitation(context.Context, string, string) (Invitation, error) {
	return store.invitation, store.err
}
func (store *userStoreStub) LookupManagedUserActivation(context.Context, ActivationRequest) (ActivationResult, bool, error) {
	return store.activation, store.found, store.err
}
func (store *userStoreStub) ActivateManagedUser(_ context.Context, _ ActivationRequest,
	_ localmanaged.VerifierRecord) (ActivationResult, error) {
	return store.activation, store.err
}
func (store *userStoreStub) RevokeManagedUserInvitation(_ context.Context, request RevokeRequest) (RevokeResult, error) {
	closed := request.RequestedAt
	store.invitation.State, store.invitation.Version, store.invitation.ClosedAt = InvitationRevoked, 2, &closed
	return RevokeResult{Invitation: store.invitation}, store.err
}

type passwordServiceStub struct {
	record localmanaged.VerifierRecord
	calls  int
}

func (service *passwordServiceStub) Create(context.Context, *localmanaged.Password, string) (localmanaged.VerifierRecord, error) {
	service.calls++
	return service.record.DefensiveCopy(), nil
}

func TestManagedUserProvisionAndActivationKeepCapabilityOneUse(t *testing.T) {
	now := time.Date(2026, 9, 1, 18, 0, 0, 0, time.UTC)
	request := validProvisionRequest(now)
	store := &userStoreStub{}
	passwords := &passwordServiceStub{record: testVerifier()}
	service, err := NewService(store, passwords)
	if err != nil {
		t.Fatal(err)
	}
	provision, err := service.Provision(t.Context(), request)
	if err != nil || provision.Replayed || provision.Capability.Reveal() == "" ||
		ValidateInvitation(provision.Invitation) != nil {
		t.Fatalf("provision=%+v error=%v", provision, err)
	}
	password, _ := localmanaged.NewPassword([]byte("managed user activation password 2026"))
	defer password.Destroy()
	store.activation = ActivationResult{Principal: localmanaged.Principal{OrganizationID: request.OrganizationID,
		AccountID: request.AccountID, Username: request.Username, ApplicationSubject: request.ApplicationSubject,
		Roles: append([]webaccess.Role(nil), request.Roles...), RevocationVersion: 1, CredentialVersion: 1,
		LifecycleVersion: 1, State: localmanaged.AccountActive}}
	activation := ActivationRequest{SchemaVersion: SchemaVersion, RequestID: "activate-user-001",
		OrganizationID: request.OrganizationID, InvitationID: request.InvitationID, Capability: provision.Capability,
		NewPassword: password, RequestedAt: now.Add(time.Minute)}
	result, err := service.Activate(t.Context(), activation)
	if err != nil || result.Principal.State != localmanaged.AccountActive || passwords.calls != 1 {
		t.Fatalf("activation=%+v calls=%d error=%v", result, passwords.calls, err)
	}
	store.found, store.activation.Replayed = true, true
	if replay, err := service.Activate(t.Context(), activation); err != nil || !replay.Replayed || passwords.calls != 1 {
		t.Fatalf("replay=%+v calls=%d error=%v", replay, passwords.calls, err)
	}
}

func TestManagedUserContractsRejectPrivilegeAndAuthoritySubstitution(t *testing.T) {
	now := time.Date(2026, 9, 1, 18, 0, 0, 0, time.UTC)
	base := validProvisionRequest(now)
	for name, mutate := range map[string]func(*ProvisionRequest){
		"administrator role": func(value *ProvisionRequest) { value.Roles = []webaccess.Role{webaccess.RoleOrganizationAdministrator} },
		"platform role":      func(value *ProvisionRequest) { value.Roles = []webaccess.Role{webaccess.RolePlatformOperator} },
		"same actor target":  func(value *ProvisionRequest) { value.AccountID = value.ActorAccountID },
		"changed tenant":     func(value *ProvisionRequest) { value.OrganizationID = "" },
		"noncanonical roles": func(value *ProvisionRequest) {
			value.Roles = []webaccess.Role{webaccess.RoleSecurityAnalyst, webaccess.RoleAuditor}
		},
		"oversized ttl": func(value *ProvisionRequest) {
			value.ExpiresAt = value.RequestedAt.Add(MaximumInvitationTTL + time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := base
			candidate.Roles = append([]webaccess.Role(nil), base.Roles...)
			mutate(&candidate)
			if ValidateProvisionRequest(candidate) == nil {
				t.Fatalf("unsafe provision accepted: %+v", candidate)
			}
		})
	}
	_, wrongDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	if ValidateProvisionCommand(ProvisionCommand{Request: base, Capability: wrongDigest}) == nil {
		t.Fatal("wrong correlation purpose accepted")
	}
	password, _ := localmanaged.NewPassword([]byte("managed user invalid activation password 2026"))
	defer password.Destroy()
	activation := ActivationRequest{SchemaVersion: SchemaVersion, RequestID: "activate-user-001", OrganizationID: base.OrganizationID,
		InvitationID: base.InvitationID, NewPassword: password, RequestedAt: now.Add(time.Minute)}
	if ValidateActivationRequest(activation) == nil {
		t.Fatal("activation without capability accepted")
	}
}

func TestManagedUserServiceClosesExpiredAndReplayProvisioning(t *testing.T) {
	now := time.Date(2026, 9, 1, 18, 0, 0, 0, time.UTC)
	request := validProvisionRequest(now)
	store := &userStoreStub{replayed: true}
	passwords := &passwordServiceStub{record: testVerifier()}
	service, _ := NewService(store, passwords)
	provision, err := service.Provision(t.Context(), request)
	if err != nil || !provision.Replayed || provision.Capability.Reveal() != "" {
		t.Fatalf("replayed provision=%+v error=%v", provision, err)
	}
	password, _ := localmanaged.NewPassword([]byte("managed user expired activation password 2026"))
	defer password.Destroy()
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalUserActivation)
	activation := ActivationRequest{SchemaVersion: SchemaVersion, RequestID: "activate-expired-user",
		OrganizationID: request.OrganizationID, InvitationID: request.InvitationID, Capability: capability,
		NewPassword: password, RequestedAt: request.ExpiresAt}
	if _, err := service.Activate(t.Context(), activation); !errors.Is(err, ErrConflict) {
		t.Fatalf("expired activation error=%v", err)
	}
}

func TestManagedUserInvitationRevocationIsAdministratorBound(t *testing.T) {
	now := time.Date(2026, 9, 1, 18, 0, 0, 0, time.UTC)
	request := validProvisionRequest(now)
	store := &userStoreStub{invitation: invitationFromRequest(request)}
	service, _ := NewService(store, &passwordServiceStub{record: testVerifier()})
	revoke := RevokeRequest{SchemaVersion: SchemaVersion, RequestID: "revoke-user-001",
		OrganizationID: request.OrganizationID, InvitationID: request.InvitationID, ExpectedInvitationVersion: 1,
		ActorAccountID: request.ActorAccountID, ActorSubject: request.ActorSubject,
		ExpectedActorCredentialVersion: request.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  request.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: request.ExpectedActorRevocationVersion, RequestedAt: now.Add(time.Minute)}
	result, err := service.Revoke(t.Context(), revoke)
	if err != nil || result.Invitation.State != InvitationRevoked || ValidateInvitation(result.Invitation) != nil {
		t.Fatalf("revoke=%+v error=%v", result, err)
	}
	revoke.ActorSubject = "other-subject"
	if ValidateRevokeRequest(revoke) != nil {
		t.Fatal("syntactically valid changed actor should be rejected by storage authority, not contract")
	}
	revoke.ExpectedInvitationVersion = 2
	if ValidateRevokeRequest(revoke) == nil {
		t.Fatal("stale invitation version accepted")
	}
}

func validProvisionRequest(now time.Time) ProvisionRequest {
	return ProvisionRequest{SchemaVersion: SchemaVersion, RequestID: "provision-user-001", InvitationID: "invite-user-001",
		OrganizationID: "org-001", ActorAccountID: "admin-001", ActorSubject: "admin-subject-001",
		ExpectedActorCredentialVersion: 2, ExpectedActorLifecycleVersion: 3, ExpectedActorRevocationVersion: 4,
		AccountID: "user-001", Username: "employee.104982", ApplicationSubject: "local-user-001",
		Roles: []webaccess.Role{webaccess.RoleSecurityAnalyst}, RequestedAt: now, ExpiresAt: now.Add(time.Hour)}
}

func invitationFromRequest(request ProvisionRequest) Invitation {
	return Invitation{SchemaVersion: request.SchemaVersion, OrganizationID: request.OrganizationID,
		InvitationID: request.InvitationID, ProvisionRequestID: request.RequestID, ActorAccountID: request.ActorAccountID,
		ActorSubject: request.ActorSubject, ExpectedActorCredentialVersion: request.ExpectedActorCredentialVersion,
		ExpectedActorLifecycleVersion:  request.ExpectedActorLifecycleVersion,
		ExpectedActorRevocationVersion: request.ExpectedActorRevocationVersion, AccountID: request.AccountID, Username: request.Username,
		ApplicationSubject: request.ApplicationSubject, Roles: append([]webaccess.Role(nil), request.Roles...),
		State: InvitationActive, Version: 1, ExpiresAt: request.ExpiresAt, CreatedAt: request.RequestedAt}
}

func testVerifier() localmanaged.VerifierRecord {
	return localmanaged.VerifierRecord{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.VerifierProfileVersion, PasswordPolicyVersion: localmanaged.PasswordPolicyVersion,
		BlocklistProfileVersion: localmanaged.BlocklistProfileVersion, BlocklistVersion: "test-v1",
		BlocklistContentDigest: "sha3-384:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
		Salt:                   make([]byte, localmanaged.VerifierSaltBytes), Digest: make([]byte, localmanaged.VerifierKeyBytes), MemoryKiB: localmanaged.VerifierMemoryKiB,
		Iterations: localmanaged.VerifierIterations, Parallelism: localmanaged.VerifierParallelism, KeyBytes: localmanaged.VerifierKeyBytes}
}
