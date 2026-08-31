package adminauthority

import (
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func TestGroupAuthorityContractsAreClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	local := StageGroupRequest{SchemaVersion: SchemaVersion, RequestID: "stage-admin-group", OrganizationID: "org-001",
		GroupID: BuiltInGroupID, DisplayName: DefaultDisplayName, Source: Source{Kind: SourceLocalMembership, ProviderID: LocalProviderID},
		InitialLocalAccountID: "admin-one", InitialLocalSubject: "admin:one", ActorKind: ActorInstaller, ActorID: "installer-console", RequestedAt: now}
	if err := ValidateStageGroupRequest(local); err != nil {
		t.Fatal(err)
	}
	external := local
	external.Source = Source{Kind: SourceExternalProviderGroup, ProviderID: "oidc-main", ExternalGroupID: "immutable-group-42"}
	external.InitialLocalAccountID, external.InitialLocalSubject = "", ""
	if err := ValidateStageGroupRequest(external); err != nil {
		t.Fatal(err)
	}

	group := Group{SchemaVersion: SchemaVersion, OrganizationID: local.OrganizationID, GroupID: BuiltInGroupID,
		DisplayName: DefaultDisplayName, Source: local.Source, Role: webaccess.RoleOrganizationAdministrator,
		State: GroupStaged, Version: 1, MembershipVersion: 1, CreatedAt: now, UpdatedAt: now}
	if err := ValidateGroup(group); err != nil {
		t.Fatal(err)
	}
	membership := LocalMembership{SchemaVersion: SchemaVersion, OrganizationID: local.OrganizationID, GroupID: BuiltInGroupID,
		AccountID: local.InitialLocalAccountID, Subject: local.InitialLocalSubject, State: MembershipActive,
		Version: 1, CreatedAt: now, UpdatedAt: now}
	if err := ValidateLocalMembership(membership); err != nil {
		t.Fatal(err)
	}
	mutation := MembershipRequest{SchemaVersion: SchemaVersion, RequestID: "add-admin-two", OrganizationID: local.OrganizationID,
		GroupID: BuiltInGroupID, AccountID: "admin-two", Subject: "admin:two", Action: MembershipAdd,
		ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1, ActorKind: ActorInstaller, ActorID: "installer-console", RequestedAt: now}
	if err := ValidateMembershipRequest(mutation); err != nil {
		t.Fatal(err)
	}
}

func TestGroupAuthorityRejectsSubstitutionAndAmbiguity(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	valid := StageGroupRequest{SchemaVersion: SchemaVersion, RequestID: "stage-admin-group", OrganizationID: "org-001",
		GroupID: BuiltInGroupID, DisplayName: DefaultDisplayName, Source: Source{Kind: SourceLocalMembership, ProviderID: LocalProviderID},
		InitialLocalAccountID: "admin-one", InitialLocalSubject: "admin:one", ActorKind: ActorInstaller, ActorID: "installer-console", RequestedAt: now}
	tests := map[string]func(*StageGroupRequest){
		"schema":            func(value *StageGroupRequest) { value.SchemaVersion = "2.0.0" },
		"request":           func(value *StageGroupRequest) { value.RequestID = "../request" },
		"tenant":            func(value *StageGroupRequest) { value.OrganizationID = "" },
		"group":             func(value *StageGroupRequest) { value.GroupID = "global-admins" },
		"role source":       func(value *StageGroupRequest) { value.Source.ProviderID = "oidc-main" },
		"external on local": func(value *StageGroupRequest) { value.Source.ExternalGroupID = "claim-admins" },
		"missing member":    func(value *StageGroupRequest) { value.InitialLocalAccountID = "" },
		"browser actor":     func(value *StageGroupRequest) { value.ActorKind = ActorAdministrator },
		"non utc": func(value *StageGroupRequest) {
			value.RequestedAt = value.RequestedAt.In(time.FixedZone("other", 3600))
		},
		"display whitespace": func(value *StageGroupRequest) { value.DisplayName = " Organization Administrators " },
		"display control":    func(value *StageGroupRequest) { value.DisplayName = "Organization\tAdministrators" },
	}
	for name, change := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			change(&candidate)
			if ValidateStageGroupRequest(candidate) == nil {
				t.Fatal("invalid staged group accepted")
			}
		})
	}

	external := valid
	external.Source = Source{Kind: SourceExternalProviderGroup, ProviderID: "oidc-main", ExternalGroupID: "immutable-group-42"}
	external.InitialLocalAccountID, external.InitialLocalSubject = "", ""
	for name, change := range map[string]func(*StageGroupRequest){
		"missing external id":    func(value *StageGroupRequest) { value.Source.ExternalGroupID = "" },
		"local provider":         func(value *StageGroupRequest) { value.Source.ProviderID = LocalProviderID },
		"local member injection": func(value *StageGroupRequest) { value.InitialLocalAccountID = "admin-one" },
		"external whitespace":    func(value *StageGroupRequest) { value.Source.ExternalGroupID = " immutable-group-42 " },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := external
			change(&candidate)
			if ValidateStageGroupRequest(candidate) == nil {
				t.Fatal("invalid external group accepted")
			}
		})
	}
}

func TestAdministratorActorMayUseStableSubjectVocabulary(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	request := MembershipRequest{SchemaVersion: SchemaVersion, RequestID: "add-admin", OrganizationID: "org-001",
		GroupID: BuiltInGroupID, AccountID: "admin-one", Subject: "admin@example.com", Action: MembershipAdd,
		ExpectedGroupVersion: 1, ExpectedMembershipVersion: 1, ActorKind: ActorAdministrator,
		ActorID: "admin@example.com", RequestedAt: now}
	if err := ValidateMembershipRequest(request); err != nil {
		t.Fatal(err)
	}
	request.ActorID = "not a subject"
	if ValidateMembershipRequest(request) == nil {
		t.Fatal("invalid administrator actor subject accepted")
	}
}

func TestGroupAndMembershipChronologyFailClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	activeAt := now.Add(time.Second)
	group := Group{SchemaVersion: SchemaVersion, OrganizationID: "org-001", GroupID: BuiltInGroupID,
		DisplayName: DefaultDisplayName, Source: Source{Kind: SourceLocalMembership, ProviderID: LocalProviderID},
		Role: webaccess.RoleOrganizationAdministrator, State: GroupActive, Version: 2, MembershipVersion: 1,
		CreatedAt: now, UpdatedAt: activeAt, ActivatedAt: &activeAt}
	if err := ValidateGroup(group); err != nil {
		t.Fatal(err)
	}
	copyGroup := group.DefensiveCopy()
	*copyGroup.ActivatedAt = now.Add(-time.Hour)
	if *group.ActivatedAt != activeAt {
		t.Fatal("group defensive copy shares activation time")
	}
	futureActivation := activeAt.Add(time.Second)
	group.ActivatedAt = &futureActivation
	if ValidateGroup(group) == nil {
		t.Fatal("activation after group update accepted")
	}
	group.ActivatedAt = nil
	if ValidateGroup(group) == nil {
		t.Fatal("active group without activation time accepted")
	}

	removedAt := activeAt
	membership := LocalMembership{SchemaVersion: SchemaVersion, OrganizationID: "org-001", GroupID: BuiltInGroupID,
		AccountID: "admin-one", Subject: "admin:one", State: MembershipRemoved, Version: 2,
		CreatedAt: now, UpdatedAt: removedAt, RemovedAt: &removedAt}
	if err := ValidateLocalMembership(membership); err != nil {
		t.Fatal(err)
	}
	copyMembership := membership.DefensiveCopy()
	*copyMembership.RemovedAt = now.Add(-time.Hour)
	if *membership.RemovedAt != removedAt {
		t.Fatal("membership defensive copy shares removal time")
	}
	futureRemoval := removedAt.Add(time.Second)
	membership.RemovedAt = &futureRemoval
	if ValidateLocalMembership(membership) == nil {
		t.Fatal("removal after membership update accepted")
	}
}
