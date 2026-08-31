// Package adminauthority defines the provider-neutral production administrator
// group authority. It deliberately separates authenticated identities from the
// server-governed group that grants the organization-administrator role.
package adminauthority

import (
	"errors"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion      = "1.0.0"
	BuiltInGroupID     = "organization-administrators"
	DefaultDisplayName = "Organization Administrators"
	LocalProviderID    = "local-managed"
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	accountIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

	ErrInvalidContract = errors.New("administrator authority: invalid contract")
	ErrConflict        = errors.New("administrator authority: conflict")
	ErrUnavailable     = errors.New("administrator authority: unavailable")
)

type SourceKind string

const (
	SourceLocalMembership       SourceKind = "LOCAL_MEMBERSHIP"
	SourceExternalProviderGroup SourceKind = "EXTERNAL_PROVIDER_GROUP"
)

type GroupState string

const (
	GroupStaged  GroupState = "STAGED"
	GroupActive  GroupState = "ACTIVE"
	GroupRetired GroupState = "RETIRED"
)

type MembershipState string

const (
	MembershipActive  MembershipState = "ACTIVE"
	MembershipRemoved MembershipState = "REMOVED"
)

type ActorKind string

const (
	ActorInstaller     ActorKind = "INSTALLER"
	ActorAdministrator ActorKind = "ADMINISTRATOR"
)

type Source struct {
	Kind            SourceKind `json:"kind"`
	ProviderID      string     `json:"provider_id"`
	ExternalGroupID string     `json:"external_group_id,omitempty"`
}

func ValidateSource(source Source) error {
	if !identifierPattern.MatchString(source.ProviderID) {
		return ErrInvalidContract
	}
	switch source.Kind {
	case SourceLocalMembership:
		if source.ProviderID != LocalProviderID || source.ExternalGroupID != "" {
			return ErrInvalidContract
		}
	case SourceExternalProviderGroup:
		if source.ProviderID == LocalProviderID || !validExternalGroupID(source.ExternalGroupID) {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

type Group struct {
	SchemaVersion     string         `json:"schema_version"`
	OrganizationID    string         `json:"organization_id"`
	GroupID           string         `json:"group_id"`
	DisplayName       string         `json:"display_name"`
	Source            Source         `json:"source"`
	Role              webaccess.Role `json:"role"`
	State             GroupState     `json:"state"`
	Version           uint64         `json:"version"`
	MembershipVersion uint64         `json:"membership_version"`
	CreatedAt         time.Time      `json:"created_at"`
	UpdatedAt         time.Time      `json:"updated_at"`
	ActivatedAt       *time.Time     `json:"activated_at,omitempty"`
	RetiredAt         *time.Time     `json:"retired_at,omitempty"`
}

func ValidateGroup(group Group) error {
	if group.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(group.OrganizationID) != nil ||
		group.GroupID != BuiltInGroupID || !validDisplayName(group.DisplayName) || ValidateSource(group.Source) != nil ||
		group.Role != webaccess.RoleOrganizationAdministrator || group.Version == 0 || !canonicalTime(group.CreatedAt) ||
		!canonicalTime(group.UpdatedAt) || group.UpdatedAt.Before(group.CreatedAt) {
		return ErrInvalidContract
	}
	switch group.State {
	case GroupStaged:
		if group.ActivatedAt != nil || group.RetiredAt != nil {
			return ErrInvalidContract
		}
	case GroupActive:
		if group.ActivatedAt == nil || !canonicalTime(*group.ActivatedAt) || group.ActivatedAt.Before(group.CreatedAt) ||
			group.ActivatedAt.After(group.UpdatedAt) || group.RetiredAt != nil {
			return ErrInvalidContract
		}
	case GroupRetired:
		if group.ActivatedAt == nil || group.RetiredAt == nil || !canonicalTime(*group.ActivatedAt) || !canonicalTime(*group.RetiredAt) ||
			group.ActivatedAt.Before(group.CreatedAt) || group.ActivatedAt.After(group.UpdatedAt) ||
			group.RetiredAt.Before(*group.ActivatedAt) || group.RetiredAt.After(group.UpdatedAt) {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	if group.Source.Kind == SourceLocalMembership && group.MembershipVersion == 0 {
		return ErrInvalidContract
	}
	if group.Source.Kind == SourceExternalProviderGroup && group.MembershipVersion != 0 {
		return ErrInvalidContract
	}
	return nil
}

func (group Group) DefensiveCopy() Group {
	if group.ActivatedAt != nil {
		value := *group.ActivatedAt
		group.ActivatedAt = &value
	}
	if group.RetiredAt != nil {
		value := *group.RetiredAt
		group.RetiredAt = &value
	}
	return group
}

type LocalMembership struct {
	SchemaVersion  string          `json:"schema_version"`
	OrganizationID string          `json:"organization_id"`
	GroupID        string          `json:"group_id"`
	AccountID      string          `json:"account_id"`
	Subject        string          `json:"subject"`
	State          MembershipState `json:"state"`
	Version        uint64          `json:"version"`
	CreatedAt      time.Time       `json:"created_at"`
	UpdatedAt      time.Time       `json:"updated_at"`
	RemovedAt      *time.Time      `json:"removed_at,omitempty"`
}

func ValidateLocalMembership(membership LocalMembership) error {
	if membership.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(membership.OrganizationID) != nil ||
		membership.GroupID != BuiltInGroupID || !accountIDPattern.MatchString(membership.AccountID) || !validSubject(membership.Subject) ||
		membership.Version == 0 || !canonicalTime(membership.CreatedAt) || !canonicalTime(membership.UpdatedAt) ||
		membership.UpdatedAt.Before(membership.CreatedAt) {
		return ErrInvalidContract
	}
	switch membership.State {
	case MembershipActive:
		if membership.RemovedAt != nil {
			return ErrInvalidContract
		}
	case MembershipRemoved:
		if membership.RemovedAt == nil || !canonicalTime(*membership.RemovedAt) || membership.RemovedAt.Before(membership.CreatedAt) ||
			membership.RemovedAt.After(membership.UpdatedAt) {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

func (membership LocalMembership) DefensiveCopy() LocalMembership {
	if membership.RemovedAt != nil {
		value := *membership.RemovedAt
		membership.RemovedAt = &value
	}
	return membership
}

type StageGroupRequest struct {
	SchemaVersion         string    `json:"schema_version"`
	RequestID             string    `json:"request_id"`
	OrganizationID        string    `json:"organization_id"`
	GroupID               string    `json:"group_id"`
	DisplayName           string    `json:"display_name"`
	Source                Source    `json:"source"`
	InitialLocalAccountID string    `json:"initial_local_account_id,omitempty"`
	InitialLocalSubject   string    `json:"initial_local_subject,omitempty"`
	ActorKind             ActorKind `json:"actor_kind"`
	ActorID               string    `json:"actor_id"`
	RequestedAt           time.Time `json:"requested_at"`
}

func ValidateStageGroupRequest(request StageGroupRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || request.GroupID != BuiltInGroupID ||
		!validDisplayName(request.DisplayName) || ValidateSource(request.Source) != nil || request.ActorKind != ActorInstaller ||
		!identifierPattern.MatchString(request.ActorID) || !canonicalTime(request.RequestedAt) {
		return ErrInvalidContract
	}
	if request.Source.Kind == SourceLocalMembership {
		if !accountIDPattern.MatchString(request.InitialLocalAccountID) || !validSubject(request.InitialLocalSubject) {
			return ErrInvalidContract
		}
	} else if request.InitialLocalAccountID != "" || request.InitialLocalSubject != "" {
		return ErrInvalidContract
	}
	return nil
}

type MembershipAction string

const (
	MembershipAdd    MembershipAction = "ADD"
	MembershipRemove MembershipAction = "REMOVE"
)

type MembershipRequest struct {
	SchemaVersion             string           `json:"schema_version"`
	RequestID                 string           `json:"request_id"`
	OrganizationID            string           `json:"organization_id"`
	GroupID                   string           `json:"group_id"`
	AccountID                 string           `json:"account_id"`
	Subject                   string           `json:"subject"`
	Action                    MembershipAction `json:"action"`
	ExpectedGroupVersion      uint64           `json:"expected_group_version"`
	ExpectedMembershipVersion uint64           `json:"expected_membership_version"`
	ActorKind                 ActorKind        `json:"actor_kind"`
	ActorID                   string           `json:"actor_id"`
	RequestedAt               time.Time        `json:"requested_at"`
}

func ValidateMembershipRequest(request MembershipRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || request.GroupID != BuiltInGroupID ||
		!accountIDPattern.MatchString(request.AccountID) || !validSubject(request.Subject) ||
		(request.Action != MembershipAdd && request.Action != MembershipRemove) || request.ExpectedGroupVersion == 0 ||
		request.ExpectedMembershipVersion == 0 || !validActor(request.ActorKind, request.ActorID) || !canonicalTime(request.RequestedAt) {
		return ErrInvalidContract
	}
	return nil
}

type StageResult struct {
	Group         Group            `json:"group"`
	InitialMember *LocalMembership `json:"initial_member,omitempty"`
	Replayed      bool             `json:"replayed"`
}

type MembershipResult struct {
	Group    Group           `json:"group"`
	Member   LocalMembership `json:"member"`
	Replayed bool            `json:"replayed"`
}

func validDisplayName(value string) bool {
	return strings.TrimSpace(value) == value && len(value) >= 1 && len(value) <= 128 && utf8.ValidString(value) && !containsControl(value)
}

func validExternalGroupID(value string) bool {
	return strings.TrimSpace(value) == value && len(value) >= 1 && len(value) <= 512 && utf8.ValidString(value) && !containsControl(value)
}

func validSubject(subject string) bool {
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: "validation-org", Subject: subject,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) == nil
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC
}

func validActor(kind ActorKind, actorID string) bool {
	switch kind {
	case ActorInstaller:
		return identifierPattern.MatchString(actorID)
	case ActorAdministrator:
		return validSubject(actorID)
	default:
		return false
	}
}

func containsControl(value string) bool {
	for _, character := range value {
		if unicode.IsControl(character) {
			return true
		}
	}
	return false
}
