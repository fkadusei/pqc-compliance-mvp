// Package providermanagement defines the provider-neutral, secret-free domain
// contract used to manage identity providers after installation. It performs no
// HTTP serving, authentication ceremony, persistence, secret resolution,
// session issuance, route switching, or bootstrap activation.
package providermanagement

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	directoryidentity "github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion         = "1.0.0"
	MaximumRequestBytes   = 32 << 10
	MaximumAMR            = 16
	MaximumPolicyRules    = 8
	MaximumTestProofAge   = 10 * time.Minute
	MaximumEvidenceAge    = 24 * time.Hour
	MaximumRollbackWindow = 30 * time.Minute
)

var (
	identifierPattern           = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	claimPattern                = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)
	referencePattern            = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,255}$`)
	publicTrustReferencePattern = regexp.MustCompile(`^trust:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$`)
	credentialReferencePattern  = regexp.MustCompile(`^custody:[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$`)

	ErrInvalidContract = errors.New("provider management: invalid contract")
	ErrForbidden       = errors.New("provider management: forbidden")
	ErrConflict        = errors.New("provider management: conflict")
	ErrUnavailable     = errors.New("provider management: unavailable")
)

type State string

const (
	StateDraft    State = "DRAFT"
	StateStaged   State = "STAGED"
	StateTested   State = "TESTED"
	StateActive   State = "ACTIVE"
	StateDisabled State = "DISABLED"
	StateRevoked  State = "REVOKED"
)

type PolicyRequirement string

const (
	RequirementFreshAssurance PolicyRequirement = "FRESH_ASSURANCE"
	RequirementSecondSubject  PolicyRequirement = "SECOND_SUBJECT"
	RequirementDualApproval   PolicyRequirement = "DUAL_APPROVAL"
	RequirementChangeWindow   PolicyRequirement = "CHANGE_WINDOW"
)

type AuthorityKind string

const (
	AuthorityManagedLocal     AuthorityKind = "MANAGED_LOCAL_ACCOUNT"
	AuthorityFederatedSession AuthorityKind = "FEDERATED_SESSION"
)

// Authority is constructed from authenticated server governance. It is not a
// browser or generic API request body.
type Authority struct {
	Kind                      AuthorityKind
	Principal                 webaccess.GovernedPrincipal
	ActorAccountID            string
	ActorProviderID           string
	ActorSession              webaccess.CorrelationDigest
	ExpectedCredentialVersion uint64
	ExpectedLifecycleVersion  uint64
	RequestedAt               time.Time
}

func ValidateAuthority(authority Authority) error {
	if webaccess.ValidateGovernedPrincipal(authority.Principal) != nil ||
		len(authority.Principal.Roles) != 1 || authority.Principal.Roles[0] != webaccess.RoleOrganizationAdministrator ||
		!canonicalTime(authority.RequestedAt) {
		return ErrForbidden
	}
	switch authority.Kind {
	case AuthorityManagedLocal:
		if !identifierPattern.MatchString(authority.ActorAccountID) || authority.ActorProviderID != "" ||
			webaccess.ValidateCorrelationDigest(authority.ActorSession) == nil || authority.ExpectedCredentialVersion == 0 ||
			authority.ExpectedLifecycleVersion == 0 {
			return ErrForbidden
		}
	case AuthorityFederatedSession:
		if authority.ActorAccountID != "" || authority.ExpectedCredentialVersion != 0 || authority.ExpectedLifecycleVersion != 0 ||
			!identifierPattern.MatchString(authority.ActorProviderID) || authority.ActorProviderID == InstalledManagedLocalProviderID ||
			webaccess.ValidateCorrelationDigest(authority.ActorSession) != nil || authority.ActorSession.Purpose != webaccess.PurposeSession {
			return ErrForbidden
		}
	default:
		return ErrForbidden
	}
	permission, err := webaccess.AuthorizePrincipal(authority.Principal, webaccess.CapabilityOrganizationGovern)
	if err != nil || permission.Scope != webaccess.ScopeOrganization {
		return ErrForbidden
	}
	return nil
}

// Configuration contains allowlisted public metadata and opaque custody
// references only. It intentionally has no credential, token, assertion,
// password, private-key, or generic settings field.
type Configuration struct {
	IdentityProfile      identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	MFA                  identityprofile.MFAProfile             `json:"mfa_profile"`
	Assurance            identityprofile.AssurancePolicy        `json:"assurance_policy"`
	AuthorityURL         string                                 `json:"authority_url,omitempty"`
	RelyingPartyID       string                                 `json:"relying_party_id,omitempty"`
	CallbackURL          string                                 `json:"callback_url,omitempty"`
	MetadataURL          string                                 `json:"metadata_url,omitempty"`
	GroupClaim           string                                 `json:"group_claim,omitempty"`
	ExternalGroupID      string                                 `json:"external_group_id"`
	RequiredACR          string                                 `json:"required_acr,omitempty"`
	RequiredAMR          []string                               `json:"required_amr,omitempty"`
	MaximumAuthAgeSecs   uint32                                 `json:"maximum_authentication_age_seconds,omitempty"`
	PublicTrustReference string                                 `json:"public_trust_reference"`
	CredentialReference  string                                 `json:"credential_reference,omitempty"`
	Directory            *DirectoryConfiguration                `json:"directory,omitempty"`
}

// DirectoryConfiguration contains public directory protocol metadata only.
// Service/user passwords, CA bodies and private material are deliberately absent.
type DirectoryConfiguration struct {
	SchemaVersion           string                          `json:"schema_version"`
	Endpoint                string                          `json:"endpoint"`
	Transport               directoryidentity.TransportMode `json:"transport_mode"`
	TLSProfile              string                          `json:"tls_profile"`
	ServerName              string                          `json:"server_name"`
	BaseDN                  string                          `json:"base_dn"`
	LoginAttribute          string                          `json:"login_attribute"`
	UserObjectClass         string                          `json:"user_object_class"`
	StableIDAttribute       string                          `json:"stable_id_attribute"`
	StableIDKind            directoryidentity.StableIDKind  `json:"stable_id_kind"`
	GroupStrategy           directoryidentity.GroupStrategy `json:"group_strategy"`
	MaximumGroups           uint16                          `json:"maximum_groups"`
	OperationTimeoutSeconds uint8                           `json:"operation_timeout_seconds"`
}

func ValidateConfiguration(configuration Configuration) error {
	if identityprofile.ValidateProductionProviderProfile(configuration.IdentityProfile, configuration.MFA, configuration.Assurance) != nil ||
		!boundedText(configuration.ExternalGroupID, 1, 512) || !publicTrustReferencePattern.MatchString(configuration.PublicTrustReference) ||
		(configuration.CredentialReference != "" && !credentialReferencePattern.MatchString(configuration.CredentialReference)) {
		return ErrInvalidContract
	}
	if isFederatedProfile(configuration.IdentityProfile) {
		if configuration.Directory != nil || !validHTTPSURL(configuration.AuthorityURL) ||
			!boundedText(configuration.RelyingPartyID, 1, 256) || !validHTTPSURL(configuration.CallbackURL) ||
			(configuration.MetadataURL != "" && !validHTTPSURL(configuration.MetadataURL)) ||
			!claimPattern.MatchString(configuration.GroupClaim) || !boundedText(configuration.RequiredACR, 1, 256) ||
			!canonicalStrings(configuration.RequiredAMR, 1, MaximumAMR, 128) || configuration.MaximumAuthAgeSecs < 60 ||
			configuration.MaximumAuthAgeSecs > uint32(MaximumTestProofAge/time.Second) {
			return ErrInvalidContract
		}
		return nil
	}
	if configuration.IdentityProfile != identityprofile.IdentityLDAP || configuration.Directory == nil || configuration.MFA != identityprofile.MFANone ||
		configuration.Assurance != identityprofile.AssuranceBaseline || configuration.AuthorityURL != "" || configuration.RelyingPartyID != "" ||
		configuration.CallbackURL != "" || configuration.MetadataURL != "" || configuration.GroupClaim != "" || configuration.RequiredACR != "" ||
		len(configuration.RequiredAMR) != 0 || configuration.MaximumAuthAgeSecs != 0 || configuration.CredentialReference == "" {
		return ErrInvalidContract
	}
	settings := configuration.Directory
	if settings.SchemaVersion != directoryidentity.SchemaVersion ||
		directoryidentity.ValidateStableIdentifier(directoryidentity.StableEntryUUID, configuration.ExternalGroupID) != nil ||
		directoryidentity.ValidateConfiguration(directoryidentity.Configuration{SchemaVersion: directoryidentity.SchemaVersion,
			OrganizationID: "org-validation", ProviderID: "provider-validation", ConfigurationVersion: 1,
			Profile: configuration.IdentityProfile, Plane: identityprofile.PlaneUser, Kind: directoryidentity.KindLDAP,
			Endpoint: settings.Endpoint, Transport: settings.Transport, TLSProfile: settings.TLSProfile,
			ServerName: settings.ServerName, TrustReference: configuration.PublicTrustReference,
			ServiceCredentialReference: configuration.CredentialReference, BaseDN: settings.BaseDN,
			LoginAttribute: settings.LoginAttribute, UserObjectClass: settings.UserObjectClass,
			StableIDAttribute: settings.StableIDAttribute, StableIDKind: settings.StableIDKind,
			GroupStrategy: settings.GroupStrategy, MaximumGroups: settings.MaximumGroups,
			OperationTimeoutSeconds: settings.OperationTimeoutSeconds}) != nil {
		return ErrInvalidContract
	}
	return nil
}

func (configuration Configuration) DefensiveCopy() Configuration {
	configuration.RequiredAMR = append([]string(nil), configuration.RequiredAMR...)
	if configuration.Directory != nil {
		copy := *configuration.Directory
		configuration.Directory = &copy
	}
	return configuration
}

func isFederatedProfile(profile identityprofile.PrimaryIdentityProfile) bool {
	return profile == identityprofile.IdentityOIDC || profile == identityprofile.IdentitySAMLBrokered
}

type Candidate struct {
	SchemaVersion       string                      `json:"schema_version"`
	OrganizationID      string                      `json:"organization_id"`
	ProviderID          string                      `json:"provider_id"`
	DisplayName         string                      `json:"display_name"`
	Plane               identityprofile.AccessPlane `json:"access_plane"`
	State               State                       `json:"state"`
	Version             uint64                      `json:"version"`
	ConfigurationDigest string                      `json:"configuration_digest"`
	Configuration       Configuration               `json:"configuration"`
	LatestTestID        string                      `json:"latest_test_id,omitempty"`
	CreatedAt           time.Time                   `json:"created_at"`
	UpdatedAt           time.Time                   `json:"updated_at"`
	ActivatedAt         *time.Time                  `json:"activated_at,omitempty"`
	DisabledAt          *time.Time                  `json:"disabled_at,omitempty"`
	RevokedAt           *time.Time                  `json:"revoked_at,omitempty"`
}

func ValidateCandidate(candidate Candidate) error {
	algorithm, _, digestErr := contentdigest.Parse(candidate.ConfigurationDigest)
	computedDigest, computedErr := ConfigurationDigest(candidate.Configuration)
	if candidate.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(candidate.OrganizationID) != nil ||
		!identifierPattern.MatchString(candidate.ProviderID) || !boundedText(candidate.DisplayName, 1, 128) ||
		(candidate.Plane != identityprofile.PlaneAdministration && candidate.Plane != identityprofile.PlaneUser) ||
		candidate.Version == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 || computedErr != nil ||
		computedDigest != candidate.ConfigurationDigest ||
		ValidateConfiguration(candidate.Configuration) != nil || !canonicalTime(candidate.CreatedAt) ||
		!canonicalTime(candidate.UpdatedAt) || candidate.UpdatedAt.Before(candidate.CreatedAt) {
		return ErrInvalidContract
	}
	if candidate.State == StateTested || candidate.State == StateActive || candidate.State == StateDisabled {
		if !identifierPattern.MatchString(candidate.LatestTestID) {
			return ErrInvalidContract
		}
	} else if candidate.State != StateRevoked && candidate.LatestTestID != "" {
		return ErrInvalidContract
	}
	if !validCandidateChronology(candidate) {
		return ErrInvalidContract
	}
	return nil
}

func (candidate Candidate) DefensiveCopy() Candidate {
	candidate.Configuration = candidate.Configuration.DefensiveCopy()
	copyTime := func(value *time.Time) *time.Time {
		if value == nil {
			return nil
		}
		copied := *value
		return &copied
	}
	candidate.ActivatedAt = copyTime(candidate.ActivatedAt)
	candidate.DisabledAt = copyTime(candidate.DisabledAt)
	candidate.RevokedAt = copyTime(candidate.RevokedAt)
	return candidate
}

// DirectoryProviderConfiguration projects one validated LDAP candidate into
// the exact provider-neutral directory contract. No credential body is
// resolved here; only the governed custody reference crosses this boundary.
func DirectoryProviderConfiguration(candidate Candidate) (directoryidentity.Configuration, error) {
	if ValidateCandidate(candidate) != nil || candidate.Configuration.IdentityProfile != identityprofile.IdentityLDAP || candidate.Configuration.Directory == nil {
		return directoryidentity.Configuration{}, ErrInvalidContract
	}
	return directoryProviderConfiguration(candidate.OrganizationID, candidate.ProviderID, candidate.Version, candidate.Plane, candidate.Configuration)
}

// DirectoryProviderConfigurationForRoute projects only an already validated
// active route. Browser login input can never select an endpoint or provider.
func DirectoryProviderConfigurationForRoute(selection RouteSelection) (directoryidentity.Configuration, error) {
	if ValidateRouteSelection(selection) != nil || selection.Source != RouteExternalCandidate ||
		selection.IdentityProfile != identityprofile.IdentityLDAP || selection.Configuration == nil {
		return directoryidentity.Configuration{}, ErrInvalidContract
	}
	return directoryProviderConfiguration(selection.OrganizationID, selection.ProviderID, selection.ProviderVersion,
		selection.Plane, *selection.Configuration)
}

func directoryProviderConfiguration(organizationID, providerID string, providerVersion uint64,
	plane identityprofile.AccessPlane, providerConfiguration Configuration) (directoryidentity.Configuration, error) {
	if ValidateConfiguration(providerConfiguration) != nil || providerConfiguration.IdentityProfile != identityprofile.IdentityLDAP ||
		providerConfiguration.Directory == nil {
		return directoryidentity.Configuration{}, ErrInvalidContract
	}
	settings := providerConfiguration.Directory
	configuration := directoryidentity.Configuration{
		SchemaVersion: directoryidentity.SchemaVersion, OrganizationID: organizationID,
		ProviderID: providerID, ConfigurationVersion: providerVersion,
		Profile: providerConfiguration.IdentityProfile, Plane: plane, Kind: directoryidentity.KindLDAP,
		Endpoint: settings.Endpoint, Transport: settings.Transport, TLSProfile: settings.TLSProfile,
		ServerName: settings.ServerName, TrustReference: providerConfiguration.PublicTrustReference,
		ServiceCredentialReference: providerConfiguration.CredentialReference, BaseDN: settings.BaseDN,
		LoginAttribute: settings.LoginAttribute, UserObjectClass: settings.UserObjectClass,
		StableIDAttribute: settings.StableIDAttribute, StableIDKind: settings.StableIDKind,
		GroupStrategy: settings.GroupStrategy, MaximumGroups: settings.MaximumGroups,
		OperationTimeoutSeconds: settings.OperationTimeoutSeconds,
	}
	if directoryidentity.ValidateConfiguration(configuration) != nil {
		return directoryidentity.Configuration{}, ErrInvalidContract
	}
	return configuration, nil
}

type CreateRequest struct {
	SchemaVersion string                      `json:"schema_version"`
	RequestID     string                      `json:"request_id"`
	ProviderID    string                      `json:"provider_id"`
	DisplayName   string                      `json:"display_name"`
	Plane         identityprofile.AccessPlane `json:"access_plane"`
	Configuration Configuration               `json:"configuration"`
}

func ValidateCreateRequest(request CreateRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProviderID) || !boundedText(request.DisplayName, 1, 128) ||
		(request.Plane != identityprofile.PlaneAdministration && request.Plane != identityprofile.PlaneUser) ||
		ValidateConfiguration(request.Configuration) != nil {
		return ErrInvalidContract
	}
	return nil
}

func ParseCreateRequest(body []byte) (CreateRequest, error) {
	var request CreateRequest
	if parseStrict(body, &request) != nil || ValidateCreateRequest(request) != nil {
		return CreateRequest{}, ErrInvalidContract
	}
	request.Configuration = request.Configuration.DefensiveCopy()
	return request, nil
}

type TestProof struct {
	SchemaVersion         string                                 `json:"schema_version"`
	TestID                string                                 `json:"test_id"`
	OrganizationID        string                                 `json:"organization_id"`
	ProviderID            string                                 `json:"provider_id"`
	ProviderVersion       uint64                                 `json:"provider_version"`
	ConfigurationDigest   string                                 `json:"configuration_digest"`
	Plane                 identityprofile.AccessPlane            `json:"access_plane"`
	IdentityProfile       identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	Issuer                string                                 `json:"issuer,omitempty"`
	Subject               string                                 `json:"subject"`
	ExternalGroupID       string                                 `json:"external_group_id"`
	ACR                   string                                 `json:"acr,omitempty"`
	AMR                   []string                               `json:"amr"`
	DirectoryStableIDKind directoryidentity.StableIDKind         `json:"directory_stable_id_kind,omitempty"`
	DirectoryGroupIDKind  directoryidentity.StableIDKind         `json:"directory_group_id_kind,omitempty"`
	Strength              webaccess.AuthenticationStrength       `json:"authentication_strength"`
	AuthenticatedAt       time.Time                              `json:"authenticated_at"`
	TestedAt              time.Time                              `json:"tested_at"`
	ExpiresAt             time.Time                              `json:"expires_at"`
}

func ValidateTestProof(proof TestProof) error {
	algorithm, _, digestErr := contentdigest.Parse(proof.ConfigurationDigest)
	if proof.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(proof.TestID) ||
		webaccess.ValidateOrganizationID(proof.OrganizationID) != nil || !identifierPattern.MatchString(proof.ProviderID) ||
		proof.ProviderVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		(proof.Plane != identityprofile.PlaneAdministration && proof.Plane != identityprofile.PlaneUser) ||
		!boundedText(proof.ExternalGroupID, 1, 512) || !canonicalStrings(proof.AMR, 1, MaximumAMR, 128) ||
		(proof.Strength != webaccess.StrengthAAL1 && proof.Strength != webaccess.StrengthAAL2 && proof.Strength != webaccess.StrengthAAL3) ||
		!canonicalTime(proof.AuthenticatedAt) || !canonicalTime(proof.TestedAt) || !canonicalTime(proof.ExpiresAt) ||
		proof.AuthenticatedAt.After(proof.TestedAt) || !proof.ExpiresAt.After(proof.TestedAt) ||
		proof.ExpiresAt.Sub(proof.TestedAt) > MaximumTestProofAge {
		return ErrInvalidContract
	}
	if isFederatedProfile(proof.IdentityProfile) {
		if !validHTTPSURL(proof.Issuer) || !validSubject(proof.Subject) || !boundedText(proof.ACR, 1, 256) ||
			proof.DirectoryStableIDKind != "" || proof.DirectoryGroupIDKind != "" {
			return ErrInvalidContract
		}
		return nil
	}
	if proof.IdentityProfile != identityprofile.IdentityLDAP || proof.Issuer != "" || proof.ACR != "" ||
		proof.Strength != webaccess.StrengthAAL1 || len(proof.AMR) != 1 || proof.AMR[0] != "pwd" ||
		proof.DirectoryStableIDKind != directoryidentity.StableEntryUUID || proof.DirectoryGroupIDKind != directoryidentity.StableEntryUUID ||
		directoryidentity.ValidateStableIdentifier(proof.DirectoryStableIDKind, proof.Subject) != nil ||
		directoryidentity.ValidateStableIdentifier(proof.DirectoryGroupIDKind, proof.ExternalGroupID) != nil {
		return ErrInvalidContract
	}
	return nil
}

func (proof TestProof) DefensiveCopy() TestProof {
	proof.AMR = append([]string(nil), proof.AMR...)
	return proof
}

type TestRequest struct {
	SchemaVersion           string `json:"schema_version"`
	RequestID               string `json:"request_id"`
	TestID                  string `json:"test_id"`
	ProviderID              string `json:"provider_id"`
	ExpectedProviderVersion uint64 `json:"expected_provider_version"`
}

func ValidateTestRequest(request TestRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.TestID) || !identifierPattern.MatchString(request.ProviderID) ||
		request.ExpectedProviderVersion == 0 {
		return ErrInvalidContract
	}
	return nil
}

func ParseTestRequest(body []byte) (TestRequest, error) {
	var request TestRequest
	if parseStrict(body, &request) != nil || ValidateTestRequest(request) != nil {
		return TestRequest{}, ErrInvalidContract
	}
	return request, nil
}

type PolicyEvidence struct {
	SchemaVersion   string                      `json:"schema_version"`
	EvidenceID      string                      `json:"evidence_id"`
	OrganizationID  string                      `json:"organization_id"`
	ProviderID      string                      `json:"provider_id"`
	ProviderVersion uint64                      `json:"provider_version"`
	TestID          string                      `json:"test_id"`
	Plane           identityprofile.AccessPlane `json:"access_plane"`
	PolicyID        string                      `json:"policy_id"`
	PolicyVersion   uint64                      `json:"policy_version"`
	PolicyDigest    string                      `json:"policy_digest"`
	Requirements    []PolicyRequirement         `json:"requirements"`
	EvidenceRefs    []string                    `json:"evidence_references"`
	EvaluatedAt     time.Time                   `json:"evaluated_at"`
	ExpiresAt       time.Time                   `json:"expires_at"`
}

type PolicyEvidenceResult struct {
	Evidence PolicyEvidence
	Replayed bool
}

func ValidatePolicyEvidence(evidence PolicyEvidence) error {
	algorithm, _, digestErr := contentdigest.Parse(evidence.PolicyDigest)
	if evidence.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(evidence.EvidenceID) ||
		webaccess.ValidateOrganizationID(evidence.OrganizationID) != nil ||
		!identifierPattern.MatchString(evidence.ProviderID) || evidence.ProviderVersion == 0 ||
		!identifierPattern.MatchString(evidence.TestID) ||
		(evidence.Plane != identityprofile.PlaneAdministration && evidence.Plane != identityprofile.PlaneUser) ||
		!identifierPattern.MatchString(evidence.PolicyID) || evidence.PolicyVersion == 0 ||
		digestErr != nil || algorithm != contentdigest.SHA3_384 || len(evidence.Requirements) < 1 ||
		len(evidence.Requirements) > MaximumPolicyRules || len(evidence.Requirements) != len(evidence.EvidenceRefs) ||
		!sort.SliceIsSorted(evidence.Requirements, func(i, j int) bool { return evidence.Requirements[i] < evidence.Requirements[j] }) ||
		!canonicalTime(evidence.EvaluatedAt) || !canonicalTime(evidence.ExpiresAt) || !evidence.ExpiresAt.After(evidence.EvaluatedAt) ||
		evidence.ExpiresAt.Sub(evidence.EvaluatedAt) > MaximumEvidenceAge {
		return ErrInvalidContract
	}
	seen := map[PolicyRequirement]struct{}{}
	for index, requirement := range evidence.Requirements {
		if !knownRequirement(requirement) || !referencePattern.MatchString(evidence.EvidenceRefs[index]) {
			return ErrInvalidContract
		}
		if _, exists := seen[requirement]; exists {
			return ErrInvalidContract
		}
		seen[requirement] = struct{}{}
	}
	return nil
}

func (evidence PolicyEvidence) DefensiveCopy() PolicyEvidence {
	evidence.Requirements = append([]PolicyRequirement(nil), evidence.Requirements...)
	evidence.EvidenceRefs = append([]string(nil), evidence.EvidenceRefs...)
	return evidence
}

type EnableRequest struct {
	SchemaVersion                  string `json:"schema_version"`
	RequestID                      string `json:"request_id"`
	ProviderID                     string `json:"provider_id"`
	ExpectedProviderVersion        uint64 `json:"expected_provider_version"`
	TestID                         string `json:"test_id"`
	ExpectedCurrentProviderID      string `json:"expected_current_provider_id,omitempty"`
	ExpectedCurrentProviderVersion uint64 `json:"expected_current_provider_version,omitempty"`
	PolicyEvidenceID               string `json:"policy_evidence_id,omitempty"`
}

func ValidateEnableRequest(request EnableRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProviderID) || request.ExpectedProviderVersion == 0 ||
		!identifierPattern.MatchString(request.TestID) {
		return ErrInvalidContract
	}
	if (request.ExpectedCurrentProviderID == "") != (request.ExpectedCurrentProviderVersion == 0) ||
		(request.ExpectedCurrentProviderID != "" && (!identifierPattern.MatchString(request.ExpectedCurrentProviderID) ||
			request.ExpectedCurrentProviderID == request.ProviderID)) {
		return ErrInvalidContract
	}
	if request.PolicyEvidenceID != "" && !identifierPattern.MatchString(request.PolicyEvidenceID) {
		return ErrInvalidContract
	}
	return nil
}

func ParseEnableRequest(body []byte) (EnableRequest, error) {
	var request EnableRequest
	if parseStrict(body, &request) != nil || ValidateEnableRequest(request) != nil {
		return EnableRequest{}, ErrInvalidContract
	}
	return request, nil
}

type Result struct {
	Candidate         Candidate  `json:"candidate"`
	ReplacedCandidate *Candidate `json:"replaced_candidate,omitempty"`
	RestoredCandidate *Candidate `json:"restored_candidate,omitempty"`
	Binding           *Binding   `json:"binding,omitempty"`
	Replayed          bool       `json:"replayed"`
}

type Binding struct {
	SchemaVersion           string                      `json:"schema_version"`
	OrganizationID          string                      `json:"organization_id"`
	Plane                   identityprofile.AccessPlane `json:"access_plane"`
	ProviderID              string                      `json:"provider_id"`
	ProviderVersion         uint64                      `json:"provider_version"`
	Version                 uint64                      `json:"version"`
	PreviousProviderID      string                      `json:"previous_provider_id"`
	PreviousProviderVersion uint64                      `json:"previous_provider_version"`
	PreviousSource          RouteSource                 `json:"previous_source,omitempty"`
	ActivatedAt             time.Time                   `json:"activated_at"`
	RollbackExpiresAt       time.Time                   `json:"rollback_expires_at"`
}

func ValidateBinding(binding Binding) error {
	if binding.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(binding.OrganizationID) != nil ||
		(binding.Plane != identityprofile.PlaneAdministration && binding.Plane != identityprofile.PlaneUser) ||
		!identifierPattern.MatchString(binding.ProviderID) || binding.ProviderVersion == 0 || binding.Version == 0 ||
		!identifierPattern.MatchString(binding.PreviousProviderID) || binding.PreviousProviderVersion == 0 ||
		binding.ProviderID == binding.PreviousProviderID || !canonicalTime(binding.ActivatedAt) ||
		!canonicalTime(binding.RollbackExpiresAt) || !binding.RollbackExpiresAt.After(binding.ActivatedAt) ||
		binding.RollbackExpiresAt.Sub(binding.ActivatedAt) > MaximumRollbackWindow {
		return ErrInvalidContract
	}
	previousSource := binding.PreviousSource
	if previousSource == "" {
		if binding.PreviousProviderID == InstalledManagedLocalProviderID {
			previousSource = RouteInstalledBaseline
		} else {
			previousSource = RouteExternalCandidate
		}
	}
	if (previousSource == RouteInstalledBaseline && binding.PreviousProviderID != InstalledManagedLocalProviderID) ||
		(previousSource == RouteExternalCandidate && binding.PreviousProviderID == InstalledManagedLocalProviderID) ||
		(previousSource != RouteInstalledBaseline && previousSource != RouteExternalCandidate) {
		return ErrInvalidContract
	}
	return nil
}

type RollbackRequest struct {
	SchemaVersion                   string `json:"schema_version"`
	RequestID                       string `json:"request_id"`
	ProviderID                      string `json:"provider_id"`
	ExpectedProviderVersion         uint64 `json:"expected_provider_version"`
	ExpectedBindingVersion          uint64 `json:"expected_binding_version"`
	ExpectedPreviousProviderID      string `json:"expected_previous_provider_id"`
	ExpectedPreviousProviderVersion uint64 `json:"expected_previous_provider_version"`
}

func ValidateRollbackRequest(request RollbackRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProviderID) || request.ExpectedProviderVersion == 0 ||
		request.ExpectedBindingVersion == 0 || !identifierPattern.MatchString(request.ExpectedPreviousProviderID) ||
		request.ExpectedPreviousProviderVersion == 0 || request.ProviderID == request.ExpectedPreviousProviderID {
		return ErrInvalidContract
	}
	return nil
}

// Store is the one persistence seam for private browser and approved automation
// adapters. Implementations must revalidate Authority inside the same tenant
// transaction and provide exact idempotency and expected-version behavior.
type Store interface {
	ListCandidates(context.Context, Authority, identityprofile.AccessPlane) ([]Candidate, error)
	GetCandidate(context.Context, Authority, string) (Candidate, error)
	GetPolicyEvidence(context.Context, Authority, string) (PolicyEvidence, error)
	LookupTestResult(context.Context, Authority, TestRequest) (Result, bool, error)
	CreateCandidate(context.Context, Authority, CreateRequest, string) (Result, error)
	RecordTest(context.Context, Authority, TestRequest, TestProof) (Result, error)
	RecordPolicyEvidence(context.Context, Authority, PolicyEvidence) (PolicyEvidenceResult, error)
	EnableCandidate(context.Context, Authority, EnableRequest) (Result, error)
	RollbackCandidate(context.Context, Authority, RollbackRequest) (Result, error)
}

// Tester owns the provider-specific authentication ceremony. It returns only
// the minimized proof; raw tokens, assertions and credentials cannot cross this
// seam.
type Tester interface {
	TestProvider(context.Context, Candidate, TestRequest) (TestProof, error)
}

// Service is the single domain entry point used by private browser and approved
// automation adapters. Transport-specific authentication and replay controls
// happen before this service; persistence repeats authority checks atomically.
type Service struct {
	store  Store
	tester Tester
}

func NewService(store Store, tester Tester) (*Service, error) {
	if store == nil || tester == nil {
		return nil, ErrUnavailable
	}
	return &Service{store: store, tester: tester}, nil
}

func (service *Service) List(ctx context.Context, authority Authority, plane identityprofile.AccessPlane) ([]Candidate, error) {
	if service == nil || ValidateAuthority(authority) != nil ||
		(plane != identityprofile.PlaneAdministration && plane != identityprofile.PlaneUser) {
		return nil, ErrForbidden
	}
	candidates, err := service.store.ListCandidates(ctx, authority, plane)
	if err != nil || len(candidates) > 64 || !sort.SliceIsSorted(candidates, func(i, j int) bool {
		return candidates[i].ProviderID < candidates[j].ProviderID
	}) {
		return nil, closedStoreError(err)
	}
	result := make([]Candidate, len(candidates))
	for index, candidate := range candidates {
		if ValidateCandidate(candidate) != nil || candidate.OrganizationID != authority.Principal.OrganizationID || candidate.Plane != plane ||
			(index > 0 && candidates[index-1].ProviderID == candidate.ProviderID) {
			return nil, ErrUnavailable
		}
		result[index] = candidate.DefensiveCopy()
	}
	return result, nil
}

func (service *Service) Get(ctx context.Context, authority Authority, providerID string) (Candidate, error) {
	if service == nil || ValidateAuthority(authority) != nil || !identifierPattern.MatchString(providerID) {
		return Candidate{}, ErrForbidden
	}
	candidate, err := service.store.GetCandidate(ctx, authority, providerID)
	if err != nil || ValidateCandidate(candidate) != nil || candidate.OrganizationID != authority.Principal.OrganizationID ||
		candidate.ProviderID != providerID {
		return Candidate{}, closedStoreError(err)
	}
	return candidate.DefensiveCopy(), nil
}

func (service *Service) Create(ctx context.Context, authority Authority, request CreateRequest) (Result, error) {
	if service == nil {
		return Result{}, ErrUnavailable
	}
	if ValidateAuthority(authority) != nil {
		return Result{}, ErrForbidden
	}
	if ValidateCreateRequest(request) != nil {
		return Result{}, ErrInvalidContract
	}
	digest, err := ConfigurationDigest(request.Configuration)
	if err != nil {
		return Result{}, ErrInvalidContract
	}
	result, err := service.store.CreateCandidate(ctx, authority, request, digest)
	if err != nil || !createdResultMatches(result, authority, request, digest) {
		return Result{}, closedStoreError(err)
	}
	result.Candidate = result.Candidate.DefensiveCopy()
	return result, nil
}

func (service *Service) Test(ctx context.Context, authority Authority, request TestRequest) (Result, error) {
	if service == nil {
		return Result{}, ErrUnavailable
	}
	if ValidateAuthority(authority) != nil {
		return Result{}, ErrForbidden
	}
	if ValidateTestRequest(request) != nil {
		return Result{}, ErrInvalidContract
	}
	if replay, found, err := service.store.LookupTestResult(ctx, authority, request); err != nil || found {
		if err != nil {
			return Result{}, closedStoreError(err)
		}
		if !replay.Replayed || ValidateCandidate(replay.Candidate) != nil ||
			replay.Candidate.OrganizationID != authority.Principal.OrganizationID ||
			replay.Candidate.ProviderID != request.ProviderID || replay.Candidate.LatestTestID != request.TestID {
			return Result{}, ErrConflict
		}
		replay.Candidate = replay.Candidate.DefensiveCopy()
		return replay, nil
	}
	candidate, err := service.store.GetCandidate(ctx, authority, request.ProviderID)
	if err != nil || ValidateCandidate(candidate) != nil || candidate.OrganizationID != authority.Principal.OrganizationID ||
		candidate.ProviderID != request.ProviderID || candidate.Version != request.ExpectedProviderVersion ||
		(candidate.State != StateDraft && candidate.State != StateStaged && candidate.State != StateTested) {
		return Result{}, closedStoreError(err)
	}
	proof, err := service.tester.TestProvider(ctx, candidate.DefensiveCopy(), request)
	if err != nil || !proofMatchesCandidate(proof, candidate, request, authority.RequestedAt) {
		return Result{}, ErrUnavailable
	}
	result, err := service.store.RecordTest(ctx, authority, request, proof)
	if err != nil || ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != candidate.OrganizationID ||
		result.Candidate.ProviderID != candidate.ProviderID || result.Candidate.DisplayName != candidate.DisplayName ||
		result.Candidate.Plane != candidate.Plane || result.Candidate.ConfigurationDigest != candidate.ConfigurationDigest ||
		!configurationEqual(result.Candidate.Configuration, candidate.Configuration) || result.Candidate.CreatedAt != candidate.CreatedAt ||
		result.Candidate.State != StateTested || result.Candidate.LatestTestID != request.TestID ||
		result.Candidate.Version != candidate.Version+1 || result.Candidate.UpdatedAt != authority.RequestedAt {
		return Result{}, closedStoreError(err)
	}
	result.Candidate = result.Candidate.DefensiveCopy()
	return result, nil
}

func (service *Service) Enable(ctx context.Context, authority Authority, request EnableRequest) (Result, error) {
	if service == nil {
		return Result{}, ErrUnavailable
	}
	if ValidateAuthority(authority) != nil {
		return Result{}, ErrForbidden
	}
	if ValidateEnableRequest(request) != nil {
		return Result{}, ErrInvalidContract
	}
	result, err := service.store.EnableCandidate(ctx, authority, request)
	if err != nil || ValidateCandidate(result.Candidate) != nil ||
		result.Candidate.OrganizationID != authority.Principal.OrganizationID || result.Candidate.ProviderID != request.ProviderID ||
		result.Candidate.State != StateActive || result.Candidate.LatestTestID != request.TestID ||
		result.Candidate.Version != request.ExpectedProviderVersion+1 || (!result.Replayed && result.Candidate.UpdatedAt != authority.RequestedAt) ||
		result.Binding == nil || ValidateBinding(*result.Binding) != nil ||
		result.Binding.OrganizationID != authority.Principal.OrganizationID || result.Binding.ProviderID != request.ProviderID ||
		result.Binding.ProviderVersion != result.Candidate.Version || result.Binding.Plane != result.Candidate.Plane ||
		result.Binding.PreviousProviderID != request.ExpectedCurrentProviderID || !enablePreviousMatches(result, request) {
		return Result{}, closedStoreError(err)
	}
	result.Candidate = result.Candidate.DefensiveCopy()
	if result.ReplacedCandidate != nil {
		value := result.ReplacedCandidate.DefensiveCopy()
		result.ReplacedCandidate = &value
	}
	binding := *result.Binding
	result.Binding = &binding
	return result, nil
}

func (service *Service) Rollback(ctx context.Context, authority Authority, request RollbackRequest) (Result, error) {
	if service == nil {
		return Result{}, ErrUnavailable
	}
	if ValidateAuthority(authority) != nil {
		return Result{}, ErrForbidden
	}
	if ValidateRollbackRequest(request) != nil {
		return Result{}, ErrInvalidContract
	}
	result, err := service.store.RollbackCandidate(ctx, authority, request)
	if err != nil || ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != authority.Principal.OrganizationID ||
		result.Candidate.ProviderID != request.ProviderID || result.Candidate.State != StateDisabled ||
		result.Candidate.Version != request.ExpectedProviderVersion+1 || result.Binding == nil ||
		ValidateBinding(*result.Binding) != nil || result.Binding.ProviderID != request.ExpectedPreviousProviderID ||
		!rollbackRestoredMatches(result, request) ||
		result.Binding.Version != request.ExpectedBindingVersion+1 || result.Binding.Plane != result.Candidate.Plane {
		return Result{}, closedStoreError(err)
	}
	result.Candidate = result.Candidate.DefensiveCopy()
	if result.RestoredCandidate != nil {
		value := result.RestoredCandidate.DefensiveCopy()
		result.RestoredCandidate = &value
	}
	binding := *result.Binding
	result.Binding = &binding
	return result, nil
}

func enablePreviousMatches(result Result, request EnableRequest) bool {
	if request.ExpectedCurrentProviderID == InstalledManagedLocalProviderID {
		return result.Binding.PreviousProviderVersion == request.ExpectedCurrentProviderVersion && result.ReplacedCandidate == nil
	}
	return result.Binding.PreviousProviderVersion == request.ExpectedCurrentProviderVersion+1 &&
		result.Binding.PreviousSource == RouteExternalCandidate && result.ReplacedCandidate != nil &&
		ValidateCandidate(*result.ReplacedCandidate) == nil && result.ReplacedCandidate.ProviderID == request.ExpectedCurrentProviderID &&
		result.ReplacedCandidate.State == StateDisabled && result.ReplacedCandidate.Version == request.ExpectedCurrentProviderVersion+1
}

func rollbackRestoredMatches(result Result, request RollbackRequest) bool {
	if request.ExpectedPreviousProviderID == InstalledManagedLocalProviderID {
		return result.Binding.ProviderVersion == request.ExpectedPreviousProviderVersion && result.RestoredCandidate == nil
	}
	return result.Binding.ProviderVersion == request.ExpectedPreviousProviderVersion+1 && result.RestoredCandidate != nil &&
		ValidateCandidate(*result.RestoredCandidate) == nil && result.RestoredCandidate.ProviderID == request.ExpectedPreviousProviderID &&
		result.RestoredCandidate.State == StateActive && result.RestoredCandidate.Version == request.ExpectedPreviousProviderVersion+1
}

func ConfigurationDigest(configuration Configuration) (string, error) {
	if ValidateConfiguration(configuration) != nil {
		return "", ErrInvalidContract
	}
	body, err := json.Marshal(configuration)
	if err != nil {
		return "", ErrInvalidContract
	}
	return contentdigest.Compute(body, contentdigest.SHA3_384)
}

func createdResultMatches(result Result, authority Authority, request CreateRequest, digest string) bool {
	candidate := result.Candidate
	return ValidateCandidate(candidate) == nil && candidate.OrganizationID == authority.Principal.OrganizationID &&
		candidate.ProviderID == request.ProviderID && candidate.DisplayName == request.DisplayName && candidate.Plane == request.Plane &&
		candidate.State == StateDraft && candidate.ConfigurationDigest == digest &&
		configurationEqual(candidate.Configuration, request.Configuration) &&
		(result.Replayed || (candidate.CreatedAt == authority.RequestedAt && candidate.UpdatedAt == authority.RequestedAt))
}

func proofMatchesCandidate(proof TestProof, candidate Candidate, request TestRequest, requestedAt time.Time) bool {
	if ValidateTestProof(proof) != nil || proof.TestID != request.TestID || proof.OrganizationID != candidate.OrganizationID ||
		proof.ProviderID != candidate.ProviderID || proof.ProviderVersion != candidate.Version ||
		proof.ConfigurationDigest != candidate.ConfigurationDigest || proof.Plane != candidate.Plane ||
		proof.IdentityProfile != candidate.Configuration.IdentityProfile || proof.ExternalGroupID != candidate.Configuration.ExternalGroupID ||
		proof.TestedAt != requestedAt || proof.AuthenticatedAt.After(requestedAt) {
		return false
	}
	if candidate.Configuration.IdentityProfile == identityprofile.IdentityLDAP {
		return candidate.Configuration.Directory != nil && proof.Issuer == "" && proof.ACR == "" && proof.Strength == webaccess.StrengthAAL1 &&
			len(proof.AMR) == 1 && proof.AMR[0] == "pwd" && proof.DirectoryStableIDKind == directoryidentity.StableIDKind(candidate.Configuration.Directory.StableIDKind) &&
			proof.DirectoryGroupIDKind == directoryidentity.StableEntryUUID && requestedAt.Sub(proof.AuthenticatedAt) <= MaximumTestProofAge
	}
	return proof.Issuer == candidate.Configuration.AuthorityURL && proof.ACR == candidate.Configuration.RequiredACR &&
		containsAll(proof.AMR, candidate.Configuration.RequiredAMR) && proof.Strength == expectedStrength(candidate.Configuration.Assurance) &&
		requestedAt.Sub(proof.AuthenticatedAt) <= time.Duration(candidate.Configuration.MaximumAuthAgeSecs)*time.Second
}

// ValidateTestProofAgainstCandidate exposes the exact persistence boundary
// check without exposing any provider credential or raw authentication object.
func ValidateTestProofAgainstCandidate(proof TestProof, candidate Candidate, request TestRequest, requestedAt time.Time) error {
	if !proofMatchesCandidate(proof, candidate, request, requestedAt) {
		return ErrInvalidContract
	}
	return nil
}

func configurationEqual(left, right Configuration) bool {
	leftBody, leftErr := json.Marshal(left)
	rightBody, rightErr := json.Marshal(right)
	return leftErr == nil && rightErr == nil && bytes.Equal(leftBody, rightBody)
}

func expectedStrength(assurance identityprofile.AssurancePolicy) webaccess.AuthenticationStrength {
	switch assurance {
	case identityprofile.AssuranceBaseline:
		return webaccess.StrengthAAL1
	case identityprofile.AssuranceEnhanced:
		return webaccess.StrengthAAL2
	case identityprofile.AssuranceHigh:
		return webaccess.StrengthAAL3
	default:
		return ""
	}
}

func containsAll(values, required []string) bool {
	for _, want := range required {
		index := sort.SearchStrings(values, want)
		if index == len(values) || values[index] != want {
			return false
		}
	}
	return true
}

func closedStoreError(err error) error {
	if errors.Is(err, ErrConflict) {
		return ErrConflict
	}
	if errors.Is(err, ErrForbidden) {
		return ErrForbidden
	}
	return ErrUnavailable
}

func parseStrict(body []byte, target any) error {
	if len(body) == 0 || len(body) > MaximumRequestBytes || !utf8.Valid(body) {
		return ErrInvalidContract
	}
	// encoding/json otherwise accepts repeated keys and case-insensitive fields.
	// Validate the exact request shape before decoding any authoritative command.
	shape := json.NewDecoder(bytes.NewReader(body))
	shape.UseNumber()
	if exactRequestValue(shape, reflect.TypeOf(target), 0) != nil {
		return ErrInvalidContract
	}
	if _, err := shape.Token(); err != io.EOF {
		return ErrInvalidContract
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if decoder.Decode(target) != nil || decoder.Decode(&struct{}{}) != io.EOF {
		return ErrInvalidContract
	}
	return nil
}

func exactRequestValue(decoder *json.Decoder, typ reflect.Type, depth int) error {
	if depth > 16 {
		return ErrInvalidContract
	}
	for typ.Kind() == reflect.Pointer {
		typ = typ.Elem()
	}
	token, err := decoder.Token()
	if err != nil || token == nil {
		return ErrInvalidContract
	}
	switch typ.Kind() {
	case reflect.Struct:
		if token != json.Delim('{') {
			return ErrInvalidContract
		}
		fields := make(map[string]reflect.Type)
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			name := strings.Split(field.Tag.Get("json"), ",")[0]
			if field.IsExported() && name != "" && name != "-" {
				fields[name] = field.Type
			}
		}
		seen := make(map[string]bool)
		for decoder.More() {
			key, err := decoder.Token()
			if err != nil {
				return ErrInvalidContract
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return ErrInvalidContract
			}
			fieldType, ok := fields[name]
			if !ok {
				return ErrInvalidContract
			}
			seen[name] = true
			if exactRequestValue(decoder, fieldType, depth+1) != nil {
				return ErrInvalidContract
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return ErrInvalidContract
		}
	case reflect.Slice:
		if token != json.Delim('[') {
			return ErrInvalidContract
		}
		for decoder.More() {
			if exactRequestValue(decoder, typ.Elem(), depth+1) != nil {
				return ErrInvalidContract
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return ErrInvalidContract
		}
	case reflect.String:
		if _, ok := token.(string); !ok {
			return ErrInvalidContract
		}
	case reflect.Uint, reflect.Uint8, reflect.Uint16, reflect.Uint32, reflect.Uint64:
		if _, ok := token.(json.Number); !ok {
			return ErrInvalidContract
		}
	case reflect.Bool:
		if _, ok := token.(bool); !ok {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

func validCandidateChronology(candidate Candidate) bool {
	validOptional := func(value *time.Time) bool {
		return value == nil || (canonicalTime(*value) && !value.Before(candidate.CreatedAt) && !value.After(candidate.UpdatedAt))
	}
	if !validOptional(candidate.ActivatedAt) || !validOptional(candidate.DisabledAt) || !validOptional(candidate.RevokedAt) {
		return false
	}
	switch candidate.State {
	case StateDraft, StateStaged, StateTested:
		return candidate.ActivatedAt == nil && candidate.DisabledAt == nil && candidate.RevokedAt == nil
	case StateActive:
		return candidate.ActivatedAt != nil && candidate.DisabledAt == nil && candidate.RevokedAt == nil
	case StateDisabled:
		return candidate.ActivatedAt != nil && candidate.DisabledAt != nil && candidate.RevokedAt == nil &&
			!candidate.DisabledAt.Before(*candidate.ActivatedAt)
	case StateRevoked:
		return candidate.RevokedAt != nil && candidate.DisabledAt == nil &&
			(candidate.ActivatedAt == nil || !candidate.RevokedAt.Before(*candidate.ActivatedAt))
	default:
		return false
	}
}

func validHTTPSURL(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil &&
		parsed.Fragment == "" && !strings.Contains(parsed.Host, "@")
}

func validSubject(value string) bool {
	return boundedText(value, 1, 512) && strings.TrimSpace(value) == value
}

func boundedText(value string, minimum, maximum int) bool {
	if !utf8.ValidString(value) || len(value) < minimum || len(value) > maximum || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) || character == '\u007f' {
			return false
		}
	}
	return true
}

func canonicalStrings(values []string, minimum, maximum, maximumLength int) bool {
	if len(values) < minimum || len(values) > maximum || !sort.StringsAreSorted(values) {
		return false
	}
	for index, value := range values {
		if !boundedText(value, 1, maximumLength) || (index > 0 && values[index-1] == value) {
			return false
		}
	}
	return true
}

func knownRequirement(value PolicyRequirement) bool {
	return value == RequirementFreshAssurance || value == RequirementSecondSubject ||
		value == RequirementDualApproval || value == RequirementChangeWindow
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0
}
