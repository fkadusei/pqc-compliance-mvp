// Package federatedproof defines a provider-neutral, secret-free production
// staging proof for OIDC and SAML 2.0 identities brokered to OIDC. It creates no
// browser session, account, role, activation, token custody, or fallback.
package federatedproof

import (
	"context"
	"errors"
	"net/url"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion   = "1.0.0"
	MaximumProofTTL = 10 * time.Minute
	MaximumGroups   = 64
	MaximumAMR      = 16
)

const RecoveryExternalDistinctAdministrator = "EXTERNAL_DISTINCT_ADMINISTRATOR_V1"

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	claimNamePattern  = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

	ErrInvalidContract = errors.New("federated identity proof: invalid contract")
	ErrConflict        = errors.New("federated identity proof: conflict")
	ErrUnavailable     = errors.New("federated identity proof: unavailable")
)

func ValidateGroupClaimName(value string) error {
	if !claimNamePattern.MatchString(value) {
		return ErrInvalidContract
	}
	return nil
}

type Configuration struct {
	SchemaVersion         string                                 `json:"schema_version"`
	OrganizationID        string                                 `json:"organization_id"`
	IdentityProfile       identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	ProviderID            string                                 `json:"provider_id"`
	AdapterClass          webaccess.AdapterClass                 `json:"adapter_class"`
	ProviderConfigVersion uint64                                 `json:"provider_config_version"`
	ProviderConfigDigest  string                                 `json:"provider_config_digest"`
	Issuer                string                                 `json:"issuer"`
	ClientID              string                                 `json:"client_id"`
	GroupClaim            string                                 `json:"group_claim"`
	ExternalGroupID       string                                 `json:"external_group_id"`
	RequiredACR           string                                 `json:"required_acr"`
	RequiredAMR           []string                               `json:"required_amr"`
	MFA                   identityprofile.MFAProfile             `json:"mfa_profile"`
	Assurance             identityprofile.AssurancePolicy        `json:"assurance_policy"`
	MaximumAuthAge        time.Duration                          `json:"maximum_authentication_age"`
	CreatedAt             time.Time                              `json:"created_at"`
}

func ValidateConfiguration(configuration Configuration) error {
	algorithm, _, digestErr := contentdigest.Parse(configuration.ProviderConfigDigest)
	contract := identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
		Deployment: identityprofile.DeploymentProductionAdmin, PrimaryIdentity: configuration.IdentityProfile,
		MFA: configuration.MFA, Assurance: configuration.Assurance, Activation: identityprofile.ActivationIdentityStaged}
	if configuration.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(configuration.OrganizationID) != nil ||
		(configuration.IdentityProfile != identityprofile.IdentityOIDC && configuration.IdentityProfile != identityprofile.IdentitySAMLBrokered) ||
		!identifierPattern.MatchString(configuration.ProviderID) ||
		(configuration.AdapterClass != webaccess.ClassEvaluation && configuration.AdapterClass != webaccess.ClassProduction) ||
		configuration.ProviderConfigVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		!validHTTPSIssuer(configuration.Issuer) || !boundedText(configuration.ClientID, 1, 256) ||
		!claimNamePattern.MatchString(configuration.GroupClaim) || !boundedText(configuration.ExternalGroupID, 1, 512) ||
		!boundedText(configuration.RequiredACR, 1, 256) || !canonicalStrings(configuration.RequiredAMR, 1, MaximumAMR, 128) ||
		configuration.MaximumAuthAge < time.Minute || configuration.MaximumAuthAge > MaximumProofTTL ||
		!canonicalTime(configuration.CreatedAt) || identityprofile.ValidateContract(contract) != nil ||
		expectedStrength(configuration.Assurance) == "" ||
		!assuranceMethodsCompatible(configuration.MFA, configuration.Assurance, configuration.RequiredAMR) {
		return ErrInvalidContract
	}
	return nil
}

func (configuration Configuration) DefensiveCopy() Configuration {
	configuration.RequiredAMR = append([]string(nil), configuration.RequiredAMR...)
	return configuration
}

type ConfigurationExpectation struct {
	OrganizationID        string
	IdentityProfile       identityprofile.PrimaryIdentityProfile
	ProviderID            string
	ProviderConfigVersion uint64
	ProviderConfigDigest  string
}

type Assertion struct {
	SchemaVersion   string                                 `json:"schema_version"`
	ProviderID      string                                 `json:"provider_id"`
	IdentityProfile identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	Issuer          string                                 `json:"issuer"`
	Subject         string                                 `json:"subject"`
	Groups          []string                               `json:"groups"`
	ACR             string                                 `json:"acr"`
	AMR             []string                               `json:"amr"`
	AuthenticatedAt time.Time                              `json:"authenticated_at"`
	Strength        webaccess.AuthenticationStrength       `json:"authentication_strength"`
}

func ValidateAssertion(assertion Assertion) error {
	if assertion.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(assertion.ProviderID) ||
		(assertion.IdentityProfile != identityprofile.IdentityOIDC && assertion.IdentityProfile != identityprofile.IdentitySAMLBrokered) ||
		!validHTTPSIssuer(assertion.Issuer) || !validSubject(assertion.Subject) ||
		!canonicalStrings(assertion.Groups, 1, MaximumGroups, 512) || !boundedText(assertion.ACR, 1, 256) ||
		!canonicalStrings(assertion.AMR, 1, MaximumAMR, 128) || !canonicalTime(assertion.AuthenticatedAt) ||
		(assertion.Strength != webaccess.StrengthAAL1 && assertion.Strength != webaccess.StrengthAAL2 && assertion.Strength != webaccess.StrengthAAL3) {
		return ErrInvalidContract
	}
	return nil
}

func (assertion Assertion) DefensiveCopy() Assertion {
	assertion.Groups = append([]string(nil), assertion.Groups...)
	assertion.AMR = append([]string(nil), assertion.AMR...)
	return assertion
}

type Ceremony struct {
	Intent   webaccess.AuthenticationIntent   `json:"-"`
	Callback webaccess.AuthenticationCallback `json:"-"`
}

func ValidateCeremony(ceremony Ceremony) error {
	if webaccess.ValidateAuthenticationIntent(ceremony.Intent) != nil ||
		webaccess.ValidateCallbackAgainstIntent(ceremony.Intent, ceremony.Callback) != nil {
		return ErrInvalidContract
	}
	return nil
}

type Request struct {
	SchemaVersion         string                                 `json:"schema_version"`
	RequestID             string                                 `json:"request_id"`
	ProofSetID            string                                 `json:"proof_set_id"`
	OrganizationID        string                                 `json:"organization_id"`
	IdentityProfile       identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	ProviderID            string                                 `json:"provider_id"`
	ProviderConfigVersion uint64                                 `json:"provider_config_version"`
	ProviderConfigDigest  string                                 `json:"provider_config_digest"`
	GroupID               string                                 `json:"group_id"`
	ExpectedGroupVersion  uint64                                 `json:"expected_group_version"`
	Primary               Ceremony                               `json:"-"`
	Recovery              Ceremony                               `json:"-"`
	RequestedAt           time.Time                              `json:"requested_at"`
	ExpiresAt             time.Time                              `json:"expires_at"`
}

func ValidateRequest(request Request) error {
	algorithm, _, digestErr := contentdigest.Parse(request.ProviderConfigDigest)
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProofSetID) || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		(request.IdentityProfile != identityprofile.IdentityOIDC && request.IdentityProfile != identityprofile.IdentitySAMLBrokered) ||
		!identifierPattern.MatchString(request.ProviderID) || request.ProviderConfigVersion == 0 || digestErr != nil ||
		algorithm != contentdigest.SHA3_384 || request.GroupID != adminauthority.BuiltInGroupID ||
		request.ExpectedGroupVersion == 0 || ValidateCeremony(request.Primary) != nil || ValidateCeremony(request.Recovery) != nil ||
		request.Primary.Intent.ProviderID != request.ProviderID || request.Recovery.Intent.ProviderID != request.ProviderID ||
		request.Primary.Intent.RequestID == request.Recovery.Intent.RequestID ||
		request.Primary.Intent.StateDigest == request.Recovery.Intent.StateDigest ||
		request.Primary.Intent.NonceDigest == request.Recovery.Intent.NonceDigest ||
		!canonicalTime(request.RequestedAt) || !canonicalTime(request.ExpiresAt) ||
		!request.ExpiresAt.After(request.RequestedAt) || request.ExpiresAt.Sub(request.RequestedAt) > MaximumProofTTL {
		return ErrInvalidContract
	}
	return nil
}

type Set struct {
	SchemaVersion           string                                 `json:"schema_version"`
	ProofSetID              string                                 `json:"proof_set_id"`
	RequestID               string                                 `json:"request_id"`
	OrganizationID          string                                 `json:"organization_id"`
	IdentityProfile         identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	ProviderID              string                                 `json:"provider_id"`
	AdapterClass            webaccess.AdapterClass                 `json:"adapter_class"`
	ProviderConfigVersion   uint64                                 `json:"provider_config_version"`
	ProviderConfigDigest    string                                 `json:"provider_config_digest"`
	Issuer                  string                                 `json:"issuer"`
	ClientID                string                                 `json:"client_id"`
	GroupID                 string                                 `json:"group_id"`
	GroupVersion            uint64                                 `json:"group_version"`
	ExternalGroupID         string                                 `json:"external_group_id"`
	ACR                     string                                 `json:"acr"`
	AMR                     []string                               `json:"amr"`
	PrimarySubject          string                                 `json:"primary_subject"`
	RecoverySubject         string                                 `json:"recovery_subject"`
	PrimaryAuthenticatedAt  time.Time                              `json:"primary_authenticated_at"`
	RecoveryAuthenticatedAt time.Time                              `json:"recovery_authenticated_at"`
	Strength                webaccess.AuthenticationStrength       `json:"authentication_strength"`
	MFA                     identityprofile.MFAProfile             `json:"mfa_profile"`
	Assurance               identityprofile.AssurancePolicy        `json:"assurance_policy"`
	RecoveryProfile         string                                 `json:"recovery_profile"`
	IssuedAt                time.Time                              `json:"issued_at"`
	ExpiresAt               time.Time                              `json:"expires_at"`
	Receipts                []identityproof.Receipt                `json:"receipts"`
}

func ValidateSet(set Set) error {
	algorithm, _, digestErr := contentdigest.Parse(set.ProviderConfigDigest)
	if set.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(set.ProofSetID) ||
		!identifierPattern.MatchString(set.RequestID) || webaccess.ValidateOrganizationID(set.OrganizationID) != nil ||
		(set.IdentityProfile != identityprofile.IdentityOIDC && set.IdentityProfile != identityprofile.IdentitySAMLBrokered) ||
		!identifierPattern.MatchString(set.ProviderID) ||
		(set.AdapterClass != webaccess.ClassEvaluation && set.AdapterClass != webaccess.ClassProduction) ||
		set.ProviderConfigVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		!validHTTPSIssuer(set.Issuer) || !boundedText(set.ClientID, 1, 256) ||
		set.GroupID != adminauthority.BuiltInGroupID || set.GroupVersion == 0 ||
		!boundedText(set.ExternalGroupID, 1, 512) || !boundedText(set.ACR, 1, 256) ||
		!canonicalStrings(set.AMR, 1, MaximumAMR, 128) || !validSubject(set.PrimarySubject) ||
		!validSubject(set.RecoverySubject) || set.PrimarySubject == set.RecoverySubject ||
		!canonicalTime(set.PrimaryAuthenticatedAt) || !canonicalTime(set.RecoveryAuthenticatedAt) ||
		set.Strength != expectedStrength(set.Assurance) ||
		set.RecoveryProfile != RecoveryExternalDistinctAdministrator || !canonicalTime(set.IssuedAt) ||
		!canonicalTime(set.ExpiresAt) || !set.ExpiresAt.After(set.IssuedAt) ||
		set.ExpiresAt.Sub(set.IssuedAt) > MaximumProofTTL || len(set.Receipts) != 5 {
		return ErrInvalidContract
	}
	contract := identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
		Deployment: identityprofile.DeploymentProductionAdmin, PrimaryIdentity: set.IdentityProfile,
		MFA: set.MFA, Assurance: set.Assurance, Activation: identityprofile.ActivationIdentityProven}
	if identityprofile.ValidateContract(contract) != nil {
		return ErrInvalidContract
	}
	want := []identityproof.Kind{identityproof.ProofAdministratorGroup, identityproof.ProofAssurance,
		identityproof.ProofAuthentication, identityproof.ProofProviderConfiguration, identityproof.ProofRecoveryReadiness}
	for index, receipt := range set.Receipts {
		if receipt.Kind != want[index] || !canonicalTime(receipt.ObservedAt) || !canonicalTime(receipt.ExpiresAt) ||
			receipt.ObservedAt.After(set.IssuedAt) || receipt.ExpiresAt != set.ExpiresAt {
			return ErrInvalidContract
		}
	}
	return nil
}

func (set Set) DefensiveCopy() Set {
	set.Receipts = append([]identityproof.Receipt(nil), set.Receipts...)
	set.AMR = append([]string(nil), set.AMR...)
	return set
}

type Authenticator interface {
	Descriptor() webaccess.IdentityProviderDescriptor
	ProofClientID() string
	CompleteProof(context.Context, webaccess.AuthenticationIntent, webaccess.AuthenticationCallback, string) (Assertion, error)
}

type ConfigurationReader interface {
	ResolveFederatedConfiguration(context.Context, ConfigurationExpectation) (Configuration, error)
}

type GroupReader interface {
	ResolveFederatedAdministratorGroup(context.Context, string, string, uint64) (adminauthority.Group, error)
}

type Recorder interface {
	LookupFederatedProof(context.Context, Authority) (Result, bool, error)
	RecordFederatedProof(context.Context, Authority, Set) (Result, error)
}

type Authority struct {
	SchemaVersion         string
	RequestID             string
	ProofSetID            string
	OrganizationID        string
	IdentityProfile       identityprofile.PrimaryIdentityProfile
	ProviderID            string
	ProviderConfigVersion uint64
	ProviderConfigDigest  string
	GroupID               string
	ExpectedGroupVersion  uint64
	RequestedAt           time.Time
	ExpiresAt             time.Time
}

type Result struct {
	Set      Set
	Replayed bool
}

type Service struct {
	mode          webaccess.DeploymentMode
	authenticator Authenticator
	configuration ConfigurationReader
	groups        GroupReader
	recorder      Recorder
}

func NewService(mode webaccess.DeploymentMode, authenticator Authenticator, configuration ConfigurationReader,
	groups GroupReader, recorder Recorder) (*Service, error) {
	if (mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) || authenticator == nil ||
		configuration == nil || groups == nil || recorder == nil ||
		webaccess.ValidateIdentityProviderDescriptor(authenticator.Descriptor()) != nil {
		return nil, ErrUnavailable
	}
	wantClass := webaccess.ClassEvaluation
	if mode == webaccess.ModeProduction {
		wantClass = webaccess.ClassProduction
	}
	if authenticator.Descriptor().Class != wantClass {
		return nil, ErrUnavailable
	}
	return &Service{mode: mode, authenticator: authenticator, configuration: configuration,
		groups: groups, recorder: recorder}, nil
}

func (service *Service) Prove(ctx context.Context, request Request) (Result, error) {
	if service == nil || ValidateRequest(request) != nil {
		return Result{}, ErrInvalidContract
	}
	authority := authorityFromRequest(request)
	if result, found, err := service.recorder.LookupFederatedProof(ctx, authority); err != nil || found {
		if err == nil && (!result.Replayed || ValidateSet(result.Set) != nil || !setMatchesAuthority(result.Set, authority)) {
			return Result{}, ErrConflict
		}
		return result, err
	}
	expectation := ConfigurationExpectation{OrganizationID: request.OrganizationID,
		IdentityProfile: request.IdentityProfile, ProviderID: request.ProviderID,
		ProviderConfigVersion: request.ProviderConfigVersion, ProviderConfigDigest: request.ProviderConfigDigest}
	configuration, err := service.configuration.ResolveFederatedConfiguration(ctx, expectation)
	descriptor := service.authenticator.Descriptor()
	if err != nil || ValidateConfiguration(configuration) != nil || !configurationMatches(expectation, configuration) ||
		configuration.AdapterClass != descriptor.Class || descriptor.Name != configuration.ProviderID ||
		descriptor.Issuer != configuration.Issuer || service.authenticator.ProofClientID() != configuration.ClientID ||
		!protocolMatches(configuration.IdentityProfile, descriptor.Protocol) {
		return Result{}, ErrConflict
	}
	wantClass := webaccess.ClassEvaluation
	if service.mode == webaccess.ModeProduction {
		wantClass = webaccess.ClassProduction
	}
	if configuration.AdapterClass != wantClass {
		return Result{}, ErrConflict
	}
	group, err := service.groups.ResolveFederatedAdministratorGroup(ctx, request.OrganizationID, request.GroupID,
		request.ExpectedGroupVersion)
	if err != nil || adminauthority.ValidateGroup(group) != nil || group.OrganizationID != request.OrganizationID ||
		group.GroupID != request.GroupID || group.State != adminauthority.GroupStaged ||
		group.Source.Kind != adminauthority.SourceExternalProviderGroup || group.Source.ProviderID != request.ProviderID ||
		group.Source.ExternalGroupID != configuration.ExternalGroupID || group.Version != request.ExpectedGroupVersion ||
		group.MembershipVersion != 0 {
		return Result{}, ErrConflict
	}
	primary, err := service.authenticator.CompleteProof(ctx, request.Primary.Intent, request.Primary.Callback,
		configuration.GroupClaim)
	if err != nil || validateAssertionForConfiguration(primary, configuration, request.RequestedAt) != nil {
		return Result{}, webaccess.ErrUnauthenticated
	}
	recovery, err := service.authenticator.CompleteProof(ctx, request.Recovery.Intent, request.Recovery.Callback,
		configuration.GroupClaim)
	if err != nil || validateAssertionForConfiguration(recovery, configuration, request.RequestedAt) != nil ||
		primary.Subject == recovery.Subject {
		return Result{}, webaccess.ErrUnauthenticated
	}
	set := newSet(request, configuration, primary, recovery)
	if ValidateSet(set) != nil {
		return Result{}, ErrInvalidContract
	}
	result, err := service.recorder.RecordFederatedProof(ctx, authority, set)
	if err != nil {
		return Result{}, err
	}
	if ValidateSet(result.Set) != nil || !setMatchesAuthority(result.Set, authority) || !reflect.DeepEqual(result.Set, set) {
		return Result{}, ErrConflict
	}
	return result, nil
}

func validateAssertionForConfiguration(assertion Assertion, configuration Configuration, now time.Time) error {
	if ValidateAssertion(assertion) != nil || assertion.ProviderID != configuration.ProviderID ||
		assertion.IdentityProfile != configuration.IdentityProfile || assertion.Issuer != configuration.Issuer ||
		assertion.ACR != configuration.RequiredACR || assertion.Strength != expectedStrength(configuration.Assurance) ||
		!containsAll(assertion.AMR, configuration.RequiredAMR) || !contains(assertion.Groups, configuration.ExternalGroupID) ||
		assertion.AuthenticatedAt.After(now) || now.Sub(assertion.AuthenticatedAt) > configuration.MaximumAuthAge {
		return ErrConflict
	}
	return nil
}

func newSet(request Request, configuration Configuration, primary, recovery Assertion) Set {
	kinds := []identityproof.Kind{identityproof.ProofAdministratorGroup, identityproof.ProofAssurance,
		identityproof.ProofAuthentication, identityproof.ProofProviderConfiguration, identityproof.ProofRecoveryReadiness}
	receipts := make([]identityproof.Receipt, 0, len(kinds))
	for _, kind := range kinds {
		receipts = append(receipts, identityproof.Receipt{Kind: kind, ObservedAt: request.RequestedAt, ExpiresAt: request.ExpiresAt})
	}
	sort.Slice(receipts, func(i, j int) bool { return receipts[i].Kind < receipts[j].Kind })
	return Set{SchemaVersion: SchemaVersion, ProofSetID: request.ProofSetID, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, IdentityProfile: configuration.IdentityProfile,
		ProviderID: configuration.ProviderID, AdapterClass: configuration.AdapterClass,
		ProviderConfigVersion: configuration.ProviderConfigVersion,
		ProviderConfigDigest:  configuration.ProviderConfigDigest, Issuer: configuration.Issuer,
		ClientID: configuration.ClientID,
		GroupID:  request.GroupID, GroupVersion: request.ExpectedGroupVersion,
		ExternalGroupID: configuration.ExternalGroupID, ACR: configuration.RequiredACR,
		AMR: append([]string(nil), configuration.RequiredAMR...), PrimarySubject: primary.Subject,
		RecoverySubject: recovery.Subject, PrimaryAuthenticatedAt: primary.AuthenticatedAt,
		RecoveryAuthenticatedAt: recovery.AuthenticatedAt, Strength: expectedStrength(configuration.Assurance),
		MFA: configuration.MFA, Assurance: configuration.Assurance,
		RecoveryProfile: RecoveryExternalDistinctAdministrator, IssuedAt: request.RequestedAt,
		ExpiresAt: request.ExpiresAt, Receipts: receipts}
}

func authorityFromRequest(request Request) Authority {
	return Authority{SchemaVersion: request.SchemaVersion, RequestID: request.RequestID, ProofSetID: request.ProofSetID,
		OrganizationID: request.OrganizationID, IdentityProfile: request.IdentityProfile, ProviderID: request.ProviderID,
		ProviderConfigVersion: request.ProviderConfigVersion, ProviderConfigDigest: request.ProviderConfigDigest,
		GroupID: request.GroupID, ExpectedGroupVersion: request.ExpectedGroupVersion,
		RequestedAt: request.RequestedAt, ExpiresAt: request.ExpiresAt}
}

func configurationMatches(expectation ConfigurationExpectation, configuration Configuration) bool {
	return configuration.OrganizationID == expectation.OrganizationID &&
		configuration.IdentityProfile == expectation.IdentityProfile && configuration.ProviderID == expectation.ProviderID &&
		configuration.ProviderConfigVersion == expectation.ProviderConfigVersion &&
		configuration.ProviderConfigDigest == expectation.ProviderConfigDigest
}

func protocolMatches(profile identityprofile.PrimaryIdentityProfile, protocol webaccess.IdentityProtocol) bool {
	return (profile == identityprofile.IdentityOIDC && protocol == webaccess.ProtocolOIDC) ||
		(profile == identityprofile.IdentitySAMLBrokered && protocol == webaccess.ProtocolSAMLBrokered)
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

func assuranceMethodsCompatible(mfa identityprofile.MFAProfile, assurance identityprofile.AssurancePolicy,
	methods []string) bool {
	switch assurance {
	case identityprofile.AssuranceBaseline:
		return mfa == identityprofile.MFANone
	case identityprofile.AssuranceEnhanced:
		return (mfa == identityprofile.MFAIdentityProvider ||
			mfa == identityprofile.MFAIdentityProviderPhishingResistant) && contains(methods, "mfa")
	case identityprofile.AssuranceHigh:
		return mfa == identityprofile.MFAIdentityProviderPhishingResistant &&
			contains(methods, "mfa") && contains(methods, "hwk")
	default:
		return false
	}
}

func contains(values []string, want string) bool {
	index := sort.SearchStrings(values, want)
	return index < len(values) && values[index] == want
}

func containsAll(values, required []string) bool {
	for _, value := range required {
		if !contains(values, value) {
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

func boundedText(value string, minimum, maximum int) bool {
	if strings.TrimSpace(value) != value || len(value) < minimum || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func validSubject(value string) bool {
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: "validation-org",
		Subject: value, Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) == nil
}

func validHTTPSIssuer(value string) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.RawQuery == "" &&
		parsed.Fragment == "" && parsed.String() == value
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}

type MemoryRecorder struct {
	maximum int
	mu      sync.Mutex
	byKey   map[string]memoryRecord
	byProof map[string]string
}

type memoryRecord struct {
	authority Authority
	set       Set
}

func NewMemoryRecorder(maximum int) (*MemoryRecorder, error) {
	if maximum < 1 || maximum > 4096 {
		return nil, ErrInvalidContract
	}
	return &MemoryRecorder{maximum: maximum, byKey: make(map[string]memoryRecord), byProof: make(map[string]string)}, nil
}

func (recorder *MemoryRecorder) LookupFederatedProof(_ context.Context, authority Authority) (Result, bool, error) {
	if recorder == nil || ValidateAuthority(authority) != nil {
		return Result{}, false, ErrInvalidContract
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	key := authority.OrganizationID + "\x00" + authority.RequestID
	record, found := recorder.byKey[key]
	if !found {
		return Result{}, false, nil
	}
	if record.authority != authority {
		return Result{}, false, ErrConflict
	}
	return Result{Set: record.set.DefensiveCopy(), Replayed: true}, true, nil
}

func (recorder *MemoryRecorder) RecordFederatedProof(_ context.Context, authority Authority, set Set) (Result, error) {
	if recorder == nil || ValidateAuthority(authority) != nil || ValidateSet(set) != nil ||
		!setMatchesAuthority(set, authority) {
		return Result{}, ErrInvalidContract
	}
	recorder.mu.Lock()
	defer recorder.mu.Unlock()
	key, proofKey := authority.OrganizationID+"\x00"+authority.RequestID,
		authority.OrganizationID+"\x00"+authority.ProofSetID
	if record, found := recorder.byKey[key]; found {
		if record.authority != authority || !reflect.DeepEqual(record.set, set) {
			return Result{}, ErrConflict
		}
		return Result{Set: record.set.DefensiveCopy(), Replayed: true}, nil
	}
	if existing, found := recorder.byProof[proofKey]; found && existing != key {
		return Result{}, ErrConflict
	}
	if len(recorder.byKey) >= recorder.maximum {
		return Result{}, ErrUnavailable
	}
	recorder.byKey[key], recorder.byProof[proofKey] = memoryRecord{authority: authority, set: set.DefensiveCopy()}, key
	return Result{Set: set.DefensiveCopy()}, nil
}

func ValidateAuthority(authority Authority) error {
	request := Request{SchemaVersion: authority.SchemaVersion, RequestID: authority.RequestID,
		ProofSetID: authority.ProofSetID, OrganizationID: authority.OrganizationID,
		IdentityProfile: authority.IdentityProfile, ProviderID: authority.ProviderID,
		ProviderConfigVersion: authority.ProviderConfigVersion, ProviderConfigDigest: authority.ProviderConfigDigest,
		GroupID: authority.GroupID, ExpectedGroupVersion: authority.ExpectedGroupVersion,
		RequestedAt: authority.RequestedAt, ExpiresAt: authority.ExpiresAt}
	algorithm, _, digestErr := contentdigest.Parse(request.ProviderConfigDigest)
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProofSetID) || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		(request.IdentityProfile != identityprofile.IdentityOIDC && request.IdentityProfile != identityprofile.IdentitySAMLBrokered) ||
		!identifierPattern.MatchString(request.ProviderID) || request.ProviderConfigVersion == 0 || digestErr != nil ||
		algorithm != contentdigest.SHA3_384 || request.GroupID != adminauthority.BuiltInGroupID ||
		request.ExpectedGroupVersion == 0 || !canonicalTime(request.RequestedAt) || !canonicalTime(request.ExpiresAt) ||
		!request.ExpiresAt.After(request.RequestedAt) || request.ExpiresAt.Sub(request.RequestedAt) > MaximumProofTTL {
		return ErrInvalidContract
	}
	return nil
}

func setMatchesAuthority(set Set, authority Authority) bool {
	return set.SchemaVersion == authority.SchemaVersion && set.RequestID == authority.RequestID &&
		set.ProofSetID == authority.ProofSetID && set.OrganizationID == authority.OrganizationID &&
		set.IdentityProfile == authority.IdentityProfile && set.ProviderID == authority.ProviderID &&
		set.ProviderConfigVersion == authority.ProviderConfigVersion &&
		set.ProviderConfigDigest == authority.ProviderConfigDigest && set.GroupID == authority.GroupID &&
		set.GroupVersion == authority.ExpectedGroupVersion && set.IssuedAt == authority.RequestedAt &&
		set.ExpiresAt == authority.ExpiresAt
}
