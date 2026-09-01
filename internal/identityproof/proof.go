// Package identityproof defines the common immutable proof vocabulary and its
// first managed-local profile for showing that a staged human-identity
// configuration was actually exercised before atomic production activation.
// It contains no credential, token, assertion, cookie, recovery capability,
// private material, or route authority.
package identityproof

import (
	"context"
	"errors"
	"regexp"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion   = "1.0.0"
	MaximumProofTTL = 10 * time.Minute
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	accountIDPattern  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

	ErrInvalidContract = errors.New("identity proof: invalid contract")
	ErrConflict        = errors.New("identity proof: conflict")
	ErrUnavailable     = errors.New("identity proof: unavailable")
)

type Kind string

const (
	ProofProviderConfiguration Kind = "PROVIDER_CONFIGURATION"
	ProofAuthentication        Kind = "AUTHENTICATION"
	ProofAdministratorGroup    Kind = "ADMINISTRATOR_GROUP"
	ProofAssurance             Kind = "ASSURANCE"
	ProofRecoveryReadiness     Kind = "RECOVERY_READINESS"
)

type RecoveryProfile string

const (
	RecoveryLocalPeerAdministrator RecoveryProfile = "LOCAL_PEER_ADMINISTRATOR_V1"
)

type Receipt struct {
	Kind       Kind      `json:"kind"`
	ObservedAt time.Time `json:"observed_at"`
	ExpiresAt  time.Time `json:"expires_at"`
}

type Set struct {
	SchemaVersion             string                                 `json:"schema_version"`
	ProofSetID                string                                 `json:"proof_set_id"`
	RequestID                 string                                 `json:"request_id"`
	OrganizationID            string                                 `json:"organization_id"`
	IdentityProfile           identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	ProviderID                string                                 `json:"provider_id"`
	ProviderConfigVersion     uint64                                 `json:"provider_config_version"`
	ProviderConfigDigest      string                                 `json:"provider_config_digest"`
	GroupID                   string                                 `json:"group_id"`
	GroupVersion              uint64                                 `json:"group_version"`
	MembershipVersion         uint64                                 `json:"membership_version"`
	AccountID                 string                                 `json:"account_id"`
	Subject                   string                                 `json:"subject"`
	CredentialVersion         uint64                                 `json:"credential_version"`
	LifecycleVersion          uint64                                 `json:"lifecycle_version"`
	RevocationVersion         uint64                                 `json:"revocation_version"`
	Strength                  webaccess.AuthenticationStrength       `json:"authentication_strength"`
	MFA                       identityprofile.MFAProfile             `json:"mfa_profile"`
	Assurance                 identityprofile.AssurancePolicy        `json:"assurance_policy"`
	Recovery                  RecoveryProfile                        `json:"recovery_profile"`
	RecoveryAccountID         string                                 `json:"recovery_account_id"`
	RecoverySubject           string                                 `json:"recovery_subject"`
	RecoveryCredentialVersion uint64                                 `json:"recovery_credential_version"`
	RecoveryLifecycleVersion  uint64                                 `json:"recovery_lifecycle_version"`
	RecoveryRevocationVersion uint64                                 `json:"recovery_revocation_version"`
	IssuedAt                  time.Time                              `json:"issued_at"`
	ExpiresAt                 time.Time                              `json:"expires_at"`
	Receipts                  []Receipt                              `json:"receipts"`
}

func ValidateSet(set Set) error {
	algorithm, _, digestErr := contentdigest.Parse(set.ProviderConfigDigest)
	if set.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(set.ProofSetID) ||
		!identifierPattern.MatchString(set.RequestID) || webaccess.ValidateOrganizationID(set.OrganizationID) != nil ||
		set.IdentityProfile != identityprofile.IdentityLocalManaged || !identifierPattern.MatchString(set.ProviderID) ||
		set.ProviderID != localmanaged.AdapterName || set.ProviderConfigVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		set.GroupID != adminauthority.BuiltInGroupID || set.GroupVersion == 0 || set.MembershipVersion == 0 ||
		!accountIDPattern.MatchString(set.AccountID) || !validSubject(set.Subject) || set.CredentialVersion == 0 ||
		set.LifecycleVersion == 0 || set.RevocationVersion == 0 || set.Strength != webaccess.StrengthAAL1 ||
		set.MFA != identityprofile.MFANone || set.Assurance != identityprofile.AssuranceBaseline ||
		set.Recovery != RecoveryLocalPeerAdministrator || !accountIDPattern.MatchString(set.RecoveryAccountID) ||
		!validSubject(set.RecoverySubject) || set.RecoveryAccountID == set.AccountID || set.RecoverySubject == set.Subject ||
		set.RecoveryCredentialVersion == 0 || set.RecoveryLifecycleVersion == 0 || set.RecoveryRevocationVersion == 0 ||
		!canonicalTime(set.IssuedAt) || !canonicalTime(set.ExpiresAt) ||
		!set.ExpiresAt.After(set.IssuedAt) || set.ExpiresAt.Sub(set.IssuedAt) > MaximumProofTTL || len(set.Receipts) != 5 {
		return ErrInvalidContract
	}
	contract := identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: set.IdentityProfile, MFA: set.MFA, Assurance: set.Assurance, Activation: identityprofile.ActivationIdentityProven}
	if identityprofile.ValidateContract(contract) != nil {
		return ErrInvalidContract
	}
	want := []Kind{ProofAdministratorGroup, ProofAssurance, ProofAuthentication, ProofProviderConfiguration, ProofRecoveryReadiness}
	for index, receipt := range set.Receipts {
		if receipt.Kind != want[index] || !canonicalTime(receipt.ObservedAt) || !canonicalTime(receipt.ExpiresAt) ||
			receipt.ObservedAt.After(set.IssuedAt) || receipt.ExpiresAt != set.ExpiresAt {
			return ErrInvalidContract
		}
	}
	return nil
}

func (set Set) DefensiveCopy() Set {
	set.Receipts = append([]Receipt(nil), set.Receipts...)
	return set
}

type LocalManagedRequest struct {
	SchemaVersion                     string
	RequestID                         string
	ProofSetID                        string
	OrganizationID                    string
	ProviderID                        string
	ProviderConfigVersion             uint64
	ProviderConfigDigest              string
	GroupID                           string
	ExpectedGroupVersion              uint64
	ExpectedMembershipVersion         uint64
	AccountID                         string
	Username                          string
	Subject                           string
	ExpectedCredentialVersion         uint64
	ExpectedLifecycleVersion          uint64
	ExpectedRevocationVersion         uint64
	SourceDigest                      string
	Password                          *localmanaged.Password `json:"-"`
	RecoveryAccountID                 string
	RecoveryUsername                  string
	RecoverySubject                   string
	ExpectedRecoveryCredentialVersion uint64
	ExpectedRecoveryLifecycleVersion  uint64
	ExpectedRecoveryRevocationVersion uint64
	RecoverySourceDigest              string
	RecoveryPassword                  *localmanaged.Password `json:"-"`
	MFA                               identityprofile.MFAProfile
	Assurance                         identityprofile.AssurancePolicy
	RequestedAt                       time.Time
	ExpiresAt                         time.Time
}

type Configuration struct {
	SchemaVersion         string
	OrganizationID        string
	IdentityProfile       identityprofile.PrimaryIdentityProfile
	ProviderID            string
	ProviderConfigVersion uint64
	ProviderConfigDigest  string
	MFA                   identityprofile.MFAProfile
	Assurance             identityprofile.AssurancePolicy
	State                 identityprofile.ActivationState
	CreatedAt             time.Time
}

func ValidateConfiguration(configuration Configuration) error {
	algorithm, _, digestErr := contentdigest.Parse(configuration.ProviderConfigDigest)
	if configuration.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(configuration.OrganizationID) != nil ||
		configuration.IdentityProfile != identityprofile.IdentityLocalManaged || configuration.ProviderID != localmanaged.AdapterName ||
		configuration.ProviderConfigVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		configuration.MFA != identityprofile.MFANone || configuration.Assurance != identityprofile.AssuranceBaseline ||
		configuration.State != identityprofile.ActivationIdentityStaged || !canonicalTime(configuration.CreatedAt) {
		return ErrInvalidContract
	}
	return nil
}

type StageConfigurationRequest struct {
	SchemaVersion         string
	RequestID             string
	OrganizationID        string
	IdentityProfile       identityprofile.PrimaryIdentityProfile
	ProviderID            string
	ProviderConfigVersion uint64
	ProviderConfigDigest  string
	MFA                   identityprofile.MFAProfile
	Assurance             identityprofile.AssurancePolicy
	ActorID               string
	RequestedAt           time.Time
}

func ValidateStageConfigurationRequest(request StageConfigurationRequest) error {
	configuration := Configuration{SchemaVersion: request.SchemaVersion, OrganizationID: request.OrganizationID,
		IdentityProfile: request.IdentityProfile, ProviderID: request.ProviderID,
		ProviderConfigVersion: request.ProviderConfigVersion, ProviderConfigDigest: request.ProviderConfigDigest,
		MFA: request.MFA, Assurance: request.Assurance, State: identityprofile.ActivationIdentityStaged, CreatedAt: request.RequestedAt}
	if !identifierPattern.MatchString(request.RequestID) || !identifierPattern.MatchString(request.ActorID) ||
		ValidateConfiguration(configuration) != nil {
		return ErrInvalidContract
	}
	return nil
}

type ConfigurationExpectation struct {
	OrganizationID        string
	IdentityProfile       identityprofile.PrimaryIdentityProfile
	ProviderID            string
	ProviderConfigVersion uint64
	ProviderConfigDigest  string
	MFA                   identityprofile.MFAProfile
	Assurance             identityprofile.AssurancePolicy
}

type ConfigurationResult struct {
	Configuration Configuration
	Replayed      bool
}

func ValidateLocalManagedRequest(request LocalManagedRequest) error {
	algorithm, _, digestErr := contentdigest.Parse(request.ProviderConfigDigest)
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!identifierPattern.MatchString(request.ProofSetID) || webaccess.ValidateOrganizationID(request.OrganizationID) != nil ||
		request.ProviderID != localmanaged.AdapterName || request.ProviderConfigVersion == 0 || digestErr != nil || algorithm != contentdigest.SHA3_384 ||
		request.GroupID != adminauthority.BuiltInGroupID || request.ExpectedGroupVersion == 0 || request.ExpectedMembershipVersion == 0 ||
		!accountIDPattern.MatchString(request.AccountID) || !validSubject(request.Subject) || request.Username == "" ||
		request.ExpectedCredentialVersion == 0 || request.ExpectedLifecycleVersion == 0 || request.ExpectedRevocationVersion == 0 ||
		localmanaged.ValidateSourceDigest(request.SourceDigest) != nil || request.Password == nil ||
		!accountIDPattern.MatchString(request.RecoveryAccountID) || request.RecoveryAccountID == request.AccountID ||
		request.RecoveryUsername == "" || !validSubject(request.RecoverySubject) || request.RecoverySubject == request.Subject ||
		request.ExpectedRecoveryCredentialVersion == 0 || request.ExpectedRecoveryLifecycleVersion == 0 ||
		request.ExpectedRecoveryRevocationVersion == 0 || localmanaged.ValidateSourceDigest(request.RecoverySourceDigest) != nil ||
		request.RecoveryPassword == nil || request.MFA != identityprofile.MFANone ||
		request.Assurance != identityprofile.AssuranceBaseline || !canonicalTime(request.RequestedAt) || !canonicalTime(request.ExpiresAt) ||
		!request.ExpiresAt.After(request.RequestedAt) || request.ExpiresAt.Sub(request.RequestedAt) > MaximumProofTTL {
		return ErrInvalidContract
	}
	return nil
}

type AuthorityRequest struct {
	OrganizationID            string
	GroupID                   string
	ExpectedGroupVersion      uint64
	ExpectedMembershipVersion uint64
	AccountID                 string
	Subject                   string
}

type AuthorityState struct {
	Group                   adminauthority.Group
	Member                  adminauthority.LocalMembership
	RecoveryEligibleMembers uint64
}

func ValidateAuthorityRequest(request AuthorityRequest) error {
	if webaccess.ValidateOrganizationID(request.OrganizationID) != nil || request.GroupID != adminauthority.BuiltInGroupID ||
		request.ExpectedGroupVersion == 0 || request.ExpectedMembershipVersion == 0 ||
		!accountIDPattern.MatchString(request.AccountID) || !validSubject(request.Subject) {
		return ErrInvalidContract
	}
	return nil
}

func ValidateAuthorityState(request AuthorityRequest, state AuthorityState) error {
	if ValidateAuthorityRequest(request) != nil || adminauthority.ValidateGroup(state.Group) != nil ||
		adminauthority.ValidateLocalMembership(state.Member) != nil || state.Group.OrganizationID != request.OrganizationID ||
		state.Group.GroupID != request.GroupID || state.Group.State != adminauthority.GroupStaged ||
		state.Group.Source.Kind != adminauthority.SourceLocalMembership || state.Group.Version != request.ExpectedGroupVersion ||
		state.Group.MembershipVersion != request.ExpectedMembershipVersion || state.Member.OrganizationID != request.OrganizationID ||
		state.Member.GroupID != request.GroupID || state.Member.AccountID != request.AccountID || state.Member.Subject != request.Subject ||
		state.Member.State != adminauthority.MembershipActive || state.RecoveryEligibleMembers == 0 {
		return ErrConflict
	}
	return nil
}

type StagedAuthenticator interface {
	ProveStaged(context.Context, localmanaged.StagedAuthenticationRequest) (localmanaged.StagedAuthenticationResult, error)
}

type AuthorityReader interface {
	ResolveStagedAdministratorProof(context.Context, AuthorityRequest) (AuthorityState, error)
}

type ConfigurationReader interface {
	ResolveStagedIdentityConfiguration(context.Context, ConfigurationExpectation) (Configuration, error)
}

type Recorder interface {
	RecordIdentityProofSet(context.Context, LocalManagedRequest, Set) (Result, error)
}

type Result struct {
	Set      Set
	Replayed bool
}

type RevocationReason string

const (
	RevocationConfigurationChanged RevocationReason = "CONFIGURATION_CHANGED"
	RevocationGroupChanged         RevocationReason = "GROUP_CHANGED"
	RevocationIdentityChanged      RevocationReason = "IDENTITY_CHANGED"
	RevocationOperator             RevocationReason = "OPERATOR_REVOKED"
)

type RevocationRequest struct {
	SchemaVersion  string
	RequestID      string
	OrganizationID string
	ProofSetID     string
	Reason         RevocationReason
	RequestedAt    time.Time
}

type RevocationResult struct{ Replayed bool }

func ValidateRevocationRequest(request RevocationRequest) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		webaccess.ValidateOrganizationID(request.OrganizationID) != nil || !identifierPattern.MatchString(request.ProofSetID) ||
		!knownRevocationReason(request.Reason) || !canonicalTime(request.RequestedAt) {
		return ErrInvalidContract
	}
	return nil
}

type ActivationExpectation struct {
	OrganizationID            string                          `json:"organization_id"`
	ProofSetID                string                          `json:"proof_set_id"`
	ProviderID                string                          `json:"provider_id"`
	ProviderConfigVersion     uint64                          `json:"provider_config_version"`
	ProviderConfigDigest      string                          `json:"provider_config_digest"`
	GroupID                   string                          `json:"group_id"`
	GroupVersion              uint64                          `json:"group_version"`
	MembershipVersion         uint64                          `json:"membership_version"`
	AccountID                 string                          `json:"account_id"`
	Subject                   string                          `json:"subject"`
	CredentialVersion         uint64                          `json:"credential_version"`
	LifecycleVersion          uint64                          `json:"lifecycle_version"`
	RevocationVersion         uint64                          `json:"revocation_version"`
	RecoveryAccountID         string                          `json:"recovery_account_id"`
	RecoverySubject           string                          `json:"recovery_subject"`
	RecoveryCredentialVersion uint64                          `json:"recovery_credential_version"`
	RecoveryLifecycleVersion  uint64                          `json:"recovery_lifecycle_version"`
	RecoveryRevocationVersion uint64                          `json:"recovery_revocation_version"`
	MFA                       identityprofile.MFAProfile      `json:"mfa_profile"`
	Assurance                 identityprofile.AssurancePolicy `json:"assurance_policy"`
}

func ValidateActivationExpectation(expectation ActivationExpectation) error {
	algorithm, _, digestErr := contentdigest.Parse(expectation.ProviderConfigDigest)
	if webaccess.ValidateOrganizationID(expectation.OrganizationID) != nil || !identifierPattern.MatchString(expectation.ProofSetID) ||
		expectation.ProviderID != localmanaged.AdapterName || expectation.ProviderConfigVersion == 0 ||
		digestErr != nil || algorithm != contentdigest.SHA3_384 || expectation.GroupID != adminauthority.BuiltInGroupID ||
		expectation.GroupVersion == 0 || expectation.MembershipVersion == 0 || !accountIDPattern.MatchString(expectation.AccountID) ||
		!validSubject(expectation.Subject) || expectation.CredentialVersion == 0 || expectation.LifecycleVersion == 0 ||
		expectation.RevocationVersion == 0 || !accountIDPattern.MatchString(expectation.RecoveryAccountID) ||
		!validSubject(expectation.RecoverySubject) || expectation.RecoveryAccountID == expectation.AccountID ||
		expectation.RecoverySubject == expectation.Subject || expectation.RecoveryCredentialVersion == 0 ||
		expectation.RecoveryLifecycleVersion == 0 || expectation.RecoveryRevocationVersion == 0 ||
		expectation.MFA != identityprofile.MFANone || expectation.Assurance != identityprofile.AssuranceBaseline {
		return ErrInvalidContract
	}
	return nil
}

func ValidateForActivation(set Set, now time.Time, expectation ActivationExpectation) error {
	if ValidateSet(set) != nil || ValidateActivationExpectation(expectation) != nil || !canonicalTime(now) ||
		now.Before(set.IssuedAt) || !now.Before(set.ExpiresAt) ||
		set.OrganizationID != expectation.OrganizationID || set.ProofSetID != expectation.ProofSetID ||
		set.ProviderID != expectation.ProviderID || set.ProviderConfigVersion != expectation.ProviderConfigVersion ||
		set.ProviderConfigDigest != expectation.ProviderConfigDigest || set.GroupID != expectation.GroupID ||
		set.GroupVersion != expectation.GroupVersion || set.MembershipVersion != expectation.MembershipVersion ||
		set.AccountID != expectation.AccountID || set.Subject != expectation.Subject ||
		set.CredentialVersion != expectation.CredentialVersion || set.LifecycleVersion != expectation.LifecycleVersion ||
		set.RevocationVersion != expectation.RevocationVersion || set.RecoveryAccountID != expectation.RecoveryAccountID ||
		set.RecoverySubject != expectation.RecoverySubject || set.RecoveryCredentialVersion != expectation.RecoveryCredentialVersion ||
		set.RecoveryLifecycleVersion != expectation.RecoveryLifecycleVersion ||
		set.RecoveryRevocationVersion != expectation.RecoveryRevocationVersion ||
		set.MFA != expectation.MFA || set.Assurance != expectation.Assurance {
		return ErrConflict
	}
	return nil
}

type Service struct {
	authenticator StagedAuthenticator
	configuration ConfigurationReader
	authority     AuthorityReader
	recorder      Recorder
}

func NewService(authenticator StagedAuthenticator, configuration ConfigurationReader, authority AuthorityReader, recorder Recorder) (*Service, error) {
	if authenticator == nil || configuration == nil || authority == nil || recorder == nil {
		return nil, ErrUnavailable
	}
	return &Service{authenticator: authenticator, configuration: configuration, authority: authority, recorder: recorder}, nil
}

func (service *Service) ProveLocalManaged(ctx context.Context, request LocalManagedRequest) (Result, error) {
	if service == nil || service.authenticator == nil || service.configuration == nil || service.authority == nil || service.recorder == nil ||
		ValidateLocalManagedRequest(request) != nil {
		return Result{}, ErrInvalidContract
	}
	expectation := ConfigurationExpectation{OrganizationID: request.OrganizationID, IdentityProfile: identityprofile.IdentityLocalManaged,
		ProviderID: request.ProviderID, ProviderConfigVersion: request.ProviderConfigVersion,
		ProviderConfigDigest: request.ProviderConfigDigest, MFA: request.MFA, Assurance: request.Assurance}
	configuration, err := service.configuration.ResolveStagedIdentityConfiguration(ctx, expectation)
	if err != nil || ValidateConfiguration(configuration) != nil || configuration.OrganizationID != expectation.OrganizationID ||
		configuration.IdentityProfile != expectation.IdentityProfile || configuration.ProviderID != expectation.ProviderID ||
		configuration.ProviderConfigVersion != expectation.ProviderConfigVersion ||
		configuration.ProviderConfigDigest != expectation.ProviderConfigDigest || configuration.MFA != expectation.MFA ||
		configuration.Assurance != expectation.Assurance {
		return Result{}, ErrConflict
	}
	authenticated, err := service.authenticator.ProveStaged(ctx, localmanaged.StagedAuthenticationRequest{
		SchemaVersion: localmanaged.SchemaVersion, OrganizationID: request.OrganizationID, AccountID: request.AccountID,
		Username: request.Username, Password: request.Password, SourceDigest: request.SourceDigest,
		ExpectedCredentialVersion: request.ExpectedCredentialVersion, ExpectedLifecycleVersion: request.ExpectedLifecycleVersion,
		ExpectedRevocationVersion: request.ExpectedRevocationVersion, RequestedAt: request.RequestedAt})
	if err != nil || authenticated.ProviderID != request.ProviderID || authenticated.Principal.AccountID != request.AccountID ||
		authenticated.Principal.ApplicationSubject != request.Subject || authenticated.Principal.CredentialVersion != request.ExpectedCredentialVersion ||
		authenticated.Principal.LifecycleVersion != request.ExpectedLifecycleVersion || authenticated.Principal.RevocationVersion != request.ExpectedRevocationVersion ||
		authenticated.Principal.State != localmanaged.AccountStaged || authenticated.Strength != webaccess.StrengthAAL1 {
		return Result{}, webaccess.ErrUnauthenticated
	}
	recoveryAuthenticated, err := service.authenticator.ProveStaged(ctx, localmanaged.StagedAuthenticationRequest{
		SchemaVersion: localmanaged.SchemaVersion, OrganizationID: request.OrganizationID, AccountID: request.RecoveryAccountID,
		Username: request.RecoveryUsername, Password: request.RecoveryPassword, SourceDigest: request.RecoverySourceDigest,
		ExpectedCredentialVersion: request.ExpectedRecoveryCredentialVersion,
		ExpectedLifecycleVersion:  request.ExpectedRecoveryLifecycleVersion,
		ExpectedRevocationVersion: request.ExpectedRecoveryRevocationVersion, RequestedAt: request.RequestedAt})
	if err != nil || recoveryAuthenticated.ProviderID != request.ProviderID ||
		recoveryAuthenticated.Principal.AccountID != request.RecoveryAccountID ||
		recoveryAuthenticated.Principal.ApplicationSubject != request.RecoverySubject ||
		recoveryAuthenticated.Principal.CredentialVersion != request.ExpectedRecoveryCredentialVersion ||
		recoveryAuthenticated.Principal.LifecycleVersion != request.ExpectedRecoveryLifecycleVersion ||
		recoveryAuthenticated.Principal.RevocationVersion != request.ExpectedRecoveryRevocationVersion ||
		recoveryAuthenticated.Principal.State != localmanaged.AccountStaged || recoveryAuthenticated.Strength != webaccess.StrengthAAL1 {
		return Result{}, webaccess.ErrUnauthenticated
	}
	authority, err := service.authority.ResolveStagedAdministratorProof(ctx, AuthorityRequest{OrganizationID: request.OrganizationID,
		GroupID: request.GroupID, ExpectedGroupVersion: request.ExpectedGroupVersion,
		ExpectedMembershipVersion: request.ExpectedMembershipVersion, AccountID: request.AccountID, Subject: request.Subject})
	if err != nil || ValidateAuthorityState(AuthorityRequest{OrganizationID: request.OrganizationID, GroupID: request.GroupID,
		ExpectedGroupVersion: request.ExpectedGroupVersion, ExpectedMembershipVersion: request.ExpectedMembershipVersion,
		AccountID: request.AccountID, Subject: request.Subject}, authority) != nil || authority.Group.Source.ProviderID != request.ProviderID ||
		authority.RecoveryEligibleMembers < 2 {
		return Result{}, ErrConflict
	}
	recoveryAuthorityRequest := AuthorityRequest{OrganizationID: request.OrganizationID, GroupID: request.GroupID,
		ExpectedGroupVersion: request.ExpectedGroupVersion, ExpectedMembershipVersion: request.ExpectedMembershipVersion,
		AccountID: request.RecoveryAccountID, Subject: request.RecoverySubject}
	recoveryAuthority, err := service.authority.ResolveStagedAdministratorProof(ctx, recoveryAuthorityRequest)
	if err != nil || ValidateAuthorityState(recoveryAuthorityRequest, recoveryAuthority) != nil ||
		recoveryAuthority.Group.Source.ProviderID != request.ProviderID || recoveryAuthority.RecoveryEligibleMembers < 2 {
		return Result{}, ErrConflict
	}
	set := newLocalManagedSet(request)
	if ValidateSet(set) != nil {
		return Result{}, ErrInvalidContract
	}
	return service.recorder.RecordIdentityProofSet(ctx, request, set)
}

func newLocalManagedSet(request LocalManagedRequest) Set {
	kinds := []Kind{ProofAdministratorGroup, ProofAssurance, ProofAuthentication, ProofProviderConfiguration, ProofRecoveryReadiness}
	receipts := make([]Receipt, 0, len(kinds))
	for _, kind := range kinds {
		receipts = append(receipts, Receipt{Kind: kind, ObservedAt: request.RequestedAt, ExpiresAt: request.ExpiresAt})
	}
	sort.Slice(receipts, func(i, j int) bool { return receipts[i].Kind < receipts[j].Kind })
	return Set{SchemaVersion: SchemaVersion, ProofSetID: request.ProofSetID, RequestID: request.RequestID,
		OrganizationID: request.OrganizationID, IdentityProfile: identityprofile.IdentityLocalManaged,
		ProviderID: request.ProviderID, ProviderConfigVersion: request.ProviderConfigVersion,
		ProviderConfigDigest: request.ProviderConfigDigest, GroupID: request.GroupID,
		GroupVersion: request.ExpectedGroupVersion, MembershipVersion: request.ExpectedMembershipVersion,
		AccountID: request.AccountID, Subject: request.Subject, CredentialVersion: request.ExpectedCredentialVersion,
		LifecycleVersion: request.ExpectedLifecycleVersion, RevocationVersion: request.ExpectedRevocationVersion,
		Strength: webaccess.StrengthAAL1, MFA: request.MFA, Assurance: request.Assurance,
		Recovery: RecoveryLocalPeerAdministrator, RecoveryAccountID: request.RecoveryAccountID,
		RecoverySubject: request.RecoverySubject, RecoveryCredentialVersion: request.ExpectedRecoveryCredentialVersion,
		RecoveryLifecycleVersion:  request.ExpectedRecoveryLifecycleVersion,
		RecoveryRevocationVersion: request.ExpectedRecoveryRevocationVersion,
		IssuedAt:                  request.RequestedAt, ExpiresAt: request.ExpiresAt, Receipts: receipts}
}

func validSubject(subject string) bool {
	return webaccess.ValidateGovernedPrincipal(webaccess.GovernedPrincipal{OrganizationID: "validation-org", Subject: subject,
		Roles: []webaccess.Role{webaccess.RoleOrganizationAdministrator}, RevocationVersion: 1}) == nil
}

func canonicalTime(value time.Time) bool { return !value.IsZero() && value.Location() == time.UTC }

func knownRevocationReason(reason RevocationReason) bool {
	switch reason {
	case RevocationConfigurationChanged, RevocationGroupChanged, RevocationIdentityChanged, RevocationOperator:
		return true
	default:
		return false
	}
}
