// Package identityprofile defines the provider-neutral production identity
// selection and bootstrap contract. It performs no authentication, network,
// persistence, secret resolution, or route registration itself.
package identityprofile

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"sort"
)

const (
	SchemaVersion        = "1.1.0"
	MaximumContractBytes = 8 << 10
)

type DeploymentProfile string

const (
	DeploymentLocalEvaluation DeploymentProfile = "local_evaluation"
	DeploymentProductionUser  DeploymentProfile = "production_user"
	DeploymentProductionAdmin DeploymentProfile = "production_admin"
)

type PrimaryIdentityProfile string

const (
	IdentityLocalPasswordEvaluation PrimaryIdentityProfile = "local_password_evaluation_v1"
	IdentityLocalManaged            PrimaryIdentityProfile = "local_managed_v1"
	IdentityOIDC                    PrimaryIdentityProfile = "oidc_v1"
	IdentitySAMLBrokered            PrimaryIdentityProfile = "saml_brokered_v1"
	IdentityLDAP                    PrimaryIdentityProfile = "ldap_v1"
	IdentityActiveDirectory         PrimaryIdentityProfile = "active_directory_v1"
)

type MFAProfile string

const (
	MFANone                              MFAProfile = "none"
	MFAIdentityProvider                  MFAProfile = "identity_provider_mfa_v1"
	MFAIdentityProviderPhishingResistant MFAProfile = "identity_provider_phishing_resistant_v1"
)

type AssurancePolicy string

const (
	AssuranceBaseline AssurancePolicy = "baseline"
	AssuranceEnhanced AssurancePolicy = "enhanced"
	AssuranceHigh     AssurancePolicy = "high_assurance"
)

type ActivationState string

const (
	ActivationEvaluationActive   ActivationState = "EVALUATION_ACTIVE"
	ActivationUninitialized      ActivationState = "UNINITIALIZED"
	ActivationInstallerBootstrap ActivationState = "INSTALLER_BOOTSTRAP"
	ActivationIdentityStaged     ActivationState = "IDENTITY_STAGED"
	ActivationIdentityProven     ActivationState = "IDENTITY_PROVEN"
	ActivationProductionActive   ActivationState = "PRODUCTION_ACTIVE"
)

type RouteClass string

const (
	RouteAdminMutation RouteClass = "ADMIN_MUTATION"
	RouteAdminRead     RouteClass = "ADMIN_READ"
	RouteSetup         RouteClass = "SETUP"
	RouteUserRead      RouteClass = "USER_READ"
)

type Contract struct {
	SchemaVersion   string                 `json:"schema_version"`
	Deployment      DeploymentProfile      `json:"deployment_profile"`
	PrimaryIdentity PrimaryIdentityProfile `json:"primary_identity_profile,omitempty"`
	MFA             MFAProfile             `json:"mfa_profile,omitempty"`
	Assurance       AssurancePolicy        `json:"assurance_policy,omitempty"`
	Activation      ActivationState        `json:"activation_state"`
}

type Catalog struct {
	SchemaVersion     string                   `json:"schema_version"`
	Deployments       []DeploymentProfile      `json:"deployment_profiles"`
	PrimaryIdentities []PrimaryIdentityProfile `json:"primary_identity_profiles"`
	MFAProfiles       []MFAProfile             `json:"mfa_profiles"`
	AssurancePolicies []AssurancePolicy        `json:"assurance_policies"`
	ActivationStates  []ActivationState        `json:"activation_states"`
	RouteClasses      []RouteClass             `json:"route_classes"`
}

func SupportedCatalog() Catalog {
	return Catalog{SchemaVersion: SchemaVersion,
		Deployments: []DeploymentProfile{DeploymentLocalEvaluation, DeploymentProductionAdmin, DeploymentProductionUser},
		PrimaryIdentities: []PrimaryIdentityProfile{IdentityActiveDirectory, IdentityLDAP, IdentityLocalManaged,
			IdentityLocalPasswordEvaluation, IdentityOIDC, IdentitySAMLBrokered},
		MFAProfiles:       []MFAProfile{MFAIdentityProvider, MFAIdentityProviderPhishingResistant, MFANone},
		AssurancePolicies: []AssurancePolicy{AssuranceBaseline, AssuranceEnhanced, AssuranceHigh},
		ActivationStates: []ActivationState{ActivationEvaluationActive, ActivationIdentityProven, ActivationIdentityStaged,
			ActivationInstallerBootstrap, ActivationProductionActive, ActivationUninitialized},
		RouteClasses: []RouteClass{RouteAdminMutation, RouteAdminRead, RouteSetup, RouteUserRead}}
}

func (catalog Catalog) DefensiveCopy() Catalog {
	catalog.Deployments = append([]DeploymentProfile(nil), catalog.Deployments...)
	catalog.PrimaryIdentities = append([]PrimaryIdentityProfile(nil), catalog.PrimaryIdentities...)
	catalog.MFAProfiles = append([]MFAProfile(nil), catalog.MFAProfiles...)
	catalog.AssurancePolicies = append([]AssurancePolicy(nil), catalog.AssurancePolicies...)
	catalog.ActivationStates = append([]ActivationState(nil), catalog.ActivationStates...)
	catalog.RouteClasses = append([]RouteClass(nil), catalog.RouteClasses...)
	return catalog
}

func ParseContract(body []byte) (Contract, error) {
	if len(body) == 0 || len(body) > MaximumContractBytes {
		return Contract{}, errors.New("identity profile: contract is empty or oversized")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var contract Contract
	if decoder.Decode(&contract) != nil || decoder.Decode(&struct{}{}) != io.EOF || ValidateContract(contract) != nil {
		return Contract{}, errors.New("identity profile: contract is invalid")
	}
	return contract, nil
}

func ValidateContract(contract Contract) error {
	if contract.SchemaVersion != SchemaVersion || !knownDeployment(contract.Deployment) || !knownActivation(contract.Activation) {
		return errors.New("identity profile: unsupported contract authority")
	}
	if contract.Deployment == DeploymentLocalEvaluation {
		if contract.Activation != ActivationEvaluationActive || !knownIdentity(contract.PrimaryIdentity) ||
			!knownMFA(contract.MFA) || !knownAssurance(contract.Assurance) || assuranceCompatible(contract) != nil {
			return errors.New("identity profile: invalid evaluation profile")
		}
		return nil
	}
	if contract.Activation == ActivationEvaluationActive {
		return errors.New("identity profile: production selected evaluation activation")
	}
	if contract.Activation == ActivationUninitialized || contract.Activation == ActivationInstallerBootstrap {
		if contract.Deployment != DeploymentProductionAdmin || contract.PrimaryIdentity != "" || contract.MFA != "" || contract.Assurance != "" {
			return errors.New("identity profile: bootstrap contains unproven identity selection")
		}
		return nil
	}
	if contract.Activation == ActivationIdentityStaged || contract.Activation == ActivationIdentityProven {
		if contract.Deployment != DeploymentProductionAdmin || contract.PrimaryIdentity != IdentityLocalManaged ||
			contract.MFA != MFANone || contract.Assurance != AssuranceBaseline {
			return errors.New("identity profile: bootstrap staging requires managed-local administration")
		}
		return nil
	}
	if ValidateProductionProviderProfile(contract.PrimaryIdentity, contract.MFA, contract.Assurance) != nil {
		return errors.New("identity profile: invalid production identity selection")
	}
	return nil
}

// ValidateProductionProviderProfile validates a candidate provider combination
// without granting bootstrap, activation, route, tenant, or session authority.
// Existing private administrators use this seam when staging a later provider;
// installation bootstrap remains managed-local and administration-only.
func ValidateProductionProviderProfile(primary PrimaryIdentityProfile, mfa MFAProfile, assurance AssurancePolicy) error {
	contract := Contract{PrimaryIdentity: primary, MFA: mfa, Assurance: assurance}
	if !knownProductionIdentity(primary) || !knownMFA(mfa) || !knownAssurance(assurance) ||
		assuranceCompatible(contract) != nil {
		return errors.New("identity profile: invalid production provider profile")
	}
	return nil
}

func ValidateTransition(current, next Contract) error {
	if ValidateContract(current) != nil || ValidateContract(next) != nil {
		return errors.New("identity profile: invalid transition contract")
	}
	if current == next {
		return nil
	}
	if current.SchemaVersion != next.SchemaVersion || current.Deployment != next.Deployment ||
		current.Deployment == DeploymentLocalEvaluation {
		return errors.New("identity profile: deployment authority cannot transition")
	}
	want := map[ActivationState]ActivationState{
		ActivationUninitialized:      ActivationInstallerBootstrap,
		ActivationInstallerBootstrap: ActivationIdentityStaged,
		ActivationIdentityStaged:     ActivationIdentityProven,
		ActivationIdentityProven:     ActivationProductionActive,
	}[current.Activation]
	if want == "" || next.Activation != want {
		return errors.New("identity profile: activation transition is not adjacent")
	}
	if current.Activation == ActivationInstallerBootstrap {
		if next.PrimaryIdentity == "" {
			return errors.New("identity profile: staged transition lacks identity")
		}
		return nil
	}
	if current.PrimaryIdentity != next.PrimaryIdentity || current.MFA != next.MFA || current.Assurance != next.Assurance {
		return errors.New("identity profile: proven selection cannot be substituted")
	}
	return nil
}

func AllowedRouteClasses(contract Contract) ([]RouteClass, error) {
	if ValidateContract(contract) != nil {
		return nil, errors.New("identity profile: invalid route authority")
	}
	var routes []RouteClass
	switch contract.Deployment {
	case DeploymentLocalEvaluation:
		routes = []RouteClass{RouteAdminMutation, RouteAdminRead, RouteSetup, RouteUserRead}
	case DeploymentProductionUser:
		if contract.Activation == ActivationProductionActive {
			routes = []RouteClass{RouteUserRead}
		}
	case DeploymentProductionAdmin:
		switch contract.Activation {
		case ActivationInstallerBootstrap, ActivationIdentityStaged, ActivationIdentityProven:
			routes = []RouteClass{RouteSetup}
		case ActivationProductionActive:
			routes = []RouteClass{RouteAdminMutation, RouteAdminRead}
		}
	}
	sort.Slice(routes, func(i, j int) bool { return routes[i] < routes[j] })
	return append([]RouteClass(nil), routes...), nil
}

func assuranceCompatible(contract Contract) error {
	federated := contract.PrimaryIdentity == IdentityOIDC || contract.PrimaryIdentity == IdentitySAMLBrokered
	if !federated && (contract.MFA != MFANone || contract.Assurance != AssuranceBaseline) {
		return errors.New("identity profile: direct identity supports baseline without asserted MFA only")
	}
	if federated && contract.MFA != MFANone && contract.MFA != MFAIdentityProvider &&
		contract.MFA != MFAIdentityProviderPhishingResistant {
		return errors.New("identity profile: unsupported identity-provider assurance")
	}
	switch contract.Assurance {
	case AssuranceBaseline:
		return nil
	case AssuranceEnhanced:
		if contract.MFA != MFAIdentityProvider && contract.MFA != MFAIdentityProviderPhishingResistant {
			return errors.New("identity profile: enhanced assurance requires identity-provider MFA")
		}
	case AssuranceHigh:
		if contract.MFA != MFAIdentityProviderPhishingResistant {
			return errors.New("identity profile: high assurance requires phishing-resistant identity-provider MFA")
		}
	}
	return nil
}

func knownDeployment(value DeploymentProfile) bool {
	return value == DeploymentLocalEvaluation || value == DeploymentProductionUser || value == DeploymentProductionAdmin
}

func knownIdentity(value PrimaryIdentityProfile) bool {
	return value == IdentityLocalPasswordEvaluation || knownProductionIdentity(value)
}

func knownProductionIdentity(value PrimaryIdentityProfile) bool {
	return value == IdentityLocalManaged || value == IdentityOIDC || value == IdentitySAMLBrokered || value == IdentityLDAP || value == IdentityActiveDirectory
}

func knownMFA(value MFAProfile) bool {
	return value == MFANone || value == MFAIdentityProvider || value == MFAIdentityProviderPhishingResistant
}

func knownAssurance(value AssurancePolicy) bool {
	return value == AssuranceBaseline || value == AssuranceEnhanced || value == AssuranceHigh
}

func knownActivation(value ActivationState) bool {
	switch value {
	case ActivationEvaluationActive, ActivationUninitialized, ActivationInstallerBootstrap, ActivationIdentityStaged,
		ActivationIdentityProven, ActivationProductionActive:
		return true
	default:
		return false
	}
}
