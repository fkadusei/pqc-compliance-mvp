package identityprofile

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
)

func TestContractAcceptsOptionalProductionIdentityAndAssuranceProfiles(t *testing.T) {
	valid := []Contract{
		{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentityLocalPasswordEvaluation,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationEvaluationActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, Activation: ActivationUninitialized},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, Activation: ActivationInstallerBootstrap},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityLocalManaged,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationIdentityStaged},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityLocalManaged,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser, PrimaryIdentity: IdentityOIDC,
			MFA: MFAIdentityProviderPhishingResistant, Assurance: AssuranceHigh, Activation: ActivationProductionActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentitySAMLBrokered,
			MFA: MFAIdentityProvider, Assurance: AssuranceEnhanced, Activation: ActivationProductionActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser, PrimaryIdentity: IdentityLocalManaged,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive},
	}
	for _, contract := range valid {
		if err := ValidateContract(contract); err != nil {
			t.Errorf("contract=%+v error=%v", contract, err)
		}
	}
}

func TestEvaluationCanExplicitlyExerciseEnterpriseIdentityAndMFAProfiles(t *testing.T) {
	profiles := []Contract{
		{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentityOIDC,
			MFA: MFAIdentityProviderPhishingResistant, Assurance: AssuranceHigh, Activation: ActivationEvaluationActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentitySAMLBrokered,
			MFA: MFAIdentityProvider, Assurance: AssuranceEnhanced, Activation: ActivationEvaluationActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentityLDAP,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationEvaluationActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentityActiveDirectory,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationEvaluationActive},
		{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentityLocalManaged,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationEvaluationActive},
	}
	for _, profile := range profiles {
		if err := ValidateContract(profile); err != nil {
			t.Errorf("explicit evaluation profile=%+v error=%v", profile, err)
		}
	}
}

func TestIdentityProviderOwnsMFAAndDirectProvidersRemainBaseline(t *testing.T) {
	for _, provider := range []PrimaryIdentityProfile{IdentityLocalManaged, IdentityLDAP, IdentityActiveDirectory} {
		baseline := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser, PrimaryIdentity: provider,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}
		if err := ValidateContract(baseline); err != nil {
			t.Fatalf("baseline provider=%s error=%v", provider, err)
		}
		for _, mfa := range []MFAProfile{MFAIdentityProvider, MFAIdentityProviderPhishingResistant} {
			candidate := baseline
			candidate.MFA, candidate.Assurance = mfa, AssuranceEnhanced
			if ValidateContract(candidate) == nil {
				t.Fatalf("direct provider=%s accepted asserted IdP MFA=%s", provider, mfa)
			}
		}
	}
	for _, provider := range []PrimaryIdentityProfile{IdentityOIDC, IdentitySAMLBrokered} {
		enhanced := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: provider,
			MFA: MFAIdentityProvider, Assurance: AssuranceEnhanced, Activation: ActivationProductionActive}
		if err := ValidateContract(enhanced); err != nil {
			t.Fatalf("federated enhanced provider=%s error=%v", provider, err)
		}
		high := enhanced
		high.MFA, high.Assurance = MFAIdentityProviderPhishingResistant, AssuranceHigh
		if err := ValidateContract(high); err != nil {
			t.Fatalf("federated high provider=%s error=%v", provider, err)
		}
	}
}

func TestBootstrapIsManagedLocalAndExternalProvidersAreLaterOnly(t *testing.T) {
	for _, provider := range []PrimaryIdentityProfile{IdentityOIDC, IdentitySAMLBrokered, IdentityLDAP, IdentityActiveDirectory} {
		for _, state := range []ActivationState{ActivationIdentityStaged, ActivationIdentityProven} {
			contract := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin,
				PrimaryIdentity: provider, MFA: MFANone, Assurance: AssuranceBaseline, Activation: state}
			if ValidateContract(contract) == nil {
				t.Fatalf("external provider=%s accepted during bootstrap state=%s", provider, state)
			}
		}
		if err := ValidateProductionProviderProfile(provider, MFANone, AssuranceBaseline); err != nil {
			t.Fatalf("later provider=%s rejected: %v", provider, err)
		}
	}
	userBootstrap := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser,
		Activation: ActivationInstallerBootstrap}
	if ValidateContract(userBootstrap) == nil {
		t.Fatal("public user plane accepted installer bootstrap")
	}
	localStaged := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin,
		PrimaryIdentity: IdentityLocalManaged, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationIdentityStaged}
	if err := ValidateContract(localStaged); err != nil {
		t.Fatalf("managed-local bootstrap rejected: %v", err)
	}
}

func TestContractRejectsDowngradeMixedAndContradictoryProfiles(t *testing.T) {
	base := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityLocalManaged,
		MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}
	mutations := map[string]func(*Contract){
		"unknown schema":        func(value *Contract) { value.SchemaVersion = "0.9.0" },
		"legacy schema":         func(value *Contract) { value.SchemaVersion = "1.0.0" },
		"deployment":            func(value *Contract) { value.Deployment = "public_admin" },
		"identity":              func(value *Contract) { value.PrimaryIdentity = "browser_selected" },
		"production evaluation": func(value *Contract) { value.PrimaryIdentity = IdentityLocalPasswordEvaluation },
		"evaluation activation": func(value *Contract) { value.Activation = ActivationEvaluationActive },
		"unknown MFA":           func(value *Contract) { value.MFA = "sms" },
		"unknown assurance":     func(value *Contract) { value.Assurance = "trust_network" },
		"enhanced without MFA":  func(value *Contract) { value.Assurance = AssuranceEnhanced },
		"high generic IdP MFA": func(value *Contract) {
			value.PrimaryIdentity, value.MFA, value.Assurance = IdentityOIDC, MFAIdentityProvider, AssuranceHigh
		},
		"local upstream MFA": func(value *Contract) { value.MFA, value.Assurance = MFAIdentityProvider, AssuranceEnhanced },
		"directory upstream MFA": func(value *Contract) {
			value.PrimaryIdentity, value.MFA, value.Assurance = IdentityLDAP, MFAIdentityProvider, AssuranceEnhanced
		},
		"legacy local WebAuthn": func(value *Contract) { value.MFA, value.Assurance = "webauthn_v1", AssuranceHigh },
		"legacy local TOTP":     func(value *Contract) { value.MFA, value.Assurance = "totp_v1", AssuranceEnhanced },
		"evaluation identity with MFA": func(value *Contract) {
			value.Deployment, value.PrimaryIdentity, value.MFA, value.Assurance, value.Activation = DeploymentLocalEvaluation,
				IdentityLocalPasswordEvaluation, MFAIdentityProvider, AssuranceHigh, ActivationEvaluationActive
		},
		"identity in bootstrap": func(value *Contract) { value.Activation = ActivationInstallerBootstrap },
		"missing staged identity": func(value *Contract) {
			value.PrimaryIdentity, value.MFA, value.Assurance, value.Activation = "", "", "", ActivationIdentityStaged
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := base
			mutate(&candidate)
			if ValidateContract(candidate) == nil {
				t.Fatalf("invalid contract accepted: %+v", candidate)
			}
		})
	}
}

func TestBootstrapTransitionIsAdjacentImmutableAndIdempotent(t *testing.T) {
	uninitialized := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, Activation: ActivationUninitialized}
	bootstrap := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, Activation: ActivationInstallerBootstrap}
	staged := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityLocalManaged,
		MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationIdentityStaged}
	proven := staged
	proven.Activation = ActivationIdentityProven
	active := proven
	active.Activation = ActivationProductionActive
	for _, transition := range [][2]Contract{{uninitialized, bootstrap}, {bootstrap, staged}, {staged, proven}, {proven, active}, {active, active}} {
		if err := ValidateTransition(transition[0], transition[1]); err != nil {
			t.Fatalf("transition=%+v -> %+v error=%v", transition[0], transition[1], err)
		}
	}
	for name, transition := range map[string][2]Contract{
		"skip proof":            {staged, active},
		"backward":              {active, proven},
		"deployment change":     {bootstrap, {SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser, PrimaryIdentity: IdentityOIDC, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationIdentityStaged}},
		"identity substitution": {proven, {SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityOIDC, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}},
	} {
		t.Run(name, func(t *testing.T) {
			if ValidateTransition(transition[0], transition[1]) == nil {
				t.Fatal("unsafe transition accepted")
			}
		})
	}
}

func TestRoutesAreDerivedAndPublicProfileCannotRegisterAdminMutations(t *testing.T) {
	tests := []struct {
		contract Contract
		want     []RouteClass
	}{
		{Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation, PrimaryIdentity: IdentityLocalPasswordEvaluation,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationEvaluationActive},
			[]RouteClass{RouteAdminMutation, RouteAdminRead, RouteSetup, RouteUserRead}},
		{Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser, PrimaryIdentity: IdentityOIDC,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}, []RouteClass{RouteUserRead}},
		{Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, Activation: ActivationInstallerBootstrap}, []RouteClass{RouteSetup}},
		{Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityLocalManaged,
			MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}, []RouteClass{RouteAdminMutation, RouteAdminRead}},
	}
	for _, test := range tests {
		routes, err := AllowedRouteClasses(test.contract)
		if err != nil || !reflect.DeepEqual(routes, test.want) {
			t.Fatalf("contract=%+v routes=%v want=%v error=%v", test.contract, routes, test.want, err)
		}
	}
}

func TestStrictParserBoundsUnknownFieldsTrailingDataAndSecrets(t *testing.T) {
	contract := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin, PrimaryIdentity: IdentityLocalManaged,
		MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationIdentityStaged}
	body, _ := json.Marshal(contract)
	parsed, err := ParseContract(body)
	if err != nil || parsed != contract {
		t.Fatalf("parsed=%+v error=%v", parsed, err)
	}
	for _, invalid := range [][]byte{
		nil,
		append(append([]byte(nil), body...), []byte(` {}`)...),
		[]byte(`{"schema_version":"1.0.0","deployment_profile":"production_admin","activation_state":"UNINITIALIZED","password":"secret-canary"}`),
		bytes.Repeat([]byte("x"), MaximumContractBytes+1),
	} {
		if _, err := ParseContract(invalid); err == nil || strings.Contains(err.Error(), "secret-canary") {
			t.Fatalf("invalid body accepted or leaked: %v", err)
		}
	}
	encoded, _ := json.Marshal(parsed)
	for _, prohibited := range []string{"password", "secret", "token", "endpoint", "network", "organization_id", "role"} {
		if strings.Contains(strings.ToLower(string(encoded)), prohibited) {
			t.Fatalf("contract contains prohibited authority field %q: %s", prohibited, encoded)
		}
	}
}

func TestCatalogIsCanonicalAndDefensivelyCopied(t *testing.T) {
	first := SupportedCatalog()
	second := first.DefensiveCopy()
	second.Deployments[0] = "substituted"
	second.PrimaryIdentities[0] = "substituted"
	again := SupportedCatalog()
	if first.SchemaVersion != SchemaVersion || first.Deployments[0] != again.Deployments[0] ||
		first.PrimaryIdentities[0] != again.PrimaryIdentities[0] {
		t.Fatal("catalog retained mutable caller state")
	}
}

func FuzzParseContract(f *testing.F) {
	f.Add([]byte(`{"schema_version":"1.1.0","deployment_profile":"production_admin","activation_state":"UNINITIALIZED"}`))
	f.Add([]byte(`{"schema_version":"1.1.0","deployment_profile":"local_evaluation","primary_identity_profile":"local_password_evaluation_v1","mfa_profile":"none","assurance_policy":"baseline","activation_state":"EVALUATION_ACTIVE"}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		contract, err := ParseContract(body)
		if err == nil && ValidateContract(contract) != nil {
			t.Fatal("parser returned invalid contract")
		}
	})
}
