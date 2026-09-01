package identityprofile

import (
	"bytes"
	"encoding/json"
	"testing"
)

func TestDeploymentBindingsAllowDifferentExplicitProvidersAcrossPlanes(t *testing.T) {
	bindings := DeploymentBindings{SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{
		{Plane: PlaneAdministration, Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin,
			PrimaryIdentity: IdentityLocalManaged, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}},
		{Plane: PlaneUser, Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser,
			PrimaryIdentity: IdentityOIDC, MFA: MFAIdentityProviderPhishingResistant, Assurance: AssuranceHigh, Activation: ActivationProductionActive}},
	}}
	body, _ := json.Marshal(bindings)
	parsed, err := ParseDeploymentBindings(body)
	if err != nil || ValidateDeploymentBindings(parsed) != nil {
		t.Fatalf("bindings=%+v error=%v", parsed, err)
	}
	parsed.Bindings[0].Profile.PrimaryIdentity = IdentityLDAP
	if bindings.Bindings[0].Profile.PrimaryIdentity != IdentityLocalManaged {
		t.Fatal("access-plane bindings share mutable caller state")
	}
}

func TestDeploymentBindingsAllowManagedLocalBaselineOnBothSeparatedPlanes(t *testing.T) {
	bindings := DeploymentBindings{SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{
		{Plane: PlaneAdministration, Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin,
			PrimaryIdentity: IdentityLocalManaged, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}},
		{Plane: PlaneUser, Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser,
			PrimaryIdentity: IdentityLocalManaged, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}},
	}}
	if err := ValidateDeploymentBindings(bindings); err != nil {
		t.Fatalf("separated managed-local planes error=%v", err)
	}
}

func TestDeploymentBindingsParserRejectsUnknownTrailingAndOversizedInput(t *testing.T) {
	valid := DeploymentBindings{SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{{
		Plane: PlaneUser, Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser,
			PrimaryIdentity: IdentityOIDC, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}}}}
	body, _ := json.Marshal(valid)
	for _, candidate := range [][]byte{
		append(append([]byte(nil), body...), []byte(` {}`)...),
		[]byte(`{"schema_version":"1.0.0","bindings":[],"provider_choice":"browser"}`),
		bytes.Repeat([]byte("x"), MaximumAccessPlaneBytes+1),
	} {
		if _, err := ParseDeploymentBindings(candidate); err == nil {
			t.Fatal("unsafe access-plane document accepted")
		}
	}
}

func TestDeploymentBindingsRejectProviderChoiceInsideOnePlane(t *testing.T) {
	admin := Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionAdmin,
		PrimaryIdentity: IdentityLocalManaged, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}
	tests := map[string]DeploymentBindings{
		"duplicate administration providers": {SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{
			{Plane: PlaneAdministration, Profile: admin}, {Plane: PlaneAdministration, Profile: admin}}},
		"evaluation in production set": {SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{{Plane: PlaneAdministration,
			Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentLocalEvaluation,
				PrimaryIdentity: IdentityOIDC, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationEvaluationActive}}}},
		"user profile on administration plane": {SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{{Plane: PlaneAdministration,
			Profile: Contract{SchemaVersion: SchemaVersion, Deployment: DeploymentProductionUser,
				PrimaryIdentity: IdentityOIDC, MFA: MFANone, Assurance: AssuranceBaseline, Activation: ActivationProductionActive}}}},
		"browser selected plane": {SchemaVersion: AccessPlaneSchemaVersion, Bindings: []PlaneBinding{{Plane: "BROWSER_SELECTED", Profile: admin}}},
	}
	for name, bindings := range tests {
		t.Run(name, func(t *testing.T) {
			if ValidateDeploymentBindings(bindings) == nil {
				t.Fatal("unsafe access-plane binding accepted")
			}
		})
	}
}
