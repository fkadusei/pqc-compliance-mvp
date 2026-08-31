package webbff

import (
	"testing"

	"github.com/example/pqcscan/internal/identityprofile"
)

func managedBinding(plane identityprofile.AccessPlane) identityprofile.PlaneBinding {
	deployment := identityprofile.DeploymentProductionUser
	if plane == identityprofile.PlaneAdministration {
		deployment = identityprofile.DeploymentProductionAdmin
	}
	return identityprofile.PlaneBinding{Plane: plane, Profile: identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
		Deployment: deployment, PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}}
}

func TestProductionLocalAdministrationRoutesArePrivateAndControlBound(t *testing.T) {
	routes, err := ProductionLocalRoutes(managedBinding(identityprofile.PlaneAdministration))
	if err != nil || len(routes) != 6 {
		t.Fatalf("routes=%v error=%v", routes, err)
	}
	for _, route := range routes {
		if !route.PrivateOnly || !route.FormIntentRequired || route.MaximumBodyBytes != maximumLocalFormBytes {
			t.Fatalf("administration route lacks private/form/body closure: %+v", route)
		}
		if route.ID == RouteManagedRecoveryBegin && route.CapabilityHandoff != HandoffPrivateOneTimeFile {
			t.Fatal("recovery begin lacks protected one-time handoff")
		}
		if route.ID == RouteManagedPasswordChange || route.ID == RouteManagedRecoveryBegin || route.ID == RouteManagedDisable || route.ID == RouteManagedRemove {
			if !route.SessionRequired || !route.CSRFRequired || !route.CurrentPasswordStepUp {
				t.Fatalf("privileged route lacks session/CSRF/step-up: %+v", route)
			}
		}
	}
}

func TestProductionLocalUserPlaneCannotRegisterAdministrationRoutes(t *testing.T) {
	routes, err := ProductionLocalRoutes(managedBinding(identityprofile.PlaneUser))
	if err != nil || len(routes) != 3 {
		t.Fatalf("routes=%v error=%v", routes, err)
	}
	for _, route := range routes {
		if route.ID == RouteManagedRecoveryBegin || route.ID == RouteManagedDisable || route.ID == RouteManagedRemove || route.Path[:7] == "/admin/" {
			t.Fatalf("user plane received administration route: %+v", route)
		}
	}
}

func TestProductionLocalRoutesRejectEvaluationExternalInactiveAndUnsafeControlSubstitution(t *testing.T) {
	tests := map[string]identityprofile.PlaneBinding{
		"evaluation": {Plane: identityprofile.PlaneAdministration, Profile: identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
			Deployment: identityprofile.DeploymentLocalEvaluation, PrimaryIdentity: identityprofile.IdentityLocalManaged,
			MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationEvaluationActive}},
		"external": func() identityprofile.PlaneBinding {
			value := managedBinding(identityprofile.PlaneAdministration)
			value.Profile.PrimaryIdentity = identityprofile.IdentityOIDC
			return value
		}(),
		"inactive": func() identityprofile.PlaneBinding {
			value := managedBinding(identityprofile.PlaneAdministration)
			value.Profile.Activation = identityprofile.ActivationIdentityProven
			return value
		}(),
	}
	for name, binding := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := ProductionLocalRoutes(binding); err == nil {
				t.Fatal("unsafe route binding accepted")
			}
		})
	}
	routes, _ := ProductionLocalRoutes(managedBinding(identityprofile.PlaneAdministration))
	routes[3].PrivateOnly = false
	if ValidateProductionLocalRoutes(routes) == nil {
		t.Fatal("public recovery capability route accepted")
	}
}
