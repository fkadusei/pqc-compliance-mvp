package webbff

import (
	"net/http"
	"net/http/httptest"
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

func TestPrivateProductionRecoveryRegistrationRequiresExactAdministrationSet(t *testing.T) {
	harness := newRecoveryHandlerHarness(t)
	adminRoutes, _ := ProductionLocalRoutes(managedBinding(identityprofile.PlaneAdministration))
	mux, err := NewPrivateProductionRecoveryMux(adminRoutes, harness.handler)
	if err != nil {
		t.Fatal(err)
	}
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, "https://admin.example.test/admin/local-managed/recovery/begin", nil))
	if response.Code == http.StatusNotFound {
		t.Fatal("private recovery route was not registered")
	}
	unknown := httptest.NewRecorder()
	mux.ServeHTTP(unknown, httptest.NewRequest(http.MethodPost, "https://admin.example.test/admin/local-managed/accounts/remove", nil))
	if unknown.Code != http.StatusNotFound {
		t.Fatalf("unrequested administration route registered: %d", unknown.Code)
	}
	userRoutes, _ := ProductionLocalRoutes(managedBinding(identityprofile.PlaneUser))
	if _, err := NewPrivateProductionRecoveryMux(userRoutes, harness.handler); err == nil {
		t.Fatal("public user-plane route set accepted")
	}
	substituted := append([]ProductionLocalRoute(nil), adminRoutes...)
	substituted[3].Path = "/admin/substituted/recovery"
	if ValidateProductionLocalRoutes(substituted) == nil {
		t.Fatal("substituted recovery route accepted")
	}
	if _, err := NewPrivateProductionRecoveryMux(substituted, harness.handler); err == nil {
		t.Fatal("substituted recovery route accepted")
	}
	reordered := append([]ProductionLocalRoute(nil), adminRoutes...)
	reordered[3], reordered[4] = reordered[4], reordered[3]
	if ValidateProductionLocalRoutes(reordered) == nil {
		t.Fatal("reordered route authority accepted")
	}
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
	if err != nil || len(routes) != 4 {
		t.Fatalf("routes=%v error=%v", routes, err)
	}
	for _, route := range routes {
		if route.ID == RouteManagedRecoveryBegin || route.ID == RouteManagedDisable || route.ID == RouteManagedRemove || route.Path[:7] == "/admin/" {
			t.Fatalf("user plane received administration route: %+v", route)
		}
	}
	if routes[0].ID != RouteManagedUserActivate || routes[0].Path != "/auth/local-managed/activate" {
		t.Fatalf("ordinary-user activation route missing: %+v", routes)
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
