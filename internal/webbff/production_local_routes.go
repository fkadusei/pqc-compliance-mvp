package webbff

import (
	"errors"
	"net/http"

	"github.com/example/pqcscan/internal/identityprofile"
)

const ProductionLocalRouteSchemaVersion = "1.0.0"

type ProductionLocalRouteID string

const (
	RouteManagedLogin            ProductionLocalRouteID = "MANAGED_LOGIN"
	RouteManagedPasswordChange   ProductionLocalRouteID = "MANAGED_PASSWORD_CHANGE"
	RouteManagedRecoveryComplete ProductionLocalRouteID = "MANAGED_RECOVERY_COMPLETE"
	RouteManagedRecoveryBegin    ProductionLocalRouteID = "MANAGED_RECOVERY_BEGIN"
	RouteManagedDisable          ProductionLocalRouteID = "MANAGED_ADMIN_DISABLE"
	RouteManagedRemove           ProductionLocalRouteID = "MANAGED_ADMIN_REMOVE"
)

type CapabilityHandoff string

const (
	HandoffNone               CapabilityHandoff = "NONE"
	HandoffPrivateOneTimeFile CapabilityHandoff = "PRIVATE_ONE_TIME_FILE"
)

type ProductionLocalRoute struct {
	SchemaVersion         string
	ID                    ProductionLocalRouteID
	Method                string
	Path                  string
	Plane                 identityprofile.AccessPlane
	PrivateOnly           bool
	SessionRequired       bool
	CSRFRequired          bool
	FormIntentRequired    bool
	CurrentPasswordStepUp bool
	CapabilityHandoff     CapabilityHandoff
	MaximumBodyBytes      int64
}

func ProductionLocalRoutes(binding identityprofile.PlaneBinding) ([]ProductionLocalRoute, error) {
	set := identityprofile.DeploymentBindings{SchemaVersion: identityprofile.AccessPlaneSchemaVersion,
		Bindings: []identityprofile.PlaneBinding{binding}}
	if identityprofile.ValidateDeploymentBindings(set) != nil || binding.Profile.PrimaryIdentity != identityprofile.IdentityLocalManaged ||
		binding.Profile.Activation != identityprofile.ActivationProductionActive {
		return nil, errors.New("production local routes: incompatible access-plane binding")
	}
	private := binding.Plane == identityprofile.PlaneAdministration
	routes := []ProductionLocalRoute{
		managedRoute(RouteManagedLogin, "/auth/local-managed/login", binding.Plane, private, false, false, true, false, HandoffNone),
		managedRoute(RouteManagedPasswordChange, "/auth/local-managed/password", binding.Plane, private, true, true, true, true, HandoffNone),
		managedRoute(RouteManagedRecoveryComplete, "/auth/local-managed/recovery/complete", binding.Plane, private, false, false, true, false, HandoffNone),
	}
	if binding.Plane == identityprofile.PlaneAdministration {
		routes = append(routes,
			managedRoute(RouteManagedRecoveryBegin, "/admin/local-managed/recovery/begin", binding.Plane, true, true, true, true, true, HandoffPrivateOneTimeFile),
			managedRoute(RouteManagedDisable, "/admin/local-managed/accounts/disable", binding.Plane, true, true, true, true, true, HandoffNone),
			managedRoute(RouteManagedRemove, "/admin/local-managed/accounts/remove", binding.Plane, true, true, true, true, true, HandoffNone))
	}
	if ValidateProductionLocalRoutes(routes) != nil {
		return nil, errors.New("production local routes: generated route set is invalid")
	}
	return append([]ProductionLocalRoute(nil), routes...), nil
}

func managedRoute(id ProductionLocalRouteID, path string, plane identityprofile.AccessPlane, private, session, csrf, form, stepUp bool,
	handoff CapabilityHandoff) ProductionLocalRoute {
	return ProductionLocalRoute{SchemaVersion: ProductionLocalRouteSchemaVersion, ID: id, Method: http.MethodPost,
		Path: path, Plane: plane, PrivateOnly: private, SessionRequired: session, CSRFRequired: csrf,
		FormIntentRequired: form, CurrentPasswordStepUp: stepUp, CapabilityHandoff: handoff, MaximumBodyBytes: maximumLocalFormBytes}
}

func ValidateProductionLocalRoutes(routes []ProductionLocalRoute) error {
	if len(routes) != 3 && len(routes) != 6 {
		return errors.New("production local routes: incomplete set")
	}
	seen := map[ProductionLocalRouteID]struct{}{}
	for _, route := range routes {
		if route.SchemaVersion != ProductionLocalRouteSchemaVersion || route.Method != http.MethodPost || route.Path == "" ||
			route.MaximumBodyBytes != maximumLocalFormBytes || !route.FormIntentRequired ||
			(route.Plane != identityprofile.PlaneAdministration && route.Plane != identityprofile.PlaneUser) ||
			(route.CSRFRequired && !route.SessionRequired) || (route.CurrentPasswordStepUp && !route.SessionRequired) ||
			(route.Plane == identityprofile.PlaneAdministration && !route.PrivateOnly) ||
			(route.CapabilityHandoff != HandoffNone && (route.ID != RouteManagedRecoveryBegin || !route.PrivateOnly)) {
			return errors.New("production local routes: invalid control combination")
		}
		if _, duplicate := seen[route.ID]; duplicate {
			return errors.New("production local routes: duplicate route")
		}
		seen[route.ID] = struct{}{}
	}
	if len(routes) == 3 && routes[0].Plane != identityprofile.PlaneUser {
		return errors.New("production local routes: reduced set is not user plane")
	}
	if len(routes) == 6 && routes[0].Plane != identityprofile.PlaneAdministration {
		return errors.New("production local routes: expanded set is not administration plane")
	}
	return nil
}
