// Package manageduserruntime composes the production managed-local ordinary
// user browser boundary without opening a listener or registering any private
// administration handler.
package manageduserruntime

import (
	"errors"
	"net/http"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/manageduser"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

type Config struct {
	OrganizationID      string
	PublicOrigin        string
	Binding             identityprofile.PlaneBinding
	FormTTL             time.Duration
	MaximumPendingForms int
	MaximumConcurrent   int
	SessionPolicy       webaccess.SessionPolicy
	ReturnRoute         string
}

type Dependencies struct {
	Store     *postgres.Store
	Provider  *localmanaged.Provider
	Passwords *localmanaged.Service
	Now       func() time.Time
}

type Composition struct {
	Handler http.Handler
}

func New(config Config, dependencies Dependencies) (*Composition, error) {
	if dependencies.Store == nil || dependencies.Provider == nil || dependencies.Passwords == nil ||
		dependencies.Now == nil || webaccess.ValidateOrganizationID(config.OrganizationID) != nil ||
		config.Binding.Plane != identityprofile.PlaneUser ||
		config.Binding.Profile.Deployment != identityprofile.DeploymentProductionUser ||
		config.Binding.Profile.PrimaryIdentity != identityprofile.IdentityLocalManaged ||
		config.Binding.Profile.Activation != identityprofile.ActivationProductionActive ||
		config.MaximumPendingForms < 1 || config.MaximumPendingForms > 1000 {
		return nil, errors.New("production managed-user composition: invalid authority")
	}
	forms := &postgres.ManagedUserFormStore{Store: dependencies.Store, OrganizationID: config.OrganizationID,
		MaximumPending: config.MaximumPendingForms}
	users, err := manageduser.NewService(dependencies.Store, dependencies.Passwords)
	if err != nil {
		return nil, errors.New("production managed-user composition: activation unavailable")
	}
	handler, err := webbff.NewProductionManagedUserHandler(webbff.ProductionManagedUserHandlerConfig{
		SchemaVersion: webbff.ProductionManagedUserHandlerSchemaVersion, PublicOrigin: config.PublicOrigin,
		OrganizationID: config.OrganizationID, Binding: config.Binding, FormTTL: config.FormTTL,
		MaximumConcurrent: config.MaximumConcurrent, SessionPolicy: config.SessionPolicy, ReturnRoute: config.ReturnRoute},
		webbff.ProductionManagedUserHandlerDependencies{Forms: forms, Provider: dependencies.Provider,
			Activator: users, Sessions: dependencies.Store, Locator: dependencies.Store, Now: dependencies.Now})
	if err != nil {
		return nil, errors.New("production managed-user composition: handler unavailable")
	}
	routes, err := webbff.ProductionLocalRoutes(config.Binding)
	if err != nil {
		return nil, errors.New("production managed-user composition: routes unavailable")
	}
	mux, err := webbff.NewPublicProductionManagedUserMux(routes, handler)
	if err != nil {
		return nil, errors.New("production managed-user composition: public mux unavailable")
	}
	return &Composition{Handler: mux}, nil
}
