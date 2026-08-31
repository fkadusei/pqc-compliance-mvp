// Package recoveryruntime composes the production-managed local recovery
// components without opening a listener or weakening their individual trust
// boundaries.
package recoveryruntime

import (
	"errors"
	"net/http"
	"time"

	"github.com/example/pqcscan/internal/capabilityhandoff"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/recoveryissuance"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

type Config struct {
	OrganizationID            string
	PublicOrigin              string
	Binding                   identityprofile.PlaneBinding
	FormTTL                   time.Duration
	MaximumPendingForms       int
	MaximumConcurrent         int
	SessionPolicy             webaccess.SessionPolicy
	PollInterval              time.Duration
	InitialErrorBackoff       time.Duration
	MaximumErrorBackoff       time.Duration
	ShutdownGrace             time.Duration
	ShutdownAbortWait         time.Duration
	ReadinessFailureThreshold int
}

type Dependencies struct {
	Store    *postgres.Store
	Provider *localmanaged.Provider
	Handoff  *capabilityhandoff.Store
	Now      func() time.Time
}

type Composition struct {
	Handler    http.Handler
	Issuer     *webbff.ProductionRecoveryFormIssuer
	Supervisor *recoveryissuance.Supervisor
}

func New(config Config, dependencies Dependencies) (*Composition, error) {
	if dependencies.Store == nil || dependencies.Provider == nil || dependencies.Handoff == nil || dependencies.Now == nil ||
		webaccess.ValidateOrganizationID(config.OrganizationID) != nil || config.Binding.Plane != identityprofile.PlaneAdministration ||
		config.MaximumPendingForms < 1 || config.MaximumPendingForms > 1000 ||
		config.Binding.Profile.Deployment != identityprofile.DeploymentProductionAdmin ||
		config.Binding.Profile.PrimaryIdentity != identityprofile.IdentityLocalManaged ||
		config.Binding.Profile.Activation != identityprofile.ActivationProductionActive {
		return nil, errors.New("production recovery composition: invalid authority")
	}
	forms, err := postgres.NewProductionRecoveryStore(dependencies.Store, config.OrganizationID, config.MaximumPendingForms)
	if err != nil {
		return nil, errors.New("production recovery composition: form authority unavailable")
	}
	sessions, err := webbff.NewProductionRecoverySessionAuthority(webbff.ProductionRecoverySessionConfig{
		OrganizationID: config.OrganizationID, SessionPolicy: config.SessionPolicy}, dependencies.Store, dependencies.Store,
		dependencies.Provider, dependencies.Store)
	if err != nil {
		return nil, errors.New("production recovery composition: session authority unavailable")
	}
	activator := recoveryissuance.ManagedLocalActivator{Provider: dependencies.Provider, Source: forms}
	coordinator, err := recoveryissuance.NewCoordinator(postgres.RecoveryIssuanceLedger{Store: dependencies.Store}, dependencies.Handoff, activator)
	if err != nil {
		return nil, errors.New("production recovery composition: coordinator unavailable")
	}
	workflow, err := recoveryissuance.NewHandlerWorkflow(coordinator, forms, dependencies.Store, dependencies.Provider)
	if err != nil {
		return nil, errors.New("production recovery composition: workflow unavailable")
	}
	handler, err := webbff.NewProductionRecoveryHandler(webbff.ProductionRecoveryHandlerConfig{
		SchemaVersion: webbff.ProductionRecoveryHandlerSchemaVersion, PublicOrigin: config.PublicOrigin,
		OrganizationID: config.OrganizationID, PrivateOnly: true, MaximumConcurrent: config.MaximumConcurrent},
		webbff.ProductionRecoveryHandlerDependencies{Forms: forms, Sessions: sessions, Workflow: workflow, Now: dependencies.Now})
	if err != nil {
		return nil, errors.New("production recovery composition: handler unavailable")
	}
	routes, err := webbff.ProductionLocalRoutes(config.Binding)
	if err != nil {
		return nil, errors.New("production recovery composition: routes unavailable")
	}
	mux, err := webbff.NewPrivateProductionRecoveryMux(routes, handler)
	if err != nil {
		return nil, errors.New("production recovery composition: private mux unavailable")
	}
	reconciler := recoveryissuance.Reconciler{Coordinator: coordinator, Source: dependencies.Store,
		OrganizationID: config.OrganizationID, Limit: config.MaximumPendingForms}
	supervisor, err := recoveryissuance.NewSupervisor(recoveryissuance.SupervisorConfig{Runner: reconciler,
		PollInterval: config.PollInterval, InitialErrorBackoff: config.InitialErrorBackoff,
		MaximumErrorBackoff: config.MaximumErrorBackoff, ShutdownGrace: config.ShutdownGrace,
		ShutdownAbortWait: config.ShutdownAbortWait, ReadinessFailureThreshold: config.ReadinessFailureThreshold})
	if err != nil {
		return nil, errors.New("production recovery composition: supervisor unavailable")
	}
	issuer, err := webbff.NewProductionRecoveryFormIssuer(config.OrganizationID, config.FormTTL, forms, dependencies.Now)
	if err != nil {
		return nil, errors.New("production recovery composition: issuer unavailable")
	}
	return &Composition{Handler: mux, Issuer: issuer, Supervisor: supervisor}, nil
}
