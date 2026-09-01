// Package identityactivationruntime composes the one-use production identity
// activation transaction behind an isolated private-browser handler. It opens
// no listener and owns no bootstrap capability custody.
package identityactivationruntime

import (
	"context"
	"errors"
	"net/http"
	"sync"
	"time"

	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

type Store interface {
	ResolveProductionIdentityContract(context.Context, string) (identityprofile.Contract, error)
	ActivateProductionIdentity(context.Context, identityactivation.ActivationRequest) (identityactivation.Result, error)
}

type Config struct {
	PrivateOrigin     string
	Authority         identityactivation.PrivateBrowserAuthority
	MaximumConcurrent int
}

type Dependencies struct {
	Store Store
	Now   func() time.Time
}

type Composition struct {
	Handler http.Handler
}

type workflow struct {
	store     Store
	authority identityactivation.PrivateBrowserAuthority
	mu        sync.Mutex
}

func New(ctx context.Context, config Config, dependencies Dependencies) (*Composition, error) {
	if dependencies.Store == nil || dependencies.Now == nil ||
		identityactivation.ValidatePrivateBrowserAuthority(config.Authority) != nil || ctx == nil {
		return nil, errors.New("production identity activation composition: invalid authority")
	}
	if err := requireSetupRoute(ctx, dependencies.Store, config.Authority.OrganizationID); err != nil {
		return nil, errors.New("production identity activation composition: setup route unavailable")
	}
	flow := &workflow{store: dependencies.Store, authority: config.Authority}
	handler, err := webbff.NewProductionIdentityActivationHandler(webbff.ProductionIdentityActivationHandlerConfig{
		SchemaVersion: webbff.ProductionIdentityActivationHandlerSchemaVersion, PrivateOrigin: config.PrivateOrigin,
		OrganizationID: config.Authority.OrganizationID, PrivateOnly: true, MaximumConcurrent: config.MaximumConcurrent},
		flow, dependencies.Now)
	if err != nil {
		return nil, errors.New("production identity activation composition: handler unavailable")
	}
	mux, err := webbff.NewPrivateProductionIdentityActivationMux(handler)
	if err != nil {
		return nil, errors.New("production identity activation composition: private mux unavailable")
	}
	return &Composition{Handler: mux}, nil
}

func (*workflow) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: localmanaged.AdapterName, Class: webaccess.ClassProduction}
}

func (flow *workflow) Activate(ctx context.Context, organizationID string, capability webaccess.OpaqueValue,
	requestedAt time.Time) (identityactivation.Result, error) {
	if flow == nil || organizationID != flow.authority.OrganizationID || requestedAt.IsZero() || requestedAt.Location() != time.UTC {
		return identityactivation.Result{}, identityactivation.ErrInvalidContract
	}
	// The process mutex serializes an ordinary double-submit so it never manufactures two
	// different idempotency envelopes. PostgreSQL remains the cross-process
	// authority and closes competing replicas transactionally.
	flow.mu.Lock()
	defer flow.mu.Unlock()
	if err := requireSetupRoute(ctx, flow.store, organizationID); err != nil {
		return identityactivation.Result{}, identityactivation.ErrConflict
	}
	request, err := flow.authority.Bind(capability, requestedAt)
	if err != nil {
		return identityactivation.Result{}, err
	}
	result, err := flow.store.ActivateProductionIdentity(ctx, request)
	if err != nil || result.Replayed {
		if err == nil {
			err = identityactivation.ErrConflict
		}
		return identityactivation.Result{}, err
	}
	return result, nil
}

func requireSetupRoute(ctx context.Context, store Store, organizationID string) error {
	contract, err := store.ResolveProductionIdentityContract(ctx, organizationID)
	if err != nil {
		return err
	}
	routes, err := identityprofile.AllowedRouteClasses(contract)
	if err != nil || len(routes) != 1 || routes[0] != identityprofile.RouteSetup {
		return identityactivation.ErrConflict
	}
	return nil
}

var _ webbff.ProductionIdentityActivationWorkflow = (*workflow)(nil)
