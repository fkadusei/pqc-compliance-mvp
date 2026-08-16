package credentialbroker

import (
	"context"
	"crypto/tls"
	"errors"

	"github.com/example/pqcscan/internal/controlplane"
)

// MTLSCollectorPeerAuthenticator reuses the platform's exact certificate,
// fingerprint, SPIFFE, tenant, and role enrollment contract at the collector
// broker boundary.
type MTLSCollectorPeerAuthenticator struct {
	workloads controlplane.WorkloadAuthenticator
}

func NewMTLSCollectorPeerAuthenticator(workloads controlplane.WorkloadAuthenticator) (*MTLSCollectorPeerAuthenticator, error) {
	if workloads == nil {
		return nil, errors.New("collector credential broker: workload authenticator is required")
	}
	return &MTLSCollectorPeerAuthenticator{workloads: workloads}, nil
}

func (a *MTLSCollectorPeerAuthenticator) AuthenticateCollector(ctx context.Context,
	state *tls.ConnectionState) (string, string, error) {
	if a == nil || a.workloads == nil {
		return "", "", errors.New("collector credential broker: peer authentication failed")
	}
	principal, err := a.workloads.AuthenticateWorkload(ctx, state)
	if err != nil || principal.Type != controlplane.PrincipalRepositoryCollector ||
		len(principal.Roles) != 1 || principal.Roles[0] != controlplane.RoleRepositoryCollector {
		return "", "", errors.New("collector credential broker: peer authentication failed")
	}
	return principal.OrganizationID, principal.Subject, nil
}

var _ CollectorPeerAuthenticator = (*MTLSCollectorPeerAuthenticator)(nil)
