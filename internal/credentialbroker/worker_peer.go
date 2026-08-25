package credentialbroker

import (
	"context"
	"crypto/tls"
	"errors"

	"github.com/example/pqcscan/internal/controlplane"
)

// MTLSWorkerPeerAuthenticator reuses the platform's exact certificate,
// fingerprint, SPIFFE, tenant, and role enrollment contract at the remote
// worker credential-broker boundary.
type MTLSWorkerPeerAuthenticator struct {
	workloads controlplane.WorkloadAuthenticator
}

func NewMTLSWorkerPeerAuthenticator(workloads controlplane.WorkloadAuthenticator) (*MTLSWorkerPeerAuthenticator, error) {
	if workloads == nil {
		return nil, errors.New("worker credential broker: workload authenticator is required")
	}
	return &MTLSWorkerPeerAuthenticator{workloads: workloads}, nil
}

func (a *MTLSWorkerPeerAuthenticator) AuthenticateWorker(ctx context.Context,
	state *tls.ConnectionState) (string, string, error) {
	if a == nil || a.workloads == nil {
		return "", "", errors.New("worker credential broker: peer authentication failed")
	}
	principal, err := a.workloads.AuthenticateWorkload(ctx, state)
	if err != nil || principal.Type != controlplane.PrincipalRunner ||
		len(principal.Roles) != 1 || principal.Roles[0] != controlplane.RoleRunner {
		return "", "", errors.New("worker credential broker: peer authentication failed")
	}
	return principal.OrganizationID, principal.Subject, nil
}

var _ WorkerPeerAuthenticator = (*MTLSWorkerPeerAuthenticator)(nil)
