package credentialbroker

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/example/pqcscan/internal/controlplane"
)

type workloadAuthenticatorFunc func(context.Context, *tls.ConnectionState) (controlplane.Principal, error)

func (function workloadAuthenticatorFunc) AuthenticateWorkload(ctx context.Context,
	state *tls.ConnectionState) (controlplane.Principal, error) {
	return function(ctx, state)
}

func TestMTLSCollectorPeerAuthenticatorAcceptsOnlyRepositoryCollectorRole(t *testing.T) {
	for name, testCase := range map[string]struct {
		principal         controlplane.Principal
		authenticateError error
		wantError         bool
	}{
		"collector": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "collector-001",
			Type: controlplane.PrincipalRepositoryCollector, Roles: []string{controlplane.RoleRepositoryCollector}}},
		"controller": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "controller-001",
			Type: controlplane.PrincipalDiscoveryController, Roles: []string{controlplane.RoleDiscoveryController}}, wantError: true},
		"runner": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "runner-001",
			Type: controlplane.PrincipalRunner, Roles: []string{controlplane.RoleRunner}}, wantError: true},
		"mixed roles": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "collector-001",
			Type: controlplane.PrincipalRepositoryCollector, Roles: []string{controlplane.RoleRepositoryCollector, controlplane.RoleRunner}}, wantError: true},
		"transport failure": {authenticateError: errors.New("private-provider-canary"), wantError: true},
	} {
		t.Run(name, func(t *testing.T) {
			authenticator, err := NewMTLSCollectorPeerAuthenticator(workloadAuthenticatorFunc(
				func(context.Context, *tls.ConnectionState) (controlplane.Principal, error) {
					return testCase.principal, testCase.authenticateError
				}))
			if err != nil {
				t.Fatal(err)
			}
			organizationID, collectorID, err := authenticator.AuthenticateCollector(t.Context(), &tls.ConnectionState{})
			if (err != nil) != testCase.wantError {
				t.Fatalf("organization=%q collector=%q error=%v", organizationID, collectorID, err)
			}
			if !testCase.wantError && (organizationID != "org-001" || collectorID != "collector-001") {
				t.Fatalf("organization=%q collector=%q", organizationID, collectorID)
			}
		})
	}
}
