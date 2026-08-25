package credentialbroker

import (
	"context"
	"crypto/tls"
	"errors"
	"testing"

	"github.com/example/pqcscan/internal/controlplane"
)

func TestMTLSWorkerPeerAuthenticatorAcceptsOnlyRunnerRole(t *testing.T) {
	for name, testCase := range map[string]struct {
		principal         controlplane.Principal
		authenticateError error
		wantError         bool
	}{
		"runner": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "runner-001",
			Type: controlplane.PrincipalRunner, Roles: []string{controlplane.RoleRunner}}},
		"collector": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "collector-001",
			Type: controlplane.PrincipalRepositoryCollector, Roles: []string{controlplane.RoleRepositoryCollector}}, wantError: true},
		"broker": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "broker-001",
			Type: controlplane.PrincipalCredentialBroker, Roles: []string{controlplane.RoleCredentialBroker}}, wantError: true},
		"mixed roles": {principal: controlplane.Principal{OrganizationID: "org-001", Subject: "runner-001",
			Type: controlplane.PrincipalRunner, Roles: []string{controlplane.RoleRunner, controlplane.RoleCredentialBroker}}, wantError: true},
		"transport failure": {authenticateError: errors.New("private-provider-canary"), wantError: true},
	} {
		t.Run(name, func(t *testing.T) {
			authenticator, err := NewMTLSWorkerPeerAuthenticator(workloadAuthenticatorFunc(
				func(context.Context, *tls.ConnectionState) (controlplane.Principal, error) {
					return testCase.principal, testCase.authenticateError
				}))
			if err != nil {
				t.Fatal(err)
			}
			organizationID, runnerID, err := authenticator.AuthenticateWorker(t.Context(), &tls.ConnectionState{})
			if (err != nil) != testCase.wantError {
				t.Fatalf("organization=%q runner=%q error=%v", organizationID, runnerID, err)
			}
			if !testCase.wantError && (organizationID != "org-001" || runnerID != "runner-001") {
				t.Fatalf("organization=%q runner=%q", organizationID, runnerID)
			}
		})
	}
}
