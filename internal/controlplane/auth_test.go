package controlplane

import (
	"context"
	"errors"
	"strings"
	"testing"
)

func TestStaticAuthenticator(t *testing.T) {
	credential := StaticCredential{Token: strings.Repeat("a", 32), Principal: Principal{
		OrganizationID: "org-001", Subject: "user-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin},
	}}
	authenticator, err := NewStaticAuthenticator([]StaticCredential{credential})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := authenticator.Authenticate(context.Background(), credential.Token)
	if err != nil || principal.Subject != credential.Principal.Subject {
		t.Fatalf("valid credential rejected: principal=%+v err=%v", principal, err)
	}
	if _, err := authenticator.Authenticate(context.Background(), strings.Repeat("b", 32)); !errors.Is(err, ErrUnauthenticated) {
		t.Fatalf("invalid credential returned %v", err)
	}
	credential.Principal.Roles[0] = RoleRunner
	principal.Roles[0] = RoleRunner
	again, err := authenticator.Authenticate(context.Background(), credential.Token)
	if err != nil || !again.HasRole(RoleOrganizationAdmin) || again.HasRole(RoleRunner) {
		t.Fatalf("authenticator retained caller-owned role slices: %+v err=%v", again, err)
	}
}

func TestPlatformHealthReaderIsTenantFreeAndExactlyScoped(t *testing.T) {
	token := strings.Repeat("p", 32)
	authenticator, err := NewStaticAuthenticator([]StaticCredential{{Token: token, Principal: Principal{
		Subject: "platform-web-001", Type: PrincipalPlatformHealthReader, Roles: []string{RolePlatformHealthReader},
	}}})
	if err != nil {
		t.Fatal(err)
	}
	principal, err := authenticator.Authenticate(t.Context(), token)
	if err != nil || principal.OrganizationID != "" || !principal.HasRole(RolePlatformHealthReader) {
		t.Fatalf("principal=%+v error=%v", principal, err)
	}
	for name, principal := range map[string]Principal{
		"tenant attached":     {OrganizationID: "org-001", Subject: "platform-web-001", Type: PrincipalPlatformHealthReader, Roles: []string{RolePlatformHealthReader}},
		"organization role":   {Subject: "platform-web-001", Type: PrincipalPlatformHealthReader, Roles: []string{RolePlatformHealthReader, RoleOrganizationAdmin}},
		"reader role on user": {OrganizationID: "org-001", Subject: "user-001", Type: PrincipalUser, Roles: []string{RoleOrganizationAdmin, RolePlatformHealthReader}},
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := NewStaticAuthenticator([]StaticCredential{{Token: token, Principal: principal}}); err == nil {
				t.Fatal("invalid platform authority accepted")
			}
		})
	}
}

func TestStaticAuthenticatorRejectsUnsafeConfiguration(t *testing.T) {
	valid := Principal{OrganizationID: "org-001", Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}
	tests := []struct {
		name        string
		credentials []StaticCredential
	}{
		{"empty", nil},
		{"short token", []StaticCredential{{Token: "short", Principal: valid}}},
		{"surrounding whitespace", []StaticCredential{{Token: " " + strings.Repeat("a", 32), Principal: valid}}},
		{"example token", []StaticCredential{{Token: "replace-with-at-least-32-random-characters", Principal: valid}}},
		{"duplicate", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: valid}, {Token: strings.Repeat("a", 32), Principal: valid}}},
		{"invalid organization", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "bad org", Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner}}}}},
		{"runner without role", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "runner-001", Type: PrincipalRunner}}}},
		{"broker without role", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "broker-001", Type: PrincipalCredentialBroker}}}},
		{"controller without role", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "controller-001", Type: PrincipalDiscoveryController}}}},
		{"controller mixed roles", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "controller-001", Type: PrincipalDiscoveryController, Roles: []string{RoleDiscoveryController, RoleOrganizationAdmin}}}}},
		{"collector without role", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "collector-001", Type: PrincipalRepositoryCollector}}}},
		{"collector mixed roles", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "collector-001", Type: PrincipalRepositoryCollector, Roles: []string{RoleRepositoryCollector, RoleRunner}}}}},
		{"unknown role", []StaticCredential{{Token: strings.Repeat("a", 32), Principal: Principal{OrganizationID: "org-001", Subject: "runner-001", Type: PrincipalRunner, Roles: []string{RoleRunner, "superuser"}}}}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if _, err := NewStaticAuthenticator(test.credentials); err == nil {
				t.Fatal("unsafe authentication configuration accepted")
			}
		})
	}
}

func TestBearerTokenParsing(t *testing.T) {
	token := strings.Repeat("a", 32)
	for _, header := range []string{"Bearer " + token, "bearer " + token} {
		if got, ok := bearerToken(header); !ok || got != token {
			t.Fatalf("valid header rejected: %q", header)
		}
	}
	for _, header := range []string{"", "Basic " + token, "Bearer", "Bearer  " + token, "Bearer " + token + "\n"} {
		if _, ok := bearerToken(header); ok {
			t.Fatalf("invalid header accepted: %q", header)
		}
	}
}
