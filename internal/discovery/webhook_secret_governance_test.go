package discovery

import (
	"strings"
	"testing"
	"time"
)

func TestWebhookSecretGovernanceContractsAreClosedAndDigestBound(t *testing.T) {
	now := time.Date(2026, time.August, 22, 12, 0, 0, 0, time.UTC)
	activation := WebhookSecretActivationRequest{SchemaVersion: WebhookSecretGovernanceSchemaVersion,
		RequestID: "activate-001", IntegrationID: "github-main", ExpectedCurrentVersion: 1, Reference: "vaultkvv2://github-main/v8",
		SecretVersion: "v8", ValidUntil: now.Add(30 * 24 * time.Hour), PreviousOverlapSeconds: 3600}
	digest, err := DigestWebhookSecretActivationRequest(activation)
	if err != nil || !strings.HasPrefix(digest, "sha3-384:") {
		t.Fatalf("activation digest=%q error=%v", digest, err)
	}
	changed := activation
	changed.SecretVersion = "v9"
	changedDigest, err := DigestWebhookSecretActivationRequest(changed)
	if err != nil || changedDigest == digest {
		t.Fatalf("changed activation digest=%q error=%v", changedDigest, err)
	}

	active := WebhookSecretReference{Reference: activation.Reference, Version: activation.SecretVersion,
		NotBefore: now, NotAfter: activation.ValidUntil}
	previous := WebhookSecretReference{Reference: "vaultkvv2://github-main/v7", Version: "v7",
		NotBefore: now.Add(-24 * time.Hour), NotAfter: now.Add(time.Hour)}
	event := WebhookSecretGovernanceEvent{SchemaVersion: WebhookSecretGovernanceSchemaVersion,
		OrganizationID: "org-001", IntegrationID: activation.IntegrationID, GovernanceVersion: 2,
		RequestID: activation.RequestID, State: WebhookSecretActive, Active: &active, Previous: &previous, EffectiveAt: now}
	eventDigest, err := DigestWebhookSecretGovernanceEvent(event)
	if err != nil || !strings.HasPrefix(eventDigest, "sha3-384:") {
		t.Fatalf("event digest=%q error=%v", eventDigest, err)
	}

	revocation := WebhookSecretRevocationRequest{SchemaVersion: WebhookSecretGovernanceSchemaVersion,
		RequestID: "revoke-001", IntegrationID: "github-main", ExpectedCurrentVersion: 2, ReasonCode: WebhookSecretCompromised}
	if digest, err := DigestWebhookSecretRevocationRequest(revocation); err != nil || !strings.HasPrefix(digest, "sha3-384:") {
		t.Fatalf("revocation digest=%q error=%v", digest, err)
	}
}

func TestWebhookSecretGovernanceRejectsUnsafeOrAmbiguousState(t *testing.T) {
	now := time.Date(2026, time.August, 22, 12, 0, 0, 0, time.UTC)
	base := WebhookSecretActivationRequest{SchemaVersion: WebhookSecretGovernanceSchemaVersion,
		RequestID: "activate-001", IntegrationID: "github-main", Reference: "vaultkvv2://github-main/v8",
		SecretVersion: "v8", ValidUntil: now.Add(time.Hour)}
	cases := map[string]WebhookSecretActivationRequest{
		"schema":    func() WebhookSecretActivationRequest { value := base; value.SchemaVersion = "0"; return value }(),
		"request":   func() WebhookSecretActivationRequest { value := base; value.RequestID = "bad request"; return value }(),
		"reference": func() WebhookSecretActivationRequest { value := base; value.Reference = "vault secret"; return value }(),
		"version": func() WebhookSecretActivationRequest {
			value := base
			value.SecretVersion = "bad version"
			return value
		}(),
		"timezone": func() WebhookSecretActivationRequest {
			value := base
			value.ValidUntil = value.ValidUntil.In(time.FixedZone("offset", 3600))
			return value
		}(),
		"overlap": func() WebhookSecretActivationRequest {
			value := base
			value.PreviousOverlapSeconds = MaxWebhookSecretOverlapSeconds + 1
			return value
		}(),
	}
	for name, value := range cases {
		t.Run(name, func(t *testing.T) {
			if ValidateWebhookSecretActivationRequest(value) == nil {
				t.Fatal("unsafe activation accepted")
			}
		})
	}

	active := WebhookSecretReference{Reference: base.Reference, Version: base.SecretVersion, NotBefore: now, NotAfter: base.ValidUntil}
	event := WebhookSecretGovernanceEvent{SchemaVersion: WebhookSecretGovernanceSchemaVersion,
		OrganizationID: "org-001", IntegrationID: base.IntegrationID, GovernanceVersion: 1,
		RequestID: base.RequestID, State: WebhookSecretActive, Active: &active, EffectiveAt: now}
	bad := event
	bad.RevocationReason = WebhookSecretCompromised
	if ValidateWebhookSecretGovernanceEvent(bad) == nil {
		t.Fatal("active event with revocation reason accepted")
	}
	bad = event
	bad.State, bad.Active, bad.RevocationReason = WebhookSecretRevoked, nil, "UNBOUNDED_REASON"
	if ValidateWebhookSecretGovernanceEvent(bad) == nil {
		t.Fatal("unknown revocation reason accepted")
	}
	bad = event
	previous := active
	bad.Previous = &previous
	if ValidateWebhookSecretGovernanceEvent(bad) == nil {
		t.Fatal("duplicate active/previous reference accepted")
	}
}
