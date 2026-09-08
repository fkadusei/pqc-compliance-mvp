package providermanagement

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

type ceremonyAuthenticator struct {
	descriptor webaccess.IdentityProviderDescriptor
	client     string
	assertion  federatedproof.Assertion
	calls      int
	err        error
}

func (a *ceremonyAuthenticator) Descriptor() webaccess.IdentityProviderDescriptor {
	return a.descriptor
}
func (a *ceremonyAuthenticator) ProofClientID() string { return a.client }
func (a *ceremonyAuthenticator) CompleteProof(ctx context.Context, _ webaccess.AuthenticationIntent, _ webaccess.AuthenticationCallback, _ string) (federatedproof.Assertion, error) {
	a.calls++
	if _, ok := ctx.Deadline(); !ok {
		return federatedproof.Assertion{}, errors.New("missing deadline")
	}
	return a.assertion, a.err
}

func ceremonyFixture(t *testing.T) (Candidate, TestRequest, federatedproof.Ceremony, *ceremonyAuthenticator, time.Time) {
	t.Helper()
	now := time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC)
	create := testCreateRequest()
	c := Candidate{SchemaVersion: SchemaVersion, OrganizationID: "org-001", ProviderID: create.ProviderID,
		DisplayName: create.DisplayName, Plane: create.Plane, State: StateDraft, Version: 1,
		Configuration: create.Configuration, ConfigurationDigest: mustConfigurationDigest(t), CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
	r := TestRequest{SchemaVersion: SchemaVersion, RequestID: "test-request", TestID: "test-ceremony", ProviderID: c.ProviderID, ExpectedProviderVersion: 1}
	state, sd, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nd, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, binding, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	v, challenge, _ := webaccess.IssuePKCE()
	payload, _ := webaccess.NewCallbackPayload("ceremony-code-canary")
	ceremony := federatedproof.Ceremony{Intent: webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion,
		ProviderID: c.ProviderID, RequestID: r.TestID, CallbackID: "provider-test", ReturnRouteID: "private-provider-admin",
		State: state, StateDigest: sd, Nonce: nonce, NonceDigest: nd, LoginBinding: binding, CodeVerifier: v,
		CodeChallenge: challenge, RequestedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)},
		Callback: webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: r.TestID,
			Kind: webaccess.CallbackOIDCCode, Payload: payload, State: state, ReceivedAt: now}}
	a := &ceremonyAuthenticator{descriptor: webaccess.IdentityProviderDescriptor{Name: c.ProviderID, Class: webaccess.ClassEvaluation,
		Protocol: webaccess.ProtocolOIDC, Issuer: c.Configuration.AuthorityURL, AuthorizationOrigin: c.Configuration.AuthorityURL},
		client: c.Configuration.RelyingPartyID,
		assertion: federatedproof.Assertion{SchemaVersion: federatedproof.SchemaVersion, ProviderID: c.ProviderID,
			IdentityProfile: c.Configuration.IdentityProfile, Issuer: c.Configuration.AuthorityURL, Subject: "immutable-subject",
			Groups: []string{c.Configuration.ExternalGroupID}, ACR: c.Configuration.RequiredACR,
			AMR: append([]string(nil), c.Configuration.RequiredAMR...), Strength: expectedStrength(c.Configuration.Assurance), AuthenticatedAt: now.Add(-time.Second)}}
	return c, r, ceremony, a, now
}

func TestVerifyCandidateCeremonyProjectsOneSubject(t *testing.T) {
	c, r, ceremony, a, now := ceremonyFixture(t)
	proof, err := VerifyTestCeremony(t.Context(), webaccess.ModeEvaluation, c, r, a, ceremony, now)
	if err != nil || a.calls != 1 || proof.Subject != "immutable-subject" || proof.ExpiresAt != ceremony.Intent.ExpiresAt {
		t.Fatalf("one-subject proof failed: %v", err)
	}
	if ValidateTestProofAgainstCandidate(proof, c, r, now) != nil {
		t.Fatal("invalid domain proof")
	}
	a.assertion.AMR[0] = "changed"
	if proof.AMR[0] == "changed" {
		t.Fatal("shared assertion state")
	}
	body, _ := json.Marshal(proof)
	for _, secret := range []string{"ceremony-code-canary", ceremony.Intent.State.Reveal(), ceremony.Intent.Nonce.Reveal()} {
		if strings.Contains(string(body), secret) {
			t.Fatal("authentication body leaked")
		}
	}
}

func TestVerifyCandidateCeremonyDeniesSubstitution(t *testing.T) {
	for _, name := range []string{"version", "test-id", "provider", "client", "issuer", "protocol", "production", "expired", "future-callback", "group", "subject", "acr", "amr", "strength", "stale", "future-auth", "raw-error", "cancelled"} {
		t.Run(name, func(t *testing.T) {
			c, r, ceremony, a, now := ceremonyFixture(t)
			mode := webaccess.ModeEvaluation
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			switch name {
			case "version":
				r.ExpectedProviderVersion++
			case "test-id":
				r.TestID = "other-test"
			case "provider":
				a.descriptor.Name = "other-provider"
			case "client":
				a.client = "other-client"
			case "issuer":
				a.descriptor.Issuer = "https://other.example"
			case "protocol":
				a.descriptor.Protocol = webaccess.ProtocolSAMLBrokered
			case "production":
				mode = webaccess.ModeProduction
			case "expired":
				now = ceremony.Intent.ExpiresAt
			case "future-callback":
				ceremony.Callback.ReceivedAt = now.Add(time.Second)
			case "group":
				a.assertion.Groups = []string{"wrong-group"}
			case "subject":
				a.assertion.Subject = ""
			case "acr":
				a.assertion.ACR = "wrong-acr"
			case "amr":
				a.assertion.AMR = []string{"wrong-method"}
			case "strength":
				a.assertion.Strength = webaccess.StrengthAAL3
			case "stale":
				a.assertion.AuthenticatedAt = now.Add(-time.Hour)
			case "future-auth":
				a.assertion.AuthenticatedAt = now.Add(time.Second)
			case "raw-error":
				a.err = errors.New("credential-canary")
			case "cancelled":
				cancel()
			}
			proof, err := VerifyTestCeremony(ctx, mode, c, r, a, ceremony, now)
			if err == nil || proof.Subject != "" || strings.Contains(err.Error(), "credential-canary") {
				t.Fatal("unsafe ceremony accepted or leaked")
			}
			switch name {
			case "version", "test-id", "provider", "client", "issuer", "protocol", "production", "expired", "future-callback", "cancelled":
				if a.calls != 0 {
					t.Fatal("rejected authority reached authenticator")
				}
			}
		})
	}
}

func TestVerifyCandidateCeremonySupportsBrokerAndCapsFreshness(t *testing.T) {
	c, r, ceremony, a, now := ceremonyFixture(t)
	c.Configuration.IdentityProfile = identityprofile.IdentitySAMLBrokered
	c.ConfigurationDigest, _ = ConfigurationDigest(c.Configuration)
	a.descriptor.Protocol = webaccess.ProtocolSAMLBrokered
	a.assertion.IdentityProfile = identityprofile.IdentitySAMLBrokered
	a.assertion.AuthenticatedAt = now.Add(-time.Duration(c.Configuration.MaximumAuthAgeSecs)*time.Second + 5*time.Second)
	proof, err := VerifyTestCeremony(t.Context(), webaccess.ModeEvaluation, c, r, a, ceremony, now)
	if err != nil || proof.ExpiresAt != now.Add(5*time.Second) {
		t.Fatalf("broker freshness cap: %v", err)
	}
}
