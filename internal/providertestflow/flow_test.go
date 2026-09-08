package providertestflow

import (
	"context"
	"encoding/json"
	"net/url"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type fixture struct {
	candidate              providermanagement.Candidate
	now                    time.Time
	state                  webaccess.CorrelationDigest
	claimed                bool
	exchanges, completions int
	failSave               bool
	failAuth               bool
}

func (f *fixture) ProviderOrganizationID() string { return f.candidate.OrganizationID }
func (f *fixture) ReadProviderTestCandidate(context.Context, webaccess.OpaqueValue, webaccess.OpaqueValue, providermanagement.BrowserCommand, time.Time) (providermanagement.Candidate, error) {
	return f.candidate.DefensiveCopy(), nil
}
func (f *fixture) BeginProviderTestAttempt(_ context.Context, _, _ webaccess.OpaqueValue, _ providermanagement.BrowserCommand, state webaccess.CorrelationDigest, at time.Time) (time.Time, error) {
	f.state = state
	return at.Add(5 * time.Minute), nil
}
func (f *fixture) ClaimProviderTestAttempt(_ context.Context, _, _, state webaccess.OpaqueValue, _ providermanagement.BrowserCommand, _ time.Time) (providermanagement.Candidate, error) {
	if f.claimed || !webaccess.MatchCorrelation(state, f.state) {
		return providermanagement.Candidate{}, providermanagement.ErrConflict
	}
	f.claimed = true
	return f.candidate.DefensiveCopy(), nil
}
func (f *fixture) IssueProviderConfirmation(_ context.Context, _, _ webaccess.OpaqueValue, _ providermanagement.BrowserCommand, at time.Time) (webaccess.OpaqueValue, time.Time, error) {
	v, _, e := webaccess.IssueCorrelation(webaccess.PurposeProviderMutation)
	return v, at.Add(5 * time.Minute), e
}
func (f *fixture) CompleteProviderTestAttempt(_ context.Context, _, _, _, _ webaccess.OpaqueValue, _ providermanagement.BrowserCommand, p providermanagement.TestProof, _ time.Time) (providermanagement.Result, error) {
	f.completions++
	if f.failSave {
		f.failSave = false
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	c := f.candidate.DefensiveCopy()
	c.State = providermanagement.StateTested
	c.Version++
	c.LatestTestID = p.TestID
	c.UpdatedAt = f.now
	return providermanagement.Result{Candidate: c}, nil
}
func (f *fixture) ResolveTestAuthenticator(context.Context, providermanagement.Candidate) (Authenticator, error) {
	return f, nil
}
func (f *fixture) Descriptor() webaccess.IdentityProviderDescriptor {
	return webaccess.IdentityProviderDescriptor{Name: f.candidate.ProviderID, Class: webaccess.ClassEvaluation, Protocol: webaccess.ProtocolOIDC, Issuer: f.candidate.Configuration.AuthorityURL, AuthorizationOrigin: f.candidate.Configuration.AuthorityURL}
}
func (f *fixture) ProofClientID() string { return f.candidate.Configuration.RelyingPartyID }
func (f *fixture) Begin(_ context.Context, i webaccess.AuthenticationIntent) (webaccess.AuthorizationPlan, error) {
	u, _ := webaccess.NewAuthorizationURL(f.candidate.Configuration.AuthorityURL + "/authorize?state=" + url.QueryEscape(i.State.Reveal()))
	return webaccess.AuthorizationPlan{ProviderID: i.ProviderID, RequestID: i.RequestID, AuthorizationURL: u}, nil
}
func (f *fixture) CompleteProof(_ context.Context, _ webaccess.AuthenticationIntent, _ webaccess.AuthenticationCallback, _ string) (federatedproof.Assertion, error) {
	f.exchanges++
	if f.failAuth {
		return federatedproof.Assertion{}, providermanagement.ErrForbidden
	}
	c := f.candidate.Configuration
	return federatedproof.Assertion{SchemaVersion: "1.0.0", ProviderID: f.candidate.ProviderID, IdentityProfile: c.IdentityProfile, Issuer: c.AuthorityURL, Subject: "verified-subject", Groups: []string{c.ExternalGroupID}, ACR: c.RequiredACR, AMR: c.RequiredAMR, Strength: webaccess.StrengthAAL1, AuthenticatedAt: f.now}, nil
}
func newFixture(t *testing.T) (*fixture, *Flow, providermanagement.BrowserCommand, webaccess.OpaqueValue, webaccess.OpaqueValue) {
	t.Helper()
	now := time.Date(2026, 9, 7, 12, 0, 0, 0, time.UTC)
	c := providermanagement.Candidate{SchemaVersion: "1.0.0", OrganizationID: "org-001", ProviderID: "candidate", DisplayName: "Identity", Plane: identityprofile.PlaneAdministration, State: providermanagement.StateDraft, Version: 1, CreatedAt: now, UpdatedAt: now,
		Configuration: providermanagement.Configuration{IdentityProfile: identityprofile.IdentityOIDC, MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline, AuthorityURL: "https://idp.example.test", RelyingPartyID: "client", CallbackURL: "https://localhost/admin/provider-test/callback", GroupClaim: "groups", ExternalGroupID: "stable-group", RequiredACR: "baseline", RequiredAMR: []string{"pwd"}, MaximumAuthAgeSecs: 300, PublicTrustReference: "trust:identity:v1"}}
	c.ConfigurationDigest, _ = providermanagement.ConfigurationDigest(c.Configuration)
	f := &fixture{candidate: c, now: now}
	flow, err := NewEvaluation(f, f, func() time.Time { return f.now })
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(providermanagement.TestRequest{SchemaVersion: "1.0.0", RequestID: "test-request", TestID: "test-id", ProviderID: c.ProviderID, ExpectedProviderVersion: 1})
	cmd, err := providermanagement.ParseBrowserCommand("test", b)
	if err != nil {
		t.Fatal(err)
	}
	s, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	return f, flow, cmd, s, csrf
}
func TestFlowVerifiesOnceAndRetriesOnlySaving(t *testing.T) {
	f, flow, cmd, s, csrf := newFixture(t)
	plan, err := flow.Start(t.Context(), s, csrf, cmd)
	if err != nil {
		t.Fatal(err)
	}
	u, _ := url.Parse(plan.AuthorizationURL.Reveal())
	state, _ := webaccess.ParseOpaqueValue(u.Query().Get("state"))
	code, _ := webaccess.NewCallbackPayload("code-canary")
	f.failSave = true
	if _, err := flow.Complete(t.Context(), s, csrf, state, code); err == nil {
		t.Fatal("failed save accepted")
	}
	result, err := flow.Complete(t.Context(), s, csrf, state, code)
	if err != nil || result.Candidate.State != providermanagement.StateTested || f.exchanges != 1 || f.completions != 2 {
		t.Fatalf("unsafe retry: %v", err)
	}
}
func TestFlowDeniesWrongSessionExpiryAndFailedExchangeReplay(t *testing.T) {
	for _, kind := range []string{"session", "expiry", "exchange"} {
		t.Run(kind, func(t *testing.T) {
			f, flow, cmd, s, csrf := newFixture(t)
			plan, err := flow.Start(t.Context(), s, csrf, cmd)
			if err != nil {
				t.Fatal(err)
			}
			u, _ := url.Parse(plan.AuthorizationURL.Reveal())
			state, _ := webaccess.ParseOpaqueValue(u.Query().Get("state"))
			code, _ := webaccess.NewCallbackPayload("code")
			switch kind {
			case "session":
				s, _, _ = webaccess.IssueCorrelation(webaccess.PurposeSession)
			case "expiry":
				f.now = f.now.Add(5 * time.Minute)
			case "exchange":
				f.failAuth = true
			}
			if _, err := flow.Complete(t.Context(), s, csrf, state, code); err == nil {
				t.Fatal("unsafe completion")
			}
			if _, err := flow.Complete(t.Context(), s, csrf, state, code); err == nil {
				t.Fatal("unsafe replay")
			}
			if f.exchanges > 1 || f.completions != 0 {
				t.Fatal("denial exchanged again or saved proof")
			}
		})
	}
}
