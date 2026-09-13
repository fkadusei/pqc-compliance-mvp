package webbff

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type providerPolicyWorkflowFixture struct {
	calls      []string
	policy     providermanagement.BrowserChangePolicy
	proposal   providermanagement.PolicyProposal
	approval   providermanagement.PolicyApprovalResult
	apply      providermanagement.PolicyApplyResult
	initialize providermanagement.PolicyInitializationResult
	withdraw   providermanagement.PolicyWithdrawalResult
}

func newProviderPolicyWorkflowFixture(at time.Time) *providerPolicyWorkflowFixture {
	policy, _ := providermanagement.BaselineBrowserChangePolicy("org-1", identityprofile.PlaneAdministration)
	request := providermanagement.PolicyProposalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: "policy-proposal-1", Plane: policy.Plane, ExpectedPolicyVersion: policy.Version,
		ExpectedPolicyDigest: policy.Digest, MinimumStrength: webaccess.StrengthAAL2,
		MaximumAuthenticationAgeSeconds: 600, RequireApproval: true}
	proposal, _ := providermanagement.BuildPolicyProposal(request, policy, "actor-subject", at)
	return &providerPolicyWorkflowFixture{policy: policy, proposal: proposal,
		approval: providermanagement.PolicyApprovalResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			OrganizationID: "org-1", ApprovalID: "approval-1", ProposalID: proposal.ProposalID,
			Plane: policy.Plane, ActorSubject: "actor-subject", ApproverSubject: "approver-subject",
			CommandDigest: proposal.CommandDigest, PolicyDigest: policy.Digest, ApprovedAt: at, ExpiresAt: at.Add(time.Minute)},
		apply: providermanagement.PolicyApplyResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			RequestID: "apply-1", ProposalID: proposal.ProposalID, PreviousPolicyDigest: policy.Digest,
			Policy: proposal.ProposedPolicy, AppliedAt: at},
		initialize: providermanagement.PolicyInitializationResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			RequestID: "initialize-1", Policies: []providermanagement.BrowserChangePolicy{policy, func() providermanagement.BrowserChangePolicy {
				value, _ := providermanagement.BaselineBrowserChangePolicy("org-1", identityprofile.PlaneUser)
				return value
			}()}, InitializedAt: at},
		withdraw: providermanagement.PolicyWithdrawalResult{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
			OrganizationID: "org-1", RequestID: "withdraw-1", ProposalID: proposal.ProposalID,
			ActorSubject: proposal.ActorSubject, WithdrawnAt: at}}
}

func (*providerPolicyWorkflowFixture) ProviderOrganizationID() string { return "org-1" }
func (fixture *providerPolicyWorkflowFixture) ReadProviderChangePolicy(context.Context, webaccess.OpaqueValue,
	identityprofile.AccessPlane, time.Time) (providermanagement.BrowserChangePolicy, error) {
	fixture.calls = append(fixture.calls, "read")
	return fixture.policy, nil
}
func (fixture *providerPolicyWorkflowFixture) ListProviderChangePolicyProposals(context.Context, webaccess.OpaqueValue,
	identityprofile.AccessPlane, time.Time) ([]providermanagement.PolicyProposal, error) {
	fixture.calls = append(fixture.calls, "list")
	return []providermanagement.PolicyProposal{fixture.proposal}, nil
}
func (fixture *providerPolicyWorkflowFixture) ListProviderChangePolicyProposalHistory(context.Context, webaccess.OpaqueValue,
	identityprofile.AccessPlane, time.Time) ([]providermanagement.PolicyProposalView, error) {
	fixture.calls = append(fixture.calls, "history")
	return []providermanagement.PolicyProposalView{{Proposal: fixture.proposal, Status: providermanagement.PolicyProposalReadyToActivate}}, nil
}
func (fixture *providerPolicyWorkflowFixture) ProposeProviderChangePolicy(context.Context, webaccess.OpaqueValue,
	webaccess.OpaqueValue, providermanagement.PolicyProposalRequest, time.Time) (providermanagement.PolicyProposal, error) {
	fixture.calls = append(fixture.calls, "propose")
	return fixture.proposal, nil
}
func (fixture *providerPolicyWorkflowFixture) ApproveProviderChangePolicy(context.Context, webaccess.OpaqueValue,
	webaccess.OpaqueValue, providermanagement.PolicyApprovalRequest, time.Time) (providermanagement.PolicyApprovalResult, error) {
	fixture.calls = append(fixture.calls, "approve")
	return fixture.approval, nil
}
func (fixture *providerPolicyWorkflowFixture) ApplyProviderChangePolicy(context.Context, webaccess.OpaqueValue,
	webaccess.OpaqueValue, providermanagement.PolicyApplyRequest, time.Time) (providermanagement.PolicyApplyResult, error) {
	fixture.calls = append(fixture.calls, "apply")
	return fixture.apply, nil
}
func (fixture *providerPolicyWorkflowFixture) WithdrawProviderChangePolicyProposal(context.Context, webaccess.OpaqueValue,
	webaccess.OpaqueValue, providermanagement.PolicyWithdrawalRequest, time.Time) (providermanagement.PolicyWithdrawalResult, error) {
	fixture.calls = append(fixture.calls, "withdraw")
	return fixture.withdraw, nil
}
func (fixture *providerPolicyWorkflowFixture) InitializeProviderChangePolicies(context.Context, webaccess.OpaqueValue,
	webaccess.OpaqueValue, providermanagement.PolicyInitializationRequest, time.Time) (providermanagement.PolicyInitializationResult, error) {
	fixture.calls = append(fixture.calls, "initialize")
	return fixture.initialize, nil
}

func TestPrivateProviderPolicyHandlerReadsAndWritesExactRoutes(t *testing.T) {
	at := time.Date(2026, 9, 12, 21, 0, 0, 0, time.UTC)
	fixture := newProviderPolicyWorkflowFixture(at)
	config := ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-1", PrivateOnly: true, MaximumConcurrent: 2}
	handler, err := NewProviderPolicyHandler(config, fixture, func() time.Time { return at })
	if err != nil {
		t.Fatal(err)
	}
	mux, err := NewPrivateProviderPolicyMux(handler)
	if err != nil {
		t.Fatal(err)
	}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	request := httptest.NewRequest(http.MethodGet, config.PrivateOrigin+providerPolicyPath+"?plane=ADMINISTRATION", nil)
	request.TLS = &tls.ConnectionState{}
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	response := &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), fixture.policy.Digest) {
		t.Fatalf("policy read status=%d body=%s", response.Code, response.Body.String())
	}
	request = httptest.NewRequest(http.MethodGet, config.PrivateOrigin+providerPolicyHistoryPath+"?plane=ADMINISTRATION", nil)
	request.TLS = &tls.ConnectionState{}
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	response = &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || !strings.Contains(response.Body.String(), `"status":"READY_TO_ACTIVATE"`) {
		t.Fatalf("policy history status=%d body=%s", response.Code, response.Body.String())
	}

	body, _ := json.Marshal(providermanagement.PolicyProposalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: fixture.proposal.ProposalID, Plane: fixture.policy.Plane,
		ExpectedPolicyVersion: fixture.policy.Version, ExpectedPolicyDigest: fixture.policy.Digest,
		MinimumStrength: webaccess.StrengthAAL2, MaximumAuthenticationAgeSeconds: 600, RequireApproval: true})
	request = providerPolicyPOST(t, config.PrivateOrigin+providerPolicyProposalsPath, body, session, csrf)
	response = &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || fixture.calls[len(fixture.calls)-1] != "propose" ||
		!strings.Contains(response.Body.String(), `"impact":"TIGHTENING"`) {
		t.Fatalf("policy proposal status=%d body=%s calls=%v", response.Code, response.Body.String(), fixture.calls)
	}
	if response.Header().Get("Cache-Control") != "no-store" {
		t.Fatal("policy response was cacheable")
	}
	withdrawBody, _ := json.Marshal(providermanagement.PolicyWithdrawalRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: "withdraw-1", ProposalID: fixture.proposal.ProposalID,
		ExpectedPolicyVersion: fixture.proposal.CurrentPolicy.Version,
		ExpectedPolicyDigest:  fixture.proposal.CurrentPolicy.Digest,
		ExpectedCommandDigest: fixture.proposal.CommandDigest})
	request = providerPolicyPOST(t, config.PrivateOrigin+providerPolicyWithdrawPath, withdrawBody, session, csrf)
	response = &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || fixture.calls[len(fixture.calls)-1] != "withdraw" {
		t.Fatalf("policy withdrawal status=%d body=%s calls=%v", response.Code, response.Body.String(), fixture.calls)
	}
}

func TestPrivateProviderPolicyTransportAndOutputFailClosed(t *testing.T) {
	at := time.Date(2026, 9, 12, 21, 0, 0, 0, time.UTC)
	config := ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-1", PrivateOnly: true, MaximumConcurrent: 1}
	session, _, _ := webaccess.IssueCorrelation(webaccess.PurposeSession)
	csrf, _, _ := webaccess.IssueCorrelation(webaccess.PurposeCSRF)
	validBody, _ := json.Marshal(providermanagement.PolicyInitializationRequest{SchemaVersion: providermanagement.PolicyAuthoringSchemaVersion,
		RequestID: "initialize-1"})
	for name, alter := range map[string]func(*http.Request){
		"plaintext":    func(request *http.Request) { request.TLS = nil },
		"wrong host":   func(request *http.Request) { request.Host = "public.example.test" },
		"wrong origin": func(request *http.Request) { request.Header.Set("Origin", "https://attacker.test") },
		"cross site":   func(request *http.Request) { request.Header.Set("Sec-Fetch-Site", "cross-site") },
		"bearer":       func(request *http.Request) { request.Header.Set("Authorization", "Bearer forbidden") },
		"query":        func(request *http.Request) { request.URL.RawQuery = "organization=other" },
		"wrong media":  func(request *http.Request) { request.Header.Set("Content-Type", "text/plain") },
		"wrong csrf":   func(request *http.Request) { request.Header.Set("X-CSRF-Token", session.Reveal()) },
		"oversized":    func(request *http.Request) { request.ContentLength = providermanagement.MaximumRequestBytes + 1 },
	} {
		t.Run(name, func(t *testing.T) {
			fixture := newProviderPolicyWorkflowFixture(at)
			handler, _ := NewProviderPolicyHandler(config, fixture, func() time.Time { return at })
			request := providerPolicyPOST(t, config.PrivateOrigin+providerPolicyInitializePath, validBody, session, csrf)
			alter(request)
			response := &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
			handler.ServeHTTP(response, request)
			if response.Code < 400 || len(fixture.calls) != 0 {
				t.Fatalf("unsafe request reached workflow: status=%d calls=%v", response.Code, fixture.calls)
			}
		})
	}
	fixture := newProviderPolicyWorkflowFixture(at)
	fixture.policy.OrganizationID = "other-org"
	handler, _ := NewProviderPolicyHandler(config, fixture, func() time.Time { return at })
	request := httptest.NewRequest(http.MethodGet, config.PrivateOrigin+providerPolicyPath+"?plane=ADMINISTRATION", nil)
	request.TLS = &tls.ConnectionState{}
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	response := &deadlineResponseRecorder{ResponseRecorder: httptest.NewRecorder()}
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusServiceUnavailable {
		t.Fatalf("cross-tenant output status=%d", response.Code)
	}
	public := http.NewServeMux()
	publicResponse := httptest.NewRecorder()
	public.ServeHTTP(publicResponse, httptest.NewRequest(http.MethodPost, "https://public.example.test"+providerPolicyApplyPath, nil))
	if publicResponse.Code != http.StatusNotFound {
		t.Fatal("public policy mutation route was registered")
	}
}

func TestPrivateProviderAPIMuxRequiresMatchingPolicyBoundary(t *testing.T) {
	at := time.Date(2026, 9, 12, 21, 0, 0, 0, time.UTC)
	config := ProviderManagementHandlerConfig{SchemaVersion: ProviderManagementHandlerSchemaVersion,
		PrivateOrigin: "https://admin.example.test", OrganizationID: "org-1", PrivateOnly: true, MaximumConcurrent: 1}
	read, _ := NewProviderManagementHandler(config, providerReadAuthorityFixture{}, providerReaderFixture{}, time.Now)
	mutation, _ := NewProviderMutationHandler(config, &mutationWorkflowFixture{}, time.Now)
	policy, _ := NewProviderPolicyHandler(config, newProviderPolicyWorkflowFixture(at), time.Now)
	if _, err := NewPrivateProviderAPIMuxWithPolicy(read, mutation, policy); err != nil {
		t.Fatal(err)
	}
	other := config
	other.OrganizationID = "org-other"
	wrong, _ := NewProviderPolicyHandler(other, &providerPolicyOtherOrganizationFixture{providerPolicyWorkflowFixture: newProviderPolicyWorkflowFixture(at)}, time.Now)
	if _, err := NewPrivateProviderAPIMuxWithPolicy(read, mutation, wrong); err == nil {
		t.Fatal("cross-tenant policy handler joined private API")
	}
}

type providerPolicyOtherOrganizationFixture struct{ *providerPolicyWorkflowFixture }

func (*providerPolicyOtherOrganizationFixture) ProviderOrganizationID() string { return "org-other" }

func providerPolicyPOST(t *testing.T, target string, body []byte, session, csrf webaccess.OpaqueValue) *http.Request {
	t.Helper()
	request := httptest.NewRequest(http.MethodPost, target, strings.NewReader(string(body)))
	request.TLS = &tls.ConnectionState{}
	request.Header.Set("Origin", "https://admin.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-CSRF-Token", csrf.Reveal())
	request.AddCookie(&http.Cookie{Name: sessionCookieName, Value: session.Reveal()})
	request.AddCookie(&http.Cookie{Name: csrfCookieName, Value: csrf.Reveal()})
	return request
}
