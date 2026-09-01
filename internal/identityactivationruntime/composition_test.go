package identityactivationruntime

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityactivation"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

type runtimeStoreStub struct {
	mu       sync.Mutex
	contract identityprofile.Contract
	result   identityactivation.Result
	request  identityactivation.ActivationRequest
	calls    int
}

func (store *runtimeStoreStub) ResolveProductionIdentityContract(context.Context, string) (identityprofile.Contract, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	return store.contract, nil
}

func (store *runtimeStoreStub) ActivateProductionIdentity(_ context.Context,
	request identityactivation.ActivationRequest) (identityactivation.Result, error) {
	store.mu.Lock()
	defer store.mu.Unlock()
	store.calls++
	store.request = request
	store.contract.Activation = identityprofile.ActivationProductionActive
	return store.result, nil
}

func TestCompositionActivatesOnceAndClosesSetupAcrossRestart(t *testing.T) {
	now := time.Date(2026, 8, 31, 17, 0, 0, 0, time.UTC)
	authority := runtimeAuthority()
	store := &runtimeStoreStub{contract: stagedContract(), result: runtimeResult(now)}
	composition, err := New(t.Context(), Config{PrivateOrigin: "https://admin.example.test", Authority: authority, MaximumConcurrent: 2},
		Dependencies{Store: store, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	response := submitRuntimeActivation(composition.Handler, capability)
	if response.Code != http.StatusNoContent || store.calls != 1 || store.request.OrganizationID != authority.OrganizationID ||
		store.request.Capability.Reveal() != capability.Reveal() {
		t.Fatalf("status=%d calls=%d request=%+v", response.Code, store.calls, store.request)
	}
	replay := submitRuntimeActivation(composition.Handler, capability)
	if replay.Code != http.StatusUnauthorized || store.calls != 1 {
		t.Fatalf("replay status=%d calls=%d", replay.Code, store.calls)
	}
	if _, err := New(t.Context(), Config{PrivateOrigin: "https://admin.example.test", Authority: authority, MaximumConcurrent: 2},
		Dependencies{Store: store, Now: func() time.Time { return now.Add(time.Second) }}); err == nil {
		t.Fatal("restart reopened setup after production activation")
	}
}

func TestCompositionRejectsSubstitutedAndNonSetupAuthority(t *testing.T) {
	authority := runtimeAuthority()
	store := &runtimeStoreStub{contract: stagedContract(), result: runtimeResult(time.Now().UTC())}
	changed := authority
	changed.Proof.OrganizationID = "other-org"
	if _, err := New(t.Context(), Config{PrivateOrigin: "https://admin.example.test", Authority: changed, MaximumConcurrent: 1},
		Dependencies{Store: store, Now: time.Now}); err == nil {
		t.Fatal("substituted proof authority composed")
	}
	store.contract.Activation = identityprofile.ActivationProductionActive
	if _, err := New(t.Context(), Config{PrivateOrigin: "https://admin.example.test", Authority: authority, MaximumConcurrent: 1},
		Dependencies{Store: store, Now: time.Now}); err == nil {
		t.Fatal("active profile regained setup composition")
	}
	store.contract.Activation = identityprofile.ActivationIdentityStaged
	store.result.Replayed = true
	composition, err := New(t.Context(), Config{PrivateOrigin: "https://admin.example.test", Authority: authority, MaximumConcurrent: 1},
		Dependencies{Store: store, Now: func() time.Time { return time.Now().UTC() }})
	if err != nil {
		t.Fatal(err)
	}
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if response := submitRuntimeActivation(composition.Handler, capability); response.Code != http.StatusUnauthorized {
		t.Fatalf("stored replay status=%d", response.Code)
	}
}

func submitRuntimeActivation(handler http.Handler, capability webaccess.OpaqueValue) *httptest.ResponseRecorder {
	values := url.Values{"activation_token": {capability.Reveal()}}
	request := httptest.NewRequest(http.MethodPost, "https://admin.example.test"+webbff.ProductionIdentityActivationPath,
		strings.NewReader(values.Encode()))
	request.Header.Set("Origin", "https://admin.example.test")
	request.Header.Set("Sec-Fetch-Site", "same-origin")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	return response
}

func stagedContract() identityprofile.Contract {
	return identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
		Deployment: identityprofile.DeploymentProductionAdmin, PrimaryIdentity: identityprofile.IdentityLocalManaged,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
		Activation: identityprofile.ActivationIdentityStaged}
}

func runtimeAuthority() identityactivation.PrivateBrowserAuthority {
	return identityactivation.PrivateBrowserAuthority{SchemaVersion: identityactivation.SchemaVersion,
		RequestID: "browser-activation-v1", OrganizationID: "org-001", BootstrapID: "bootstrap-v1",
		ExpectedBootstrapVersion: 1, Proof: identityproof.ActivationExpectation{OrganizationID: "org-001",
			ProofSetID: "proof-v1", ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 1,
			ProviderConfigDigest: "sha3-384:" + strings.Repeat("a", 96), GroupID: adminauthority.BuiltInGroupID,
			GroupVersion: 2, MembershipVersion: 2, AccountID: "account-001", Subject: "subject-001",
			CredentialVersion: 1, LifecycleVersion: 1, RevocationVersion: 1, RecoveryAccountID: "account-002",
			RecoverySubject: "subject-002", RecoveryCredentialVersion: 1, RecoveryLifecycleVersion: 1,
			RecoveryRevocationVersion: 1, MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline}}
}

func runtimeResult(now time.Time) identityactivation.Result {
	return identityactivation.Result{SchemaVersion: identityactivation.SchemaVersion, RequestID: "browser-activation-v1",
		OrganizationID: "org-001", ProviderConfigVersion: 1, ProofSetID: "proof-v1", GroupID: adminauthority.BuiltInGroupID,
		GroupVersion: 3, PrimaryAccountID: "account-001", PrimaryLifecycleVersion: 2, PrimaryRevocationVersion: 2,
		RecoveryAccountID: "account-002", RecoveryLifecycleVersion: 2, RecoveryRevocationVersion: 2,
		BootstrapID: "bootstrap-v1", BootstrapVersion: 2, ActivatedAt: now}
}

var _ Store = (*runtimeStoreStub)(nil)
