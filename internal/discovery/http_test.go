package discovery

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type ingressStore struct {
	mu         sync.Mutex
	result     DurableAcceptance
	err        error
	block      chan struct{}
	entered    chan struct{}
	enterOnce  sync.Once
	calls      int
	lastOrg    string
	lastRecord Observation
}

type failingRateAuthority struct{ err error }

func (authority failingRateAuthority) Allow(context.Context, SourceIdentity, time.Time, int, time.Duration) (RateDecision, error) {
	return RateDecision{}, authority.err
}

func (store *ingressStore) AcceptAssetObservation(ctx context.Context, organizationID string, observation Observation, acceptedAt time.Time) (DurableAcceptance, error) {
	if store.entered != nil {
		store.enterOnce.Do(func() { close(store.entered) })
	}
	if store.block != nil {
		select {
		case <-store.block:
		case <-ctx.Done():
			return DurableAcceptance{}, ctx.Err()
		}
	}
	store.mu.Lock()
	defer store.mu.Unlock()
	store.calls++
	store.lastOrg = organizationID
	store.lastRecord = observation
	return store.result, store.err
}

func newIngressForTest(t *testing.T, store *ingressStore, now time.Time, maxInFlight, rateLimit int) http.Handler {
	t.Helper()
	ingress, err := NewHTTPIngress(IngressConfig{Adapters: map[string]ProviderAdapter{"github": githubTestAdapter(t)}, Store: store,
		Clock: func() time.Time { return now }, MaxInFlight: maxInFlight, RateLimit: rateLimit, RateWindow: time.Minute,
		RateAuthority: NewMemoryRateAuthority()})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/discovery/providers/{provider}/{hook_id}", ingress)
	return mux
}

func githubIngressRequest(body []byte, secret []byte, deliveryID string) *http.Request {
	request := httptest.NewRequest(http.MethodPost, "/v1/discovery/providers/github/hook-main", strings.NewReader(string(body)))
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("X-GitHub-Delivery", deliveryID)
	request.Header.Set("X-GitHub-Event", "push")
	request.Header.Set("X-Hub-Signature-256", githubTestSignature(secret, body))
	return request
}

func TestHTTPIngressAcceptsAuthenticatedMappedObservation(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	record := Record{Lifecycle: LifecycleNew}
	intent := ScanIntent{State: ScanIntentPending}
	store := &ingressStore{result: DurableAcceptance{Acceptance: Acceptance{Record: record}, Intent: &intent}}
	response := httptest.NewRecorder()
	newIngressForTest(t, store, now, 1, 10).ServeHTTP(response, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-1"))
	if response.Code != http.StatusAccepted || !strings.Contains(response.Body.String(), `"intent_created":true`) {
		t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
	}
	if store.calls != 1 || store.lastOrg != "org-a" || store.lastRecord.AssetID != "service-a" ||
		store.lastRecord.Source.DeliveryID != "delivery-1" || store.lastRecord.Source.IntegrationID != "github-app-a" {
		t.Fatalf("unexpected durable call: calls=%d org=%q record=%+v", store.calls, store.lastOrg, store.lastRecord)
	}
}

func TestHTTPIngressRejectsBeforePersistenceWithFixedResponses(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	cases := []struct {
		name   string
		mutate func(*http.Request)
		status int
		code   string
	}{
		{name: "bad signature", mutate: func(request *http.Request) {
			request.Header.Set("X-Hub-Signature-256", githubTestSignature([]byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), githubTestBody()))
		}, status: http.StatusUnauthorized, code: "authentication_failed"},
		{name: "missing delivery", mutate: func(request *http.Request) { request.Header.Del("X-GitHub-Delivery") }, status: http.StatusUnauthorized, code: "authentication_failed"},
		{name: "unsupported media", mutate: func(request *http.Request) { request.Header.Set("Content-Type", "text/plain") }, status: http.StatusUnsupportedMediaType, code: "unsupported_media_type"},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			store := &ingressStore{}
			request := githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-1")
			test.mutate(request)
			response := httptest.NewRecorder()
			newIngressForTest(t, store, now, 1, 10).ServeHTTP(response, request)
			if response.Code != test.status || !strings.Contains(response.Body.String(), test.code) || store.calls != 0 {
				t.Fatalf("status=%d calls=%d body=%s", response.Code, store.calls, response.Body.String())
			}
		})
	}
}

func TestHTTPIngressAuthenticationFailuresDoNotConsumeTenantRateLimit(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	store := &ingressStore{result: DurableAcceptance{Acceptance: Acceptance{Record: Record{Lifecycle: LifecycleNew}}}}
	handler := newIngressForTest(t, store, now, 1, 1)
	bad := httptest.NewRecorder()
	handler.ServeHTTP(bad, githubIngressRequest(githubTestBody(), []byte("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"), "bad-delivery"))
	good := httptest.NewRecorder()
	handler.ServeHTTP(good, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-1"))
	limited := httptest.NewRecorder()
	handler.ServeHTTP(limited, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-2"))
	if bad.Code != http.StatusUnauthorized || good.Code != http.StatusAccepted || limited.Code != http.StatusTooManyRequests || store.calls != 1 {
		t.Fatalf("bad=%d good=%d limited=%d calls=%d", bad.Code, good.Code, limited.Code, store.calls)
	}
}

func TestHTTPIngressBoundsConcurrencyAndDoesNotLeakCanaries(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	block := make(chan struct{})
	entered := make(chan struct{})
	store := &ingressStore{block: block, entered: entered, result: DurableAcceptance{Acceptance: Acceptance{Record: Record{Lifecycle: LifecycleNew}}}}
	handler := newIngressForTest(t, store, now, 1, 10)
	firstDone := make(chan *httptest.ResponseRecorder, 1)
	go func() {
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-1"))
		firstDone <- response
	}()
	<-entered
	second := httptest.NewRecorder()
	handler.ServeHTTP(second, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-2"))
	close(block)
	first := <-firstDone
	if first.Code != http.StatusAccepted || second.Code != http.StatusServiceUnavailable || !strings.Contains(second.Body.String(), "ingress_busy") {
		t.Fatalf("first=%d second=%d body=%s", first.Code, second.Code, second.Body.String())
	}
	for _, response := range []*httptest.ResponseRecorder{first, second} {
		if strings.Contains(response.Body.String(), string(githubTestSecret)) || strings.Contains(response.Body.String(), "0123456789abcdef0123456789abcdef01234567") {
			t.Fatalf("response leaked secret or commit canary: %s", response.Body.String())
		}
	}
}

func TestHTTPIngressClosesStoreFailuresAndMapsObservationConflicts(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	for _, test := range []struct {
		err    error
		status int
		code   string
	}{{err: ErrReplayConflict, status: http.StatusConflict, code: "observation_conflict"},
		{err: ErrAssetRetired, status: http.StatusConflict, code: "asset_retired"},
		{err: errors.New("database canary secret"), status: http.StatusServiceUnavailable, code: "ingress_unavailable"}} {
		store := &ingressStore{err: test.err}
		response := httptest.NewRecorder()
		newIngressForTest(t, store, now, 1, 10).ServeHTTP(response, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-1"))
		if response.Code != test.status || !strings.Contains(response.Body.String(), test.code) || strings.Contains(response.Body.String(), "database canary") {
			t.Fatalf("status=%d body=%s", response.Code, response.Body.String())
		}
	}
}

func TestHTTPIngressClosesRateAuthorityFailure(t *testing.T) {
	now := time.Date(2026, 8, 15, 22, 0, 0, 0, time.UTC)
	store := &ingressStore{}
	ingress, err := NewHTTPIngress(IngressConfig{Adapters: map[string]ProviderAdapter{"github": githubTestAdapter(t)}, Store: store,
		Clock: func() time.Time { return now }, MaxInFlight: 1, RateLimit: 10, RateWindow: time.Minute,
		RateAuthority: failingRateAuthority{err: errors.New("RATE-SECRET-CANARY")}})
	if err != nil {
		t.Fatal(err)
	}
	mux := http.NewServeMux()
	mux.Handle("POST /v1/discovery/providers/{provider}/{hook_id}", ingress)
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, githubIngressRequest(githubTestBody(), githubTestSecret, "delivery-1"))
	if response.Code != http.StatusServiceUnavailable || !strings.Contains(response.Body.String(), "ingress_unavailable") ||
		strings.Contains(response.Body.String(), "CANARY") || store.calls != 0 {
		t.Fatalf("status=%d calls=%d body=%s", response.Code, store.calls, response.Body.String())
	}
}

func TestHTTPIngressRequiresExplicitRateAuthority(t *testing.T) {
	_, err := NewHTTPIngress(IngressConfig{Adapters: map[string]ProviderAdapter{"github": githubTestAdapter(t)},
		Store: &ingressStore{}, MaxInFlight: 1, RateLimit: 1, RateWindow: time.Minute})
	if err == nil {
		t.Fatal("missing distributed or explicit evaluation rate authority was accepted")
	}
}
