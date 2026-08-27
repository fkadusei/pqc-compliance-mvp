package memory

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func intent(t *testing.T, now time.Time) (webaccess.AuthenticationIntent, webaccess.OpaqueValue) {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: "oidc-main", RequestID: "login-001", CallbackID: "oidc-callback",
		ReturnRouteID: "portfolio", State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest,
		LoginBinding: bindingDigest, CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, binding
}

func TestIntentIsOneTimeBrowserBoundAndReplayClosed(t *testing.T) {
	now := time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)
	store, _ := New(2)
	value, binding := intent(t, now)
	if err := store.Put(t.Context(), value); err != nil {
		t.Fatal(err)
	}
	wrongBinding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if _, err := store.Consume(t.Context(), value.State, wrongBinding, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong binding error=%v", err)
	}
	consumed, err := store.Consume(t.Context(), value.State, binding, now.Add(time.Minute))
	if err != nil || consumed.RequestID != value.RequestID {
		t.Fatalf("consume=%+v error=%v", consumed, err)
	}
	if _, err := store.Consume(t.Context(), value.State, binding, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("replay error=%v", err)
	}
	if _, err := webaccess.SelectAuthenticationIntentStore(AdapterName, webaccess.ModeProduction, []webaccess.AuthenticationIntentStore{store}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("production selected evaluation store: %v", err)
	}
}

func TestIntentStoreIsBoundedAndExpiresClosed(t *testing.T) {
	now := time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)
	store, _ := New(1)
	first, binding := intent(t, now)
	if err := store.Put(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	second, _ := intent(t, now.Add(time.Second))
	second.RequestID = "login-002"
	if err := store.Put(t.Context(), second); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("capacity error=%v", err)
	}
	if _, err := store.Consume(t.Context(), first.State, binding, first.ExpiresAt.Add(time.Microsecond)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("expired consume error=%v", err)
	}
}

func TestIntentConcurrentConsumeHasOneWinner(t *testing.T) {
	now := time.Date(2026, 8, 27, 0, 0, 0, 0, time.UTC)
	store, _ := New(2)
	value, binding := intent(t, now)
	if err := store.Put(t.Context(), value); err != nil {
		t.Fatal(err)
	}
	var winners atomic.Int32
	var wait sync.WaitGroup
	for range 20 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			if _, err := store.Consume(t.Context(), value.State, binding, now.Add(time.Minute)); err == nil {
				winners.Add(1)
			}
		}()
	}
	wait.Wait()
	if winners.Load() != 1 {
		t.Fatalf("concurrent intent winners=%d", winners.Load())
	}
}
