package localmemory

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/webaccess"
)

func makeIntent(t *testing.T, now time.Time, kind webaccess.LocalFormKind) (webaccess.LocalFormIntent, webaccess.OpaqueValue, webaccess.OpaqueValue) {
	t.Helper()
	token, tokenDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalForm)
	binding, bindingDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	return webaccess.LocalFormIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: "local-password-evaluation", RequestID: "local-form-001",
		Kind: kind, ReturnRouteID: "portfolio", FormToken: tokenDigest, LoginBinding: bindingDigest,
		RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}, token, binding
}

func TestLocalFormIntentIsBoundOneTimeAndProductionClosed(t *testing.T) {
	now := time.Date(2026, 8, 28, 20, 0, 0, 0, time.UTC)
	store, _ := New(2)
	intent, token, binding := makeIntent(t, now, webaccess.LocalFormLogin)
	if err := store.Put(t.Context(), intent); err != nil {
		t.Fatal(err)
	}
	wrongBinding, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	if _, err := store.Consume(t.Context(), token, wrongBinding, webaccess.LocalFormLogin, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong binding error=%v", err)
	}
	if _, err := store.Consume(t.Context(), token, binding, webaccess.LocalFormActivation, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("wrong kind error=%v", err)
	}
	if _, err := store.Consume(t.Context(), token, binding, webaccess.LocalFormLogin, now.Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if _, err := store.Consume(t.Context(), token, binding, webaccess.LocalFormLogin, now.Add(time.Minute)); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("replay error=%v", err)
	}
	if _, err := webaccess.SelectLocalFormIntentStore(AdapterName, webaccess.ModeProduction, []webaccess.LocalFormIntentStore{store}); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("production selected evaluation store: %v", err)
	}
}

func TestLocalFormIntentConcurrentConsumeHasOneWinner(t *testing.T) {
	now := time.Date(2026, 8, 28, 20, 0, 0, 0, time.UTC)
	store, _ := New(2)
	intent, token, binding := makeIntent(t, now, webaccess.LocalFormActivation)
	if err := store.Put(t.Context(), intent); err != nil {
		t.Fatal(err)
	}
	var winners atomic.Int32
	var group sync.WaitGroup
	for range 20 {
		group.Add(1)
		go func() {
			defer group.Done()
			if _, err := store.Consume(t.Context(), token, binding, webaccess.LocalFormActivation, now.Add(time.Minute)); err == nil {
				winners.Add(1)
			}
		}()
	}
	group.Wait()
	if winners.Load() != 1 {
		t.Fatalf("winners=%d", winners.Load())
	}
}

func TestLocalFormIntentCapacityAndExpiryClose(t *testing.T) {
	now := time.Date(2026, 8, 28, 20, 0, 0, 0, time.UTC)
	store, _ := New(1)
	first, token, binding := makeIntent(t, now, webaccess.LocalFormLogin)
	if err := store.Put(t.Context(), first); err != nil {
		t.Fatal(err)
	}
	second, _, _ := makeIntent(t, now.Add(time.Second), webaccess.LocalFormActivation)
	second.RequestID = "local-form-002"
	if err := store.Put(t.Context(), second); !errors.Is(err, webaccess.ErrUnavailable) {
		t.Fatalf("capacity error=%v", err)
	}
	if _, err := store.Consume(t.Context(), token, binding, webaccess.LocalFormLogin, first.ExpiresAt); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("expiry error=%v", err)
	}
	if err := store.Put(t.Context(), second); err != nil {
		t.Fatalf("expired intent did not release capacity: %v", err)
	}
}
