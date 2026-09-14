package webcustody

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"

	authintent "github.com/example/pqcscan/internal/authintent/production"
	"github.com/example/pqcscan/internal/materialcustody/vaulttransitkv"
	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
)

type profileFixture struct {
	maximumAge time.Duration
	err        error
	calls      int
	order      *[]string
	block      bool
	ready      bool
}

func (profile *profileFixture) Preflight(ctx context.Context) error {
	profile.calls++
	if profile.order != nil {
		*profile.order = append(*profile.order, "profile")
	}
	if profile.block {
		<-ctx.Done()
		profile.ready = false
		return ctx.Err()
	}
	profile.ready = profile.err == nil
	return profile.err
}
func (profile *profileFixture) MaximumPreflightAge() time.Duration { return profile.maximumAge }
func (profile *profileFixture) Ready() bool                        { return profile.ready }

type intentFixture struct {
	result authintent.ReconciliationResult
	err    error
	calls  int
	order  *[]string
}

func (fixture *intentFixture) ReconcileExpired(_ context.Context, _ time.Time,
	_ int) (authintent.ReconciliationResult, error) {
	fixture.calls++
	if fixture.order != nil {
		*fixture.order = append(*fixture.order, "intent")
	}
	return fixture.result, fixture.err
}

type sessionFixture struct {
	result sessioncustody.ReconciliationResult
	err    error
	calls  int
	order  *[]string
	after  func()
}

func (fixture *sessionFixture) ReconcileExpired(_ context.Context, _ time.Time,
	_ int) (sessioncustody.ReconciliationResult, error) {
	fixture.calls++
	if fixture.order != nil {
		*fixture.order = append(*fixture.order, "session")
	}
	if fixture.after != nil {
		fixture.after()
	}
	return fixture.result, fixture.err
}

func TestReconcilerPreflightsAndRunsBothBoundedLedgers(t *testing.T) {
	var order []string
	profile := &profileFixture{maximumAge: 2 * time.Minute, order: &order}
	intents := &intentFixture{result: authintent.ReconciliationResult{Inspected: 2, Closed: 2}, order: &order}
	sessions := &sessionFixture{result: sessioncustody.ReconciliationResult{Inspected: 3, Closed: 3}, order: &order}
	reconciler, err := NewReconciler(ReconcilerConfig{Profile: profile, AuthenticationIntents: intents,
		SessionTokens: sessions, MaximumIntentBatch: 10, MaximumSessionBatch: 20, CycleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	result, err := reconciler.RunOnce(t.Context(), testTime())
	if err != nil || result != (CycleResult{intentInspected: 2, intentClosed: 2, sessionInspected: 3, sessionClosed: 3}) {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if !reflect.DeepEqual(order, []string{"profile", "intent", "session"}) || reconciler.MaximumProfileAge() != 2*time.Minute {
		t.Fatalf("order=%v maximum-age=%s", order, reconciler.MaximumProfileAge())
	}
}

func TestReconcilerDoesNotStarveSessionCleanupAfterIntentFailure(t *testing.T) {
	canary := errors.New("SECRET-LEDGER-ERROR-CANARY")
	profile := &profileFixture{maximumAge: time.Minute}
	intents := &intentFixture{err: canary}
	sessions := &sessionFixture{result: sessioncustody.ReconciliationResult{Inspected: 1, Closed: 1}}
	reconciler := testReconciler(t, profile, intents, sessions)
	result, err := reconciler.RunOnce(t.Context(), testTime())
	if !errors.Is(err, ErrCycleUnavailable) || errors.Is(err, canary) || result != (CycleResult{}) || sessions.calls != 1 {
		t.Fatalf("result=%+v error=%v session-calls=%d", result, err, sessions.calls)
	}
	profile.err = canary
	if _, err := reconciler.RunOnce(t.Context(), testTime()); !errors.Is(err, ErrCycleUnavailable) || intents.calls != 1 || sessions.calls != 1 {
		t.Fatalf("profile failure error=%v intent=%d session=%d", err, intents.calls, sessions.calls)
	}
}

func TestReconcilerRejectsInvalidResultsAndConfiguration(t *testing.T) {
	base := ReconcilerConfig{Profile: &profileFixture{maximumAge: time.Minute}, AuthenticationIntents: &intentFixture{},
		SessionTokens: &sessionFixture{}, MaximumIntentBatch: 10, MaximumSessionBatch: 10, CycleTimeout: 2 * time.Second}
	invalid := []ReconcilerConfig{
		{},
		func() ReconcilerConfig {
			value := base
			value.Profile = &profileFixture{maximumAge: time.Second}
			return value
		}(),
		func() ReconcilerConfig { value := base; value.MaximumIntentBatch = 0; return value }(),
		func() ReconcilerConfig {
			value := base
			value.MaximumSessionBatch = sessioncustody.MaximumReconciliationBatch + 1
			return value
		}(),
		func() ReconcilerConfig { value := base; value.CycleTimeout = 31 * time.Second; return value }(),
	}
	for index, config := range invalid {
		if _, err := NewReconciler(config); err == nil {
			t.Fatalf("invalid configuration %d accepted", index)
		}
	}
	var nilProfile *profileFixture
	var nilIntents *intentFixture
	var nilSessions *sessionFixture
	for index, config := range []ReconcilerConfig{
		{Profile: nilProfile, AuthenticationIntents: &intentFixture{}, SessionTokens: &sessionFixture{}, MaximumIntentBatch: 1, MaximumSessionBatch: 1, CycleTimeout: time.Second},
		{Profile: &profileFixture{maximumAge: time.Minute}, AuthenticationIntents: nilIntents, SessionTokens: &sessionFixture{}, MaximumIntentBatch: 1, MaximumSessionBatch: 1, CycleTimeout: time.Second},
		{Profile: &profileFixture{maximumAge: time.Minute}, AuthenticationIntents: &intentFixture{}, SessionTokens: nilSessions, MaximumIntentBatch: 1, MaximumSessionBatch: 1, CycleTimeout: time.Second},
	} {
		if _, err := NewReconciler(config); err == nil {
			t.Fatalf("typed-nil configuration %d accepted", index)
		}
	}
	intents := &intentFixture{result: authintent.ReconciliationResult{Inspected: 2, Closed: 1}}
	reconciler := testReconciler(t, &profileFixture{maximumAge: time.Minute}, intents, &sessionFixture{})
	if _, err := reconciler.RunOnce(t.Context(), testTime()); !errors.Is(err, ErrCycleUnavailable) {
		t.Fatalf("invalid result error=%v", err)
	}
	intents.result = authintent.ReconciliationResult{Inspected: 10, Closed: 10}
	if _, err := reconciler.RunOnce(t.Context(), testTime()); !errors.Is(err, ErrCycleUnavailable) {
		t.Fatalf("saturated result error=%v", err)
	}
	if _, err := reconciler.RunOnce(t.Context(), testTime().In(time.FixedZone("offset", 3600))); !errors.Is(err, ErrCycleUnavailable) {
		t.Fatalf("non-UTC time error=%v", err)
	}
}

func TestReconcilerBoundsPreflightAndCancellation(t *testing.T) {
	profile := &profileFixture{maximumAge: time.Minute, block: true}
	reconciler := testReconciler(t, profile, &intentFixture{}, &sessionFixture{})
	reconciler.config.CycleTimeout = 10 * time.Millisecond
	started := time.Now()
	if _, err := reconciler.RunOnce(t.Context(), testTime()); !errors.Is(err, ErrCycleUnavailable) || time.Since(started) > time.Second {
		t.Fatalf("bounded error=%v elapsed=%s", err, time.Since(started))
	}
	cancelled, cancel := context.WithCancel(context.Background())
	cancel()
	before := profile.calls
	if _, err := reconciler.RunOnce(cancelled, testTime()); !errors.Is(err, ErrCycleUnavailable) || profile.calls != before {
		t.Fatalf("cancelled error=%v calls=%d", err, profile.calls)
	}
}

func TestReconcilerRequiresProfileStillCurrentAtCompletion(t *testing.T) {
	profile := &profileFixture{maximumAge: time.Minute}
	sessions := &sessionFixture{after: func() { profile.ready = false }}
	reconciler := testReconciler(t, profile, &intentFixture{}, sessions)
	if _, err := reconciler.RunOnce(t.Context(), testTime()); !errors.Is(err, ErrCycleUnavailable) {
		t.Fatalf("expired-at-completion error=%v", err)
	}
	profile.maximumAge = 2 * time.Minute
	if reconciler.ProfileReady() {
		t.Fatal("changed profile-age contract remained ready")
	}
}

func testReconciler(t *testing.T, profile ProfileValidator, intents AuthenticationIntentReconciler,
	sessions SessionTokenReconciler) *Reconciler {
	t.Helper()
	reconciler, err := NewReconciler(ReconcilerConfig{Profile: profile, AuthenticationIntents: intents,
		SessionTokens: sessions, MaximumIntentBatch: 10, MaximumSessionBatch: 10, CycleTimeout: 2 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return reconciler
}

func testTime() time.Time { return time.Date(2026, 9, 14, 7, 0, 0, 0, time.UTC) }

var _ ProfileValidator = (*vaulttransitkv.Store)(nil)
var _ AuthenticationIntentReconciler = (*authintent.Store)(nil)
var _ SessionTokenReconciler = (*sessioncustody.Store)(nil)
