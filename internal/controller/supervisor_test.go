package controller

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

type reconcileFunc func(context.Context) (ReconcileResult, error)

func (function reconcileFunc) Reconcile(ctx context.Context) (ReconcileResult, error) {
	return function(ctx)
}

func TestSupervisorSerializesCyclesAndStops(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	var active, maximum atomic.Int32
	events := make(chan LifecycleEvent, 32)
	reconciler := reconcileFunc(func(context.Context) (ReconcileResult, error) {
		current := active.Add(1)
		defer active.Add(-1)
		if current > maximum.Load() {
			maximum.Store(current)
		}
		return ReconcileResult{Transitioned: true, State: discovery.VisibilityCurrent}, nil
	})
	supervisor := testSupervisor(t, reconciler, ObserverFunc(func(event LifecycleEvent) { events <- event }))
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	deadline := time.After(time.Second)
	for {
		select {
		case event := <-events:
			if event.Code == "transition_recorded" {
				cancel()
				if err := <-done; err != nil {
					t.Fatal(err)
				}
				if maximum.Load() != 1 {
					t.Fatalf("maximum concurrency=%d", maximum.Load())
				}
				return
			}
		case <-deadline:
			t.Fatal("transition event not observed")
		}
	}
}

func TestSupervisorBackoffAndFailureLimit(t *testing.T) {
	var mutex sync.Mutex
	var events []LifecycleEvent
	supervisor := testSupervisor(t, reconcileFunc(func(context.Context) (ReconcileResult, error) { return ReconcileResult{}, errors.New("SECRET_CANARY") }),
		ObserverFunc(func(event LifecycleEvent) { mutex.Lock(); events = append(events, event); mutex.Unlock() }))
	supervisor.config.MaxConsecutiveErrors = 2
	if err := supervisor.Serve(t.Context()); !errors.Is(err, ErrConsecutiveFailures) {
		t.Fatalf("error=%v", err)
	}
	mutex.Lock()
	defer mutex.Unlock()
	for _, event := range events {
		if event.Code == "SECRET_CANARY" {
			t.Fatal("raw error became an event code")
		}
	}
	if len(events) < 5 || events[len(events)-2].Code != "failure_limit_reached" || events[len(events)-1].Code != "controller_stopped" {
		t.Fatalf("events=%+v", events)
	}
}

func TestSupervisorCancelsActiveCycleOnShutdown(t *testing.T) {
	started := make(chan struct{})
	reconciler := reconcileFunc(func(ctx context.Context) (ReconcileResult, error) {
		close(started)
		<-ctx.Done()
		return ReconcileResult{}, ctx.Err()
	})
	supervisor := testSupervisor(t, reconciler, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	<-started
	cancel()
	select {
	case err := <-done:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(time.Second):
		t.Fatal("shutdown did not complete")
	}
}

func testSupervisor(t *testing.T, reconciler Reconciler, observer LifecycleObserver) *Supervisor {
	t.Helper()
	supervisor, err := NewSupervisor(SupervisorConfig{Reconciler: reconciler, Observer: observer, PollInterval: 100 * time.Millisecond,
		InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: 200 * time.Millisecond,
		ShutdownGrace: 100 * time.Millisecond, ShutdownAbortWait: 100 * time.Millisecond, MaxConsecutiveErrors: 3,
		Jitter: func(time.Duration) time.Duration { return 0 }})
	if err != nil {
		t.Fatal(err)
	}
	return supervisor
}
