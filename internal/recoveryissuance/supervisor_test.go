package recoveryissuance

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

type sequenceCycleRunner struct {
	errors []error
	calls  int
}

func (runner *sequenceCycleRunner) RunOnce(context.Context, time.Time) error {
	index := runner.calls
	runner.calls++
	if index < len(runner.errors) {
		return runner.errors[index]
	}
	return nil
}

func validSupervisorConfig(runner CycleRunner) SupervisorConfig {
	return SupervisorConfig{
		Runner:                    runner,
		PollInterval:              time.Second,
		InitialErrorBackoff:       100 * time.Millisecond,
		MaximumErrorBackoff:       400 * time.Millisecond,
		ShutdownGrace:             100 * time.Millisecond,
		ShutdownAbortWait:         100 * time.Millisecond,
		ReadinessFailureThreshold: 2,
	}
}

func TestSupervisorRunsImmediatelyBacksOffAndRecoversReadiness(t *testing.T) {
	runner := &sequenceCycleRunner{errors: []error{errors.New("database detail one"), errors.New("database detail two"), nil}}
	ctx, cancel := context.WithCancel(t.Context())
	var events []LifecycleEvent
	config := validSupervisorConfig(runner)
	config.Observer = ObserverFunc(func(event LifecycleEvent) { events = append(events, event) })
	supervisor, err := NewSupervisor(config)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 8, 30, 15, 0, 0, 0, time.UTC)
	supervisor.now = func() time.Time { value := now; now = now.Add(time.Second); return value }
	var delays []time.Duration
	supervisor.wait = func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		if len(delays) == 3 {
			cancel()
			return context.Canceled
		}
		return nil
	}

	if err = supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	if runner.calls != 3 {
		t.Fatalf("calls=%d want=3", runner.calls)
	}
	if !reflect.DeepEqual(delays, []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, time.Second}) {
		t.Fatalf("delays=%v", delays)
	}
	status := supervisor.Status()
	if status.Running || status.Ready || status.ConsecutiveFailures != 0 || status.LastSuccessAt.IsZero() {
		t.Fatalf("status=%+v", status)
	}
	wantCodes := []string{"reconciler_started", "cycle_failed", "cycle_failed", "cycle_succeeded", "reconciler_stopped"}
	if len(events) != len(wantCodes) {
		t.Fatalf("events=%+v", events)
	}
	for index, code := range wantCodes {
		if events[index].Code != code {
			t.Fatalf("events[%d]=%+v want=%s", index, events[index], code)
		}
	}
	for _, event := range events {
		if event.Code == "database detail one" || event.Code == "database detail two" {
			t.Fatalf("raw error escaped: %+v", event)
		}
	}
}

func TestSupervisorCapsBackoffAndClosesReadiness(t *testing.T) {
	runner := &sequenceCycleRunner{errors: []error{nil, errors.New("one"), errors.New("two"), errors.New("three"), errors.New("four")}}
	ctx, cancel := context.WithCancel(t.Context())
	supervisor, err := NewSupervisor(validSupervisorConfig(runner))
	if err != nil {
		t.Fatal(err)
	}
	var statuses []SupervisorStatus
	var delays []time.Duration
	supervisor.wait = func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		statuses = append(statuses, supervisor.Status())
		if len(delays) == 5 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err = supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(delays, []time.Duration{time.Second, 100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond, 400 * time.Millisecond}) {
		t.Fatalf("delays=%v", delays)
	}
	if !statuses[1].Ready || statuses[1].ConsecutiveFailures != 1 {
		t.Fatalf("single transient failure closed readiness: %+v", statuses[1])
	}
	if statuses[2].Ready || statuses[2].ConsecutiveFailures != 2 {
		t.Fatalf("failure threshold did not close readiness: %+v", statuses[2])
	}
}

func TestSupervisorRejectsInvalidConfigurationAndConcurrentServe(t *testing.T) {
	base := validSupervisorConfig(CycleRunnerFunc(func(context.Context, time.Time) error { return nil }))
	invalid := []SupervisorConfig{
		{},
		func() SupervisorConfig { value := base; value.PollInterval = 99 * time.Millisecond; return value }(),
		func() SupervisorConfig {
			value := base
			value.InitialErrorBackoff = 99 * time.Millisecond
			return value
		}(),
		func() SupervisorConfig {
			value := base
			value.MaximumErrorBackoff = 99 * time.Millisecond
			return value
		}(),
		func() SupervisorConfig { value := base; value.ShutdownGrace = 99 * time.Millisecond; return value }(),
		func() SupervisorConfig { value := base; value.ShutdownAbortWait = 99 * time.Millisecond; return value }(),
		func() SupervisorConfig { value := base; value.ReadinessFailureThreshold = 0; return value }(),
	}
	for index, config := range invalid {
		if _, err := NewSupervisor(config); err == nil {
			t.Fatalf("invalid configuration %d accepted", index)
		}
	}
	runner := &blockingCycleRunner{entered: make(chan struct{}), release: make(chan struct{})}
	supervisor, err := NewSupervisor(validSupervisorConfig(runner))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	<-runner.entered
	if err = supervisor.Serve(t.Context()); !errors.Is(err, ErrSupervisorRunning) {
		t.Fatalf("concurrent serve error=%v", err)
	}
	cancel()
	close(runner.release)
	if err = <-done; err != nil {
		t.Fatal(err)
	}
}

type blockingCycleRunner struct {
	entered chan struct{}
	release chan struct{}
}

func (runner *blockingCycleRunner) RunOnce(ctx context.Context, _ time.Time) error {
	close(runner.entered)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-runner.release:
		return nil
	}
}

func TestSupervisorBoundsCancellationOfUnresponsiveCycle(t *testing.T) {
	release := make(chan struct{})
	entered := make(chan struct{})
	runner := CycleRunnerFunc(func(context.Context, time.Time) error { close(entered); <-release; return nil })
	config := validSupervisorConfig(runner)
	config.ShutdownGrace = 100 * time.Millisecond
	config.ShutdownAbortWait = 100 * time.Millisecond
	supervisor, err := NewSupervisor(config)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	<-entered
	cancel()
	if err = <-done; !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("error=%v", err)
	}
	close(release)
	if supervisor.Status().Running || supervisor.Status().Ready {
		t.Fatalf("status=%+v", supervisor.Status())
	}
}

type CycleRunnerFunc func(context.Context, time.Time) error

func (run CycleRunnerFunc) RunOnce(ctx context.Context, now time.Time) error { return run(ctx, now) }
