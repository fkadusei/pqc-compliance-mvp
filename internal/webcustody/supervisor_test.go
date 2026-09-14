package webcustody

import (
	"context"
	"encoding/json"
	"errors"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type sequenceRunner struct {
	maximumAge time.Duration
	results    []CycleResult
	errors     []error
	calls      int
	unready    bool
}

func (runner *sequenceRunner) MaximumProfileAge() time.Duration { return runner.maximumAge }
func (runner *sequenceRunner) ProfileReady() bool               { return !runner.unready }
func (runner *sequenceRunner) RunOnce(context.Context, time.Time) (CycleResult, error) {
	index := runner.calls
	runner.calls++
	var result CycleResult
	var err error
	if index < len(runner.results) {
		result = runner.results[index]
	}
	if index < len(runner.errors) {
		err = runner.errors[index]
	}
	return result, err
}

func TestSupervisorRunsImmediatelyClosesOnFailureAndRecovers(t *testing.T) {
	canary := errors.New("SECRET-SUPERVISOR-CANARY")
	runner := &sequenceRunner{maximumAge: 10 * time.Second,
		results: []CycleResult{{intentInspected: 1, intentClosed: 1}, {}, {sessionInspected: 1, sessionClosed: 1}},
		errors:  []error{nil, canary, nil}}
	var events []LifecycleEvent
	supervisor := testSupervisor(t, runner, ObserverFunc(func(event LifecycleEvent) { events = append(events, event) }))
	now := testTime()
	supervisor.now = func() time.Time { value := now; now = now.Add(time.Second); return value }
	ctx, cancel := context.WithCancel(t.Context())
	var delays []time.Duration
	var statuses []SupervisorStatus
	supervisor.wait = func(_ context.Context, delay time.Duration) error {
		delays = append(delays, delay)
		statuses = append(statuses, supervisor.Status())
		if len(delays) == 3 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(delays, []time.Duration{time.Second, 100 * time.Millisecond, time.Second}) {
		t.Fatalf("delays=%v", delays)
	}
	if !statuses[0].Ready || statuses[0].ConsecutiveFailures != 0 || statuses[1].Ready ||
		statuses[1].ConsecutiveFailures != 1 || !statuses[2].Ready || statuses[2].ConsecutiveFailures != 0 {
		t.Fatalf("statuses=%+v", statuses)
	}
	if final := supervisor.Status(); final.Running || final.Ready || final.LastSuccessAt.IsZero() {
		t.Fatalf("final status=%+v", final)
	}
	for _, event := range events {
		encoded, _ := json.Marshal(event)
		if strings.Contains(string(encoded), canary.Error()) {
			t.Fatalf("raw error escaped in event: %s", encoded)
		}
	}
}

func TestSupervisorSerializesCyclesAndBoundsJitter(t *testing.T) {
	var active, maximum atomic.Int32
	runner := cycleRunnerFunc{
		maximumAge: 10 * time.Second,
		run: func(context.Context, time.Time) (CycleResult, error) {
			current := active.Add(1)
			defer active.Add(-1)
			for {
				prior := maximum.Load()
				if current <= prior || maximum.CompareAndSwap(prior, current) {
					break
				}
			}
			return CycleResult{}, nil
		},
	}
	supervisor := testSupervisor(t, runner, nil)
	supervisor.config.Jitter = func(time.Duration) time.Duration { return 10 * time.Second }
	ctx, cancel := context.WithCancel(t.Context())
	cycles := 0
	supervisor.wait = func(_ context.Context, delay time.Duration) error {
		cycles++
		if delay != 1500*time.Millisecond {
			t.Fatalf("bounded jitter delay=%s", delay)
		}
		if cycles == 2 {
			cancel()
			return context.Canceled
		}
		return nil
	}
	if err := supervisor.Serve(ctx); err != nil || maximum.Load() != 1 {
		t.Fatalf("error=%v maximum concurrency=%d", err, maximum.Load())
	}
}

func TestSupervisorRejectsInvalidConfigurationAndConcurrentServe(t *testing.T) {
	runner := &sequenceRunner{maximumAge: 10 * time.Second}
	base := validSupervisorConfig(runner)
	invalid := []SupervisorConfig{
		{},
		func() SupervisorConfig { value := base; value.PollInterval = 99 * time.Millisecond; return value }(),
		func() SupervisorConfig { value := base; value.PollInterval = 7 * time.Second; return value }(),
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
	}
	for index, config := range invalid {
		if _, err := NewSupervisor(config); err == nil {
			t.Fatalf("invalid configuration %d accepted", index)
		}
	}
	entered, release := make(chan struct{}), make(chan struct{})
	blocking := cycleRunnerFunc{maximumAge: 10 * time.Second, run: func(context.Context, time.Time) (CycleResult, error) {
		close(entered)
		<-release
		return CycleResult{}, nil
	}}
	supervisor := testSupervisor(t, blocking, nil)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	<-entered
	if err := supervisor.Serve(t.Context()); !errors.Is(err, ErrSupervisorRunning) {
		t.Fatalf("concurrent serve error=%v", err)
	}
	cancel()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorBoundsCancellationOfUnresponsiveCycle(t *testing.T) {
	entered, release := make(chan struct{}), make(chan struct{})
	runner := cycleRunnerFunc{maximumAge: 10 * time.Second, run: func(context.Context, time.Time) (CycleResult, error) {
		close(entered)
		<-release
		return CycleResult{}, nil
	}}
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
	if err := <-done; !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("shutdown error=%v", err)
	}
	close(release)
	if status := supervisor.Status(); status.Running || status.Ready {
		t.Fatalf("status=%+v", status)
	}
}

func TestSupervisorRejectsInvalidCycleResult(t *testing.T) {
	runner := &sequenceRunner{maximumAge: 10 * time.Second,
		results: []CycleResult{{intentInspected: 1, intentClosed: 2}}}
	supervisor := testSupervisor(t, runner, nil)
	ctx, cancel := context.WithCancel(t.Context())
	supervisor.wait = func(context.Context, time.Duration) error {
		cancel()
		return context.Canceled
	}
	if err := supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	if status := supervisor.Status(); status.Ready || status.ConsecutiveFailures != 1 {
		t.Fatalf("invalid result status=%+v", status)
	}
}

func TestSupervisorReadinessRepeatsCurrentProfileAndFreezesMaximumAge(t *testing.T) {
	runner := &sequenceRunner{maximumAge: 10 * time.Second}
	supervisor := testSupervisor(t, runner, nil)
	ctx, cancelFirst := context.WithCancel(t.Context())
	defer cancelFirst()
	supervisor.wait = func(context.Context, time.Duration) error {
		cancelFirst()
		return context.Canceled
	}
	if err := supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	supervisor.mu.Lock()
	supervisor.status.Running = true
	supervisor.status.Ready = true
	supervisor.mu.Unlock()
	runner.unready = true
	if supervisor.Status().Ready {
		t.Fatal("status ignored current profile readiness")
	}
	runner.unready = false
	runner.maximumAge = 20 * time.Second
	supervisor.stop()
	ctx, cancelSecond := context.WithCancel(t.Context())
	defer cancelSecond()
	supervisor.wait = func(context.Context, time.Duration) error {
		cancelSecond()
		return context.Canceled
	}
	if err := supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	if runner.calls != 1 || supervisor.Status().Ready {
		t.Fatalf("mutable age reached runner calls=%d status=%+v", runner.calls, supervisor.Status())
	}
}

func TestSupervisorRejectsTypedNilRunner(t *testing.T) {
	var runner *sequenceRunner
	config := validSupervisorConfig(runner)
	if _, err := NewSupervisor(config); err == nil {
		t.Fatal("typed-nil runner accepted")
	}
}

type cycleRunnerFunc struct {
	maximumAge time.Duration
	run        func(context.Context, time.Time) (CycleResult, error)
	unready    bool
}

func (runner cycleRunnerFunc) MaximumProfileAge() time.Duration { return runner.maximumAge }
func (runner cycleRunnerFunc) ProfileReady() bool               { return !runner.unready }
func (runner cycleRunnerFunc) RunOnce(ctx context.Context, at time.Time) (CycleResult, error) {
	return runner.run(ctx, at)
}

func testSupervisor(t *testing.T, runner CycleRunner, observer LifecycleObserver) *Supervisor {
	t.Helper()
	supervisor, err := NewSupervisor(validSupervisorConfig(runner))
	if err != nil {
		t.Fatal(err)
	}
	supervisor.config.Observer = observer
	if observer == nil {
		supervisor.config.Observer = ObserverFunc(func(LifecycleEvent) {})
	}
	return supervisor
}

func validSupervisorConfig(runner CycleRunner) SupervisorConfig {
	return SupervisorConfig{Runner: runner, PollInterval: time.Second, InitialErrorBackoff: 100 * time.Millisecond,
		MaximumErrorBackoff: 400 * time.Millisecond, ShutdownGrace: 100 * time.Millisecond,
		ShutdownAbortWait: 100 * time.Millisecond, Jitter: func(value time.Duration) time.Duration { return value }}
}
