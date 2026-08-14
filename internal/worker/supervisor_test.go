package worker

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

type scriptedRunner struct {
	mutex    sync.Mutex
	outcomes []runOutcome
	calls    int
	block    func(context.Context)
}

func (runner *scriptedRunner) RunOnce(ctx context.Context) (RunResult, error) {
	runner.mutex.Lock()
	runner.calls++
	if runner.block != nil {
		block := runner.block
		runner.mutex.Unlock()
		block(ctx)
		return RunResult{}, ctx.Err()
	}
	if len(runner.outcomes) == 0 {
		runner.mutex.Unlock()
		return RunResult{}, ErrNoWork
	}
	outcome := runner.outcomes[0]
	runner.outcomes = runner.outcomes[1:]
	runner.mutex.Unlock()
	return outcome.result, outcome.err
}

type recordingObserver struct {
	mutex  sync.Mutex
	events []LifecycleEvent
}

func (observer *recordingObserver) Observe(event LifecycleEvent) {
	observer.mutex.Lock()
	defer observer.mutex.Unlock()
	observer.events = append(observer.events, event)
}

func testSupervisor(t *testing.T, runner RunOnceRunner, observer LifecycleObserver) *Supervisor {
	t.Helper()
	supervisor, err := NewSupervisor(SupervisorConfig{Runner: runner, Observer: observer,
		PollInterval: 100 * time.Millisecond, InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: 400 * time.Millisecond,
		ShutdownGrace: 100 * time.Millisecond, ShutdownAbortWait: 100 * time.Millisecond, MaxConsecutiveErrors: 3,
		Jitter: func(value time.Duration) time.Duration { return value }})
	if err != nil {
		t.Fatal(err)
	}
	return supervisor
}

func TestSupervisorRunsOneCycleAtATimeAndStopsWhileIdle(t *testing.T) {
	runner := &scriptedRunner{outcomes: []runOutcome{{result: RunResult{JobID: "job-001", Status: execution.AcceptanceNew}}}}
	observer := &recordingObserver{}
	supervisor := testSupervisor(t, runner, observer)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	deadline := time.After(2 * time.Second)
	for {
		runner.mutex.Lock()
		calls := runner.calls
		runner.mutex.Unlock()
		if calls >= 2 {
			break
		}
		select {
		case <-deadline:
			t.Fatal("supervisor did not complete successful cycle and poll again")
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	observer.mutex.Lock()
	defer observer.mutex.Unlock()
	var accepted, empty bool
	for _, event := range observer.events {
		accepted = accepted || event.Code == "result_accepted" && event.JobID == "job-001"
		empty = empty || event.Code == "queue_empty"
	}
	if !accepted || !empty {
		t.Fatalf("unexpected lifecycle events: %+v", observer.events)
	}
}

func TestSupervisorBackoffIsBoundedAndStopsAtFailureLimit(t *testing.T) {
	runner := &scriptedRunner{outcomes: []runOutcome{{err: errors.New("one")}, {err: errors.New("two")}, {err: errors.New("three")}}}
	observer := &recordingObserver{}
	supervisor := testSupervisor(t, runner, observer)
	if err := supervisor.Serve(t.Context()); !errors.Is(err, ErrConsecutiveFailures) {
		t.Fatalf("failure limit error=%v", err)
	}
	observer.mutex.Lock()
	defer observer.mutex.Unlock()
	var delays []time.Duration
	for _, event := range observer.events {
		if event.Code == "cycle_failed" {
			delays = append(delays, event.NextDelay)
		}
	}
	want := []time.Duration{100 * time.Millisecond, 200 * time.Millisecond, 400 * time.Millisecond}
	if len(delays) != len(want) {
		t.Fatalf("backoff events=%+v", observer.events)
	}
	for index := range want {
		if delays[index] != want[index] {
			t.Fatalf("delays=%v want=%v", delays, want)
		}
	}
}

func TestSupervisorTreatsReportedJobFailureAsHandledLifecycle(t *testing.T) {
	runner := &scriptedRunner{outcomes: []runOutcome{{result: RunResult{JobID: "job-001",
		FailureDisposition: execution.FailureDeadLettered, FailureCode: execution.FailureScan}}}}
	observer := &recordingObserver{}
	supervisor := testSupervisor(t, runner, observer)
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	deadline := time.After(time.Second)
	for {
		observer.mutex.Lock()
		found := false
		for _, event := range observer.events {
			found = found || event.Code == "job_dead_lettered" && event.JobID == "job-001" && event.FailureCode == execution.FailureScan
		}
		observer.mutex.Unlock()
		if found {
			break
		}
		select {
		case <-deadline:
			t.Fatalf("dead-letter lifecycle event missing: %+v", observer.events)
		case <-time.After(5 * time.Millisecond):
		}
	}
	cancel()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorGracefulShutdownAllowsActiveCycleToFinish(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{})
	runner := &scriptedRunner{block: func(context.Context) { close(started); <-release }}
	supervisor := testSupervisor(t, runner, &recordingObserver{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	<-started
	cancel()
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

func TestSupervisorCancelsAfterGraceAndBoundsUncooperativeShutdown(t *testing.T) {
	started := make(chan struct{})
	cancelled := make(chan struct{})
	runner := &scriptedRunner{block: func(ctx context.Context) { close(started); <-ctx.Done(); close(cancelled) }}
	supervisor := testSupervisor(t, runner, &recordingObserver{})
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	go func() { done <- supervisor.Serve(ctx) }()
	<-started
	cancel()
	select {
	case <-cancelled:
	case <-time.After(time.Second):
		t.Fatal("active cycle was not cancelled after grace")
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}

	stuckStarted := make(chan struct{})
	stuckRelease := make(chan struct{})
	stuck := &scriptedRunner{block: func(context.Context) { close(stuckStarted); <-stuckRelease }}
	stuckSupervisor := testSupervisor(t, stuck, &recordingObserver{})
	stuckContext, stop := context.WithCancel(t.Context())
	stuckDone := make(chan error, 1)
	go func() { stuckDone <- stuckSupervisor.Serve(stuckContext) }()
	<-stuckStarted
	stop()
	if err := <-stuckDone; !errors.Is(err, ErrShutdownTimeout) {
		t.Fatalf("uncooperative shutdown error=%v", err)
	}
	close(stuckRelease)
}

func TestSupervisorConfigurationAndJitterBounds(t *testing.T) {
	if _, err := NewSupervisor(SupervisorConfig{}); err == nil {
		t.Fatal("empty supervisor configuration accepted")
	}
	runner := &scriptedRunner{}
	supervisor, err := NewSupervisor(SupervisorConfig{Runner: runner, PollInterval: time.Second,
		InitialErrorBackoff: time.Second, MaximumErrorBackoff: 2 * time.Second,
		ShutdownGrace: time.Second, ShutdownAbortWait: time.Second, MaxConsecutiveErrors: 1,
		Jitter: func(time.Duration) time.Duration { return time.Hour }})
	if err != nil {
		t.Fatal(err)
	}
	if got := supervisor.delay(time.Second); got != 1500*time.Millisecond {
		t.Fatalf("excessive jitter was not bounded: %s", got)
	}
	if exponentialBackoff(time.Second, 5*time.Second, 10) != 5*time.Second {
		t.Fatal("exponential backoff exceeded maximum")
	}
}
