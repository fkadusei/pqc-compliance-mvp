package worker

import (
	"context"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

var (
	ErrConsecutiveFailures = errors.New("worker supervisor: consecutive failure limit reached")
	ErrShutdownTimeout     = errors.New("worker supervisor: shutdown deadline exceeded")
)

type RunOnceRunner interface {
	RunOnce(context.Context) (RunResult, error)
}

type LifecycleEvent struct {
	Code               string
	JobID              string
	AcceptanceStatus   execution.AcceptanceStatus
	Retried            bool
	ConsecutiveErrors  int
	NextDelay          time.Duration
	FailureDisposition execution.FailureDisposition
	FailureCode        execution.FailureCode
}

type LifecycleObserver interface {
	Observe(LifecycleEvent)
}

type ObserverFunc func(LifecycleEvent)

func (observe ObserverFunc) Observe(event LifecycleEvent) { observe(event) }

type SupervisorConfig struct {
	Runner               RunOnceRunner
	Observer             LifecycleObserver
	PollInterval         time.Duration
	InitialErrorBackoff  time.Duration
	MaximumErrorBackoff  time.Duration
	ShutdownGrace        time.Duration
	ShutdownAbortWait    time.Duration
	MaxConsecutiveErrors int
	Jitter               func(time.Duration) time.Duration
}

type Supervisor struct {
	config SupervisorConfig
}

type runOutcome struct {
	result RunResult
	err    error
}

func NewSupervisor(config SupervisorConfig) (*Supervisor, error) {
	if config.Runner == nil {
		return nil, errors.New("worker supervisor: runner is required")
	}
	if config.PollInterval < 100*time.Millisecond || config.PollInterval > 5*time.Minute {
		return nil, errors.New("worker supervisor: poll interval must be between 100 milliseconds and 5 minutes")
	}
	if config.InitialErrorBackoff < 100*time.Millisecond || config.InitialErrorBackoff > time.Minute {
		return nil, errors.New("worker supervisor: initial error backoff must be between 100 milliseconds and 1 minute")
	}
	if config.MaximumErrorBackoff < config.InitialErrorBackoff || config.MaximumErrorBackoff > 10*time.Minute {
		return nil, errors.New("worker supervisor: maximum error backoff must be at least the initial backoff and at most 10 minutes")
	}
	if config.ShutdownGrace < 100*time.Millisecond || config.ShutdownGrace > 10*time.Minute || config.ShutdownAbortWait < 100*time.Millisecond || config.ShutdownAbortWait > time.Minute {
		return nil, errors.New("worker supervisor: shutdown grace must be 100 milliseconds-10 minutes and abort wait must be 100 milliseconds-1 minute")
	}
	if config.MaxConsecutiveErrors < 1 || config.MaxConsecutiveErrors > 1000 {
		return nil, errors.New("worker supervisor: consecutive error limit must be between 1 and 1000")
	}
	if config.Observer == nil {
		config.Observer = ObserverFunc(func(LifecycleEvent) {})
	}
	if config.Jitter == nil {
		config.Jitter = func(value time.Duration) time.Duration { return value }
	}
	return &Supervisor{config: config}, nil
}

// Serve runs exactly one RunOnce call at a time. Cancellation stops new work,
// grants the active call a grace period, then cancels its context and waits a
// final bounded interval. The supervisor never logs raw errors because provider
// or transport errors may contain sensitive operational data.
func (supervisor *Supervisor) Serve(ctx context.Context) error {
	consecutiveErrors := 0
	supervisor.observe(LifecycleEvent{Code: "worker_started"})
	for {
		if ctx.Err() != nil {
			supervisor.observe(LifecycleEvent{Code: "worker_stopped"})
			return nil
		}
		operationContext, cancelOperation := context.WithCancel(context.Background())
		outcomes := make(chan runOutcome, 1)
		go func() {
			result, err := supervisor.config.Runner.RunOnce(operationContext)
			outcomes <- runOutcome{result: result, err: err}
		}()

		select {
		case outcome := <-outcomes:
			cancelOperation()
			delay, done, err := supervisor.handleOutcome(outcome, &consecutiveErrors)
			if done {
				supervisor.observe(LifecycleEvent{Code: "worker_stopped"})
				return err
			}
			if err := supervisor.wait(ctx, delay); err != nil {
				supervisor.observe(LifecycleEvent{Code: "worker_stopped"})
				return nil
			}
		case <-ctx.Done():
			supervisor.observe(LifecycleEvent{Code: "shutdown_started"})
			grace := time.NewTimer(supervisor.config.ShutdownGrace)
			select {
			case <-outcomes:
				stopTimer(grace)
				cancelOperation()
				supervisor.observe(LifecycleEvent{Code: "worker_stopped"})
				return nil
			case <-grace.C:
				cancelOperation()
			}
			abort := time.NewTimer(supervisor.config.ShutdownAbortWait)
			select {
			case <-outcomes:
				stopTimer(abort)
				supervisor.observe(LifecycleEvent{Code: "shutdown_cancelled_active_job"})
				supervisor.observe(LifecycleEvent{Code: "worker_stopped"})
				return nil
			case <-abort.C:
				supervisor.observe(LifecycleEvent{Code: "shutdown_timeout"})
				return ErrShutdownTimeout
			}
		}
	}
}

func (supervisor *Supervisor) handleOutcome(outcome runOutcome, consecutiveErrors *int) (time.Duration, bool, error) {
	if errors.Is(outcome.err, ErrNoWork) {
		*consecutiveErrors = 0
		delay := supervisor.delay(supervisor.config.PollInterval)
		supervisor.observe(LifecycleEvent{Code: "queue_empty", NextDelay: delay})
		return delay, false, nil
	}
	if outcome.err != nil {
		*consecutiveErrors++
		base := exponentialBackoff(supervisor.config.InitialErrorBackoff, supervisor.config.MaximumErrorBackoff, *consecutiveErrors)
		delay := supervisor.delay(base)
		supervisor.observe(LifecycleEvent{Code: "cycle_failed", ConsecutiveErrors: *consecutiveErrors, NextDelay: delay})
		if *consecutiveErrors >= supervisor.config.MaxConsecutiveErrors {
			supervisor.observe(LifecycleEvent{Code: "failure_limit_reached", ConsecutiveErrors: *consecutiveErrors})
			return 0, true, ErrConsecutiveFailures
		}
		return delay, false, nil
	}
	*consecutiveErrors = 0
	if outcome.result.FailureDisposition != "" {
		eventCode := "job_failed"
		delay := time.Duration(0)
		switch outcome.result.FailureDisposition {
		case execution.FailureRetryQueued:
			eventCode, delay = "job_retry_queued", supervisor.delay(supervisor.config.PollInterval)
		case execution.FailureDeadLettered:
			eventCode = "job_dead_lettered"
		case execution.FailureCancelled:
			eventCode = "job_cancelled"
		}
		supervisor.observe(LifecycleEvent{Code: eventCode, JobID: outcome.result.JobID,
			FailureDisposition: outcome.result.FailureDisposition, FailureCode: outcome.result.FailureCode, NextDelay: delay})
		return delay, false, nil
	}
	supervisor.observe(LifecycleEvent{Code: "result_accepted", JobID: outcome.result.JobID,
		AcceptanceStatus: outcome.result.Status, Retried: outcome.result.Retried})
	return 0, false, nil
}

func (supervisor *Supervisor) delay(base time.Duration) time.Duration {
	value := supervisor.config.Jitter(base)
	minimum, maximum := base/2, base+base/2
	if value < minimum {
		return minimum
	}
	if value > maximum {
		return maximum
	}
	return value
}

func (supervisor *Supervisor) wait(ctx context.Context, delay time.Duration) error {
	if delay <= 0 {
		return nil
	}
	timer := time.NewTimer(delay)
	defer stopTimer(timer)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func (supervisor *Supervisor) observe(event LifecycleEvent) {
	supervisor.config.Observer.Observe(event)
}

func exponentialBackoff(initial, maximum time.Duration, consecutiveErrors int) time.Duration {
	if consecutiveErrors <= 1 {
		return initial
	}
	value := initial
	for index := 1; index < consecutiveErrors; index++ {
		if value >= maximum/2 {
			return maximum
		}
		value *= 2
	}
	if value > maximum {
		return maximum
	}
	return value
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}
