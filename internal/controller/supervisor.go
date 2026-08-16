package controller

import (
	"context"
	"errors"
	"time"
)

var (
	ErrConsecutiveFailures = errors.New("discovery controller: consecutive failure limit reached")
	ErrShutdownTimeout     = errors.New("discovery controller: shutdown deadline exceeded")
)

type LifecycleEvent struct {
	Code              string
	State             string
	ConsecutiveErrors int
	NextDelay         time.Duration
}

type LifecycleObserver interface{ Observe(LifecycleEvent) }
type ObserverFunc func(LifecycleEvent)

func (observer ObserverFunc) Observe(event LifecycleEvent) { observer(event) }

type SupervisorConfig struct {
	Reconciler           Reconciler
	Observer             LifecycleObserver
	PollInterval         time.Duration
	InitialErrorBackoff  time.Duration
	MaximumErrorBackoff  time.Duration
	ShutdownGrace        time.Duration
	ShutdownAbortWait    time.Duration
	MaxConsecutiveErrors int
	Jitter               func(time.Duration) time.Duration
}

type Supervisor struct{ config SupervisorConfig }
type reconcileOutcome struct {
	result ReconcileResult
	err    error
}

func NewSupervisor(config SupervisorConfig) (*Supervisor, error) {
	if config.Reconciler == nil {
		return nil, errors.New("discovery controller: reconciler is required")
	}
	if config.PollInterval < 100*time.Millisecond || config.PollInterval > 5*time.Minute ||
		config.InitialErrorBackoff < 100*time.Millisecond || config.InitialErrorBackoff > time.Minute ||
		config.MaximumErrorBackoff < config.InitialErrorBackoff || config.MaximumErrorBackoff > 10*time.Minute {
		return nil, errors.New("discovery controller: polling or backoff is outside reviewed bounds")
	}
	if config.ShutdownGrace < 100*time.Millisecond || config.ShutdownGrace > 10*time.Minute ||
		config.ShutdownAbortWait < 100*time.Millisecond || config.ShutdownAbortWait > time.Minute {
		return nil, errors.New("discovery controller: shutdown bounds are invalid")
	}
	if config.MaxConsecutiveErrors < 1 || config.MaxConsecutiveErrors > 1000 {
		return nil, errors.New("discovery controller: consecutive failure limit must be between 1 and 1000")
	}
	if config.Observer == nil {
		config.Observer = ObserverFunc(func(LifecycleEvent) {})
	}
	if config.Jitter == nil {
		config.Jitter = func(value time.Duration) time.Duration { return value }
	}
	return &Supervisor{config: config}, nil
}

// Serve performs exactly one bounded control-plane reconciliation at a time.
// It never logs raw errors or tenant/asset identifiers.
func (supervisor *Supervisor) Serve(ctx context.Context) error {
	consecutive := 0
	supervisor.observe(LifecycleEvent{Code: "controller_started"})
	for {
		if ctx.Err() != nil {
			supervisor.observe(LifecycleEvent{Code: "controller_stopped"})
			return nil
		}
		operationContext, cancel := context.WithCancel(context.Background())
		outcomes := make(chan reconcileOutcome, 1)
		go func() {
			result, err := supervisor.config.Reconciler.Reconcile(operationContext)
			outcomes <- reconcileOutcome{result: result, err: err}
		}()
		select {
		case outcome := <-outcomes:
			cancel()
			delay, done := supervisor.handle(outcome, &consecutive)
			if done {
				supervisor.observe(LifecycleEvent{Code: "controller_stopped"})
				return ErrConsecutiveFailures
			}
			if supervisor.wait(ctx, delay) != nil {
				supervisor.observe(LifecycleEvent{Code: "controller_stopped"})
				return nil
			}
		case <-ctx.Done():
			supervisor.observe(LifecycleEvent{Code: "shutdown_started"})
			grace := time.NewTimer(supervisor.config.ShutdownGrace)
			select {
			case <-outcomes:
				stopTimer(grace)
				cancel()
				supervisor.observe(LifecycleEvent{Code: "controller_stopped"})
				return nil
			case <-grace.C:
				cancel()
			}
			abort := time.NewTimer(supervisor.config.ShutdownAbortWait)
			select {
			case <-outcomes:
				stopTimer(abort)
				supervisor.observe(LifecycleEvent{Code: "shutdown_cancelled_active_cycle"})
				supervisor.observe(LifecycleEvent{Code: "controller_stopped"})
				return nil
			case <-abort.C:
				supervisor.observe(LifecycleEvent{Code: "shutdown_timeout"})
				return ErrShutdownTimeout
			}
		}
	}
}

func (supervisor *Supervisor) handle(outcome reconcileOutcome, consecutive *int) (time.Duration, bool) {
	if outcome.err != nil {
		*consecutive++
		delay := supervisor.delay(exponentialBackoff(supervisor.config.InitialErrorBackoff, supervisor.config.MaximumErrorBackoff, *consecutive))
		supervisor.observe(LifecycleEvent{Code: "cycle_failed", ConsecutiveErrors: *consecutive, NextDelay: delay})
		if *consecutive >= supervisor.config.MaxConsecutiveErrors {
			supervisor.observe(LifecycleEvent{Code: "failure_limit_reached", ConsecutiveErrors: *consecutive})
			return 0, true
		}
		return delay, false
	}
	*consecutive = 0
	if outcome.result.Transitioned {
		delay := supervisor.delay(supervisor.config.PollInterval)
		supervisor.observe(LifecycleEvent{Code: "transition_recorded", State: string(outcome.result.State), NextDelay: delay})
		return delay, false
	}
	delay := supervisor.delay(supervisor.config.PollInterval)
	supervisor.observe(LifecycleEvent{Code: "no_transition", NextDelay: delay})
	return delay, false
}

func (supervisor *Supervisor) delay(base time.Duration) time.Duration {
	value := supervisor.config.Jitter(base)
	if value < base/2 {
		return base / 2
	}
	if value > base+base/2 {
		return base + base/2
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

func exponentialBackoff(initial, maximum time.Duration, failures int) time.Duration {
	value := initial
	for index := 1; index < failures; index++ {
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
