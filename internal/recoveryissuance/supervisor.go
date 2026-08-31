package recoveryissuance

import (
	"context"
	"errors"
	"sync"
	"time"
)

var (
	ErrSupervisorRunning = errors.New("recovery reconciler: supervisor is already running")
	ErrShutdownTimeout   = errors.New("recovery reconciler: shutdown deadline exceeded")
)

// CycleRunner is the narrow runtime contract implemented by Reconciler.
// A cycle remains tenant-bound by the configured Reconciler and accepts no
// tenant, account, request, path, capability, or provider authority at runtime.
type CycleRunner interface {
	RunOnce(context.Context, time.Time) error
}

type SupervisorConfig struct {
	Runner                    CycleRunner
	Observer                  LifecycleObserver
	PollInterval              time.Duration
	InitialErrorBackoff       time.Duration
	MaximumErrorBackoff       time.Duration
	ShutdownGrace             time.Duration
	ShutdownAbortWait         time.Duration
	ReadinessFailureThreshold int
}

// SupervisorStatus is intentionally identifier- and error-free. It is safe to
// project into a private readiness probe without exposing recovery authority.
type SupervisorStatus struct {
	Running             bool
	Ready               bool
	ConsecutiveFailures int
	LastAttemptAt       time.Time
	LastSuccessAt       time.Time
}

type LifecycleEvent struct {
	Code                string
	ConsecutiveFailures int
	NextDelay           time.Duration
}

type LifecycleObserver interface{ Observe(LifecycleEvent) }
type ObserverFunc func(LifecycleEvent)

func (observer ObserverFunc) Observe(event LifecycleEvent) { observer(event) }

type Supervisor struct {
	config SupervisorConfig

	mu     sync.RWMutex
	status SupervisorStatus
	now    func() time.Time
	wait   func(context.Context, time.Duration) error
}

type cycleOutcome struct{ err error }

func NewSupervisor(config SupervisorConfig) (*Supervisor, error) {
	if config.Runner == nil {
		return nil, errors.New("recovery reconciler: runner is required")
	}
	if config.PollInterval < 100*time.Millisecond || config.PollInterval > 5*time.Minute ||
		config.InitialErrorBackoff < 100*time.Millisecond || config.InitialErrorBackoff > time.Minute ||
		config.MaximumErrorBackoff < config.InitialErrorBackoff || config.MaximumErrorBackoff > 10*time.Minute {
		return nil, errors.New("recovery reconciler: polling or backoff is outside reviewed bounds")
	}
	if config.ShutdownGrace < 100*time.Millisecond || config.ShutdownGrace > 10*time.Minute ||
		config.ShutdownAbortWait < 100*time.Millisecond || config.ShutdownAbortWait > time.Minute {
		return nil, errors.New("recovery reconciler: shutdown bounds are invalid")
	}
	if config.ReadinessFailureThreshold < 1 || config.ReadinessFailureThreshold > 1000 {
		return nil, errors.New("recovery reconciler: readiness failure threshold must be between 1 and 1000")
	}
	if config.Observer == nil {
		config.Observer = ObserverFunc(func(LifecycleEvent) {})
	}
	return &Supervisor{
		config: config,
		now:    func() time.Time { return time.Now().UTC() },
		wait:   waitForRecoveryCycle,
	}, nil
}

// Serve runs one reconciliation immediately, then polls sequentially. A
// dependency failure never exits the supervisor: it closes readiness after the
// configured threshold and retries with capped exponential backoff. Cancellation
// is propagated to the active cycle and bounded by the reviewed shutdown limits.
func (supervisor *Supervisor) Serve(ctx context.Context) error {
	if !supervisor.begin() {
		return ErrSupervisorRunning
	}
	defer supervisor.stop()
	supervisor.observe(LifecycleEvent{Code: "reconciler_started"})
	defer supervisor.observe(LifecycleEvent{Code: "reconciler_stopped"})

	for {
		if ctx.Err() != nil {
			return nil
		}
		operationContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
		outcomes := make(chan cycleOutcome, 1)
		attemptedAt := supervisor.now().UTC()
		go func() {
			outcomes <- cycleOutcome{err: supervisor.config.Runner.RunOnce(operationContext, attemptedAt)}
		}()

		select {
		case outcome := <-outcomes:
			cancel()
			if ctx.Err() != nil {
				return nil
			}
			delay := supervisor.recordOutcome(attemptedAt, outcome.err)
			if supervisor.wait(ctx, delay) != nil {
				return nil
			}
		case <-ctx.Done():
			supervisor.observe(LifecycleEvent{Code: "shutdown_started"})
			if supervisor.finishShutdown(cancel, outcomes) {
				return nil
			}
			return ErrShutdownTimeout
		}
	}
}

func (supervisor *Supervisor) Status() SupervisorStatus {
	supervisor.mu.RLock()
	defer supervisor.mu.RUnlock()
	return supervisor.status
}

func (supervisor *Supervisor) begin() bool {
	supervisor.mu.Lock()
	defer supervisor.mu.Unlock()
	if supervisor.status.Running {
		return false
	}
	supervisor.status = SupervisorStatus{Running: true}
	return true
}

func (supervisor *Supervisor) stop() {
	supervisor.mu.Lock()
	supervisor.status.Running = false
	supervisor.status.Ready = false
	supervisor.mu.Unlock()
}

func (supervisor *Supervisor) recordOutcome(attemptedAt time.Time, cycleErr error) time.Duration {
	supervisor.mu.Lock()
	supervisor.status.LastAttemptAt = attemptedAt
	if cycleErr == nil {
		supervisor.status.Ready = true
		supervisor.status.ConsecutiveFailures = 0
		supervisor.status.LastSuccessAt = attemptedAt
		supervisor.mu.Unlock()
		delay := supervisor.config.PollInterval
		supervisor.observe(LifecycleEvent{Code: "cycle_succeeded", NextDelay: delay})
		return delay
	}
	failures := supervisor.status.ConsecutiveFailures + 1
	supervisor.status.ConsecutiveFailures = failures
	if failures >= supervisor.config.ReadinessFailureThreshold {
		supervisor.status.Ready = false
	}
	supervisor.mu.Unlock()
	delay := recoveryBackoff(supervisor.config.InitialErrorBackoff, supervisor.config.MaximumErrorBackoff, failures)
	supervisor.observe(LifecycleEvent{Code: "cycle_failed", ConsecutiveFailures: failures, NextDelay: delay})
	return delay
}

func (supervisor *Supervisor) finishShutdown(cancel context.CancelFunc, outcomes <-chan cycleOutcome) bool {
	grace := time.NewTimer(supervisor.config.ShutdownGrace)
	defer stopRecoveryTimer(grace)
	select {
	case <-outcomes:
		cancel()
		return true
	case <-grace.C:
		cancel()
	}
	abort := time.NewTimer(supervisor.config.ShutdownAbortWait)
	defer stopRecoveryTimer(abort)
	select {
	case <-outcomes:
		supervisor.observe(LifecycleEvent{Code: "shutdown_cancelled_active_cycle"})
		return true
	case <-abort.C:
		supervisor.observe(LifecycleEvent{Code: "shutdown_timeout"})
		return false
	}
}

func (supervisor *Supervisor) observe(event LifecycleEvent) {
	supervisor.config.Observer.Observe(event)
}

func recoveryBackoff(initial, maximum time.Duration, failures int) time.Duration {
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

func waitForRecoveryCycle(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer stopRecoveryTimer(timer)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func stopRecoveryTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}
