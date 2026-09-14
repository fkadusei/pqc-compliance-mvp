package webcustody

import (
	"context"
	"errors"
	"sync"
	"time"

	authintent "github.com/example/pqcscan/internal/authintent/production"
	sessioncustody "github.com/example/pqcscan/internal/sessioncustody/production"
)

var (
	ErrSupervisorRunning = errors.New("web custody: supervisor is already running")
	ErrShutdownTimeout   = errors.New("web custody: shutdown deadline exceeded")
)

type CycleRunner interface {
	RunOnce(context.Context, time.Time) (CycleResult, error)
	MaximumProfileAge() time.Duration
	ProfileReady() bool
}

type LifecycleEvent struct {
	Code                string
	ConsecutiveFailures int
	NextDelay           time.Duration
}

type LifecycleObserver interface{ Observe(LifecycleEvent) }
type ObserverFunc func(LifecycleEvent)

func (observer ObserverFunc) Observe(event LifecycleEvent) { observer(event) }

type SupervisorConfig struct {
	Runner              CycleRunner
	Observer            LifecycleObserver
	PollInterval        time.Duration
	InitialErrorBackoff time.Duration
	MaximumErrorBackoff time.Duration
	ShutdownGrace       time.Duration
	ShutdownAbortWait   time.Duration
	Jitter              func(time.Duration) time.Duration
}

// SupervisorStatus is deliberately identifier-, count-, and error-free. It is
// suitable for a private readiness projection but is not authentication or
// material authority.
type SupervisorStatus struct {
	Running             bool
	Ready               bool
	ConsecutiveFailures int
	LastAttemptAt       time.Time
	LastSuccessAt       time.Time
}

type Supervisor struct {
	config SupervisorConfig

	mu         sync.RWMutex
	status     SupervisorStatus
	profileAge time.Duration
	now        func() time.Time
	wait       func(context.Context, time.Duration) error
}

type cycleOutcome struct {
	result CycleResult
	err    error
}

func NewSupervisor(config SupervisorConfig) (*Supervisor, error) {
	if interfaceIsNil(config.Runner) {
		return nil, errors.New("web custody: runner profile age invalid")
	}
	profileAge := config.Runner.MaximumProfileAge()
	if profileAge < 5*time.Second || profileAge > 5*time.Minute {
		return nil, errors.New("web custody: runner profile age invalid")
	}
	if config.PollInterval < 100*time.Millisecond || config.PollInterval > 5*time.Minute ||
		config.PollInterval+config.PollInterval/2 >= profileAge ||
		config.InitialErrorBackoff < 100*time.Millisecond || config.InitialErrorBackoff > time.Minute ||
		config.MaximumErrorBackoff < config.InitialErrorBackoff || config.MaximumErrorBackoff > 10*time.Minute {
		return nil, errors.New("web custody: polling or backoff outside reviewed bounds")
	}
	if config.ShutdownGrace < 100*time.Millisecond || config.ShutdownGrace > 10*time.Minute ||
		config.ShutdownAbortWait < 100*time.Millisecond || config.ShutdownAbortWait > time.Minute {
		return nil, errors.New("web custody: shutdown bounds invalid")
	}
	if config.Observer == nil {
		config.Observer = ObserverFunc(func(LifecycleEvent) {})
	}
	if config.Jitter == nil {
		config.Jitter = func(value time.Duration) time.Duration { return value }
	}
	return &Supervisor{config: config, profileAge: profileAge,
		now:  func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) },
		wait: waitForCycle}, nil
}

// Serve runs immediately and serializes complete cycles. Any uncertainty
// closes readiness on the first failure while liveness and bounded retry
// continue. Cancellation reaches the active cycle and has explicit grace and
// abort bounds.
func (supervisor *Supervisor) Serve(ctx context.Context) error {
	if supervisor == nil || ctx == nil {
		return ErrCycleUnavailable
	}
	if !supervisor.begin() {
		return ErrSupervisorRunning
	}
	defer supervisor.stop()
	supervisor.observe(LifecycleEvent{Code: "custody_supervisor_started"})
	defer supervisor.observe(LifecycleEvent{Code: "custody_supervisor_stopped"})
	for {
		if ctx.Err() != nil {
			return nil
		}
		operationContext, cancel := context.WithCancel(context.WithoutCancel(ctx))
		outcomes := make(chan cycleOutcome, 1)
		attemptedAt := supervisor.now().UTC().Truncate(time.Microsecond)
		go func() {
			if supervisor.config.Runner.MaximumProfileAge() != supervisor.profileAge {
				outcomes <- cycleOutcome{err: ErrCycleUnavailable}
				return
			}
			result, err := supervisor.config.Runner.RunOnce(operationContext, attemptedAt)
			outcomes <- cycleOutcome{result: result, err: err}
		}()
		select {
		case outcome := <-outcomes:
			cancel()
			if ctx.Err() != nil {
				return nil
			}
			delay := supervisor.recordOutcome(attemptedAt, outcome)
			if supervisor.wait(ctx, delay) != nil {
				return nil
			}
		case <-ctx.Done():
			supervisor.observe(LifecycleEvent{Code: "custody_shutdown_started"})
			if supervisor.finishShutdown(cancel, outcomes) {
				return nil
			}
			return ErrShutdownTimeout
		}
	}
}

func (supervisor *Supervisor) Status() SupervisorStatus {
	if supervisor == nil {
		return SupervisorStatus{}
	}
	supervisor.mu.RLock()
	status := supervisor.status
	supervisor.mu.RUnlock()
	if status.Ready && !supervisor.config.Runner.ProfileReady() {
		status.Ready = false
	}
	return status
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

func (supervisor *Supervisor) recordOutcome(attemptedAt time.Time, outcome cycleOutcome) time.Duration {
	supervisor.mu.Lock()
	supervisor.status.LastAttemptAt = attemptedAt
	if outcome.err == nil && validCycleResult(outcome.result) && supervisor.config.Runner.ProfileReady() {
		supervisor.status.Ready = true
		supervisor.status.ConsecutiveFailures = 0
		supervisor.status.LastSuccessAt = attemptedAt
		supervisor.mu.Unlock()
		delay := supervisor.delay(supervisor.config.PollInterval)
		supervisor.observe(LifecycleEvent{Code: "custody_cycle_succeeded", NextDelay: delay})
		return delay
	}
	failures := supervisor.status.ConsecutiveFailures + 1
	supervisor.status.Ready = false
	supervisor.status.ConsecutiveFailures = failures
	supervisor.mu.Unlock()
	delay := supervisor.delay(exponentialBackoff(supervisor.config.InitialErrorBackoff,
		supervisor.config.MaximumErrorBackoff, failures))
	supervisor.observe(LifecycleEvent{Code: "custody_cycle_failed", ConsecutiveFailures: failures, NextDelay: delay})
	return delay
}

func validCycleResult(result CycleResult) bool {
	return result.intentInspected >= 0 && result.intentClosed >= 0 && result.intentClosed <= result.intentInspected &&
		result.intentInspected <= authintent.MaximumReconciliationBatch && result.sessionInspected >= 0 &&
		result.sessionClosed >= 0 && result.sessionClosed <= result.sessionInspected &&
		result.sessionInspected <= sessioncustody.MaximumReconciliationBatch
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

func (supervisor *Supervisor) finishShutdown(cancel context.CancelFunc, outcomes <-chan cycleOutcome) bool {
	grace := time.NewTimer(supervisor.config.ShutdownGrace)
	defer stopTimer(grace)
	select {
	case <-outcomes:
		cancel()
		return true
	case <-grace.C:
		cancel()
	}
	abort := time.NewTimer(supervisor.config.ShutdownAbortWait)
	defer stopTimer(abort)
	select {
	case <-outcomes:
		supervisor.observe(LifecycleEvent{Code: "custody_shutdown_cancelled_active_cycle"})
		return true
	case <-abort.C:
		supervisor.observe(LifecycleEvent{Code: "custody_shutdown_timeout"})
		return false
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

func waitForCycle(ctx context.Context, delay time.Duration) error {
	timer := time.NewTimer(delay)
	defer stopTimer(timer)
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return nil
	}
}

func stopTimer(timer *time.Timer) {
	if !timer.Stop() {
		select {
		case <-timer.C:
		default:
		}
	}
}
