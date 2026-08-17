package collector

import (
	"context"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

var ErrCycleFailed = errors.New("repository collector: cycle failed")

type ControlPlane interface {
	Lease(context.Context) (discovery.CollectorAuthority, bool, error)
	Complete(context.Context, discovery.CollectorAuthority, discovery.CollectorCoverage) error
}

type Collector interface {
	Collect(context.Context, discovery.CollectorAuthority) (discovery.CollectorResult, error)
}

type Runner struct {
	control   ControlPlane
	collector Collector
}

func NewRunner(control ControlPlane, repositoryCollector Collector) (*Runner, error) {
	if control == nil || repositoryCollector == nil {
		return nil, errors.New("repository collector: control plane and collector are required")
	}
	return &Runner{control: control, collector: repositoryCollector}, nil
}

// RunOnce leases at most one server-governed authority, performs one bounded
// read-only collection, and durably closes coverage. Raw provider errors are
// deliberately collapsed at this workload boundary.
func (runner *Runner) RunOnce(ctx context.Context) (bool, error) {
	authority, found, err := runner.control.Lease(ctx)
	if err != nil {
		return false, ErrCycleFailed
	}
	if !found {
		return false, nil
	}
	result, collectErr := runner.collector.Collect(ctx, authority)
	coverage := result.Coverage
	if discovery.ValidateCollectorCoverage(coverage) != nil || coverage.ScopeID != authority.ScopeID {
		coverage = discovery.CollectorCoverage{ScopeID: authority.ScopeID, State: discovery.CoverageFailed,
			ExpectedTargets: 1, FailureCode: "RUNNER_UNAVAILABLE"}
		collectErr = ErrCycleFailed
	}
	if err := runner.control.Complete(ctx, authority, coverage); err != nil {
		return true, ErrCycleFailed
	}
	if collectErr != nil {
		return true, ErrCycleFailed
	}
	return true, nil
}

type SupervisorConfig struct {
	Runner               *Runner
	Observer             LifecycleObserver
	PollInterval         time.Duration
	InitialErrorBackoff  time.Duration
	MaximumErrorBackoff  time.Duration
	MaxConsecutiveErrors int
	Jitter               func(time.Duration) time.Duration
}

type Supervisor struct{ config SupervisorConfig }

type LifecycleEvent struct {
	Code              string
	ConsecutiveErrors int
	NextDelay         time.Duration
}

type LifecycleObserver interface{ Observe(LifecycleEvent) }
type ObserverFunc func(LifecycleEvent)

func (observer ObserverFunc) Observe(event LifecycleEvent) { observer(event) }

func NewSupervisor(config SupervisorConfig) (*Supervisor, error) {
	if config.Runner == nil || config.PollInterval < 100*time.Millisecond || config.PollInterval > 5*time.Minute ||
		config.InitialErrorBackoff < 100*time.Millisecond || config.InitialErrorBackoff > time.Minute ||
		config.MaximumErrorBackoff < config.InitialErrorBackoff || config.MaximumErrorBackoff > 10*time.Minute ||
		config.MaxConsecutiveErrors < 1 || config.MaxConsecutiveErrors > 1000 {
		return nil, errors.New("repository collector: supervisor configuration is outside reviewed bounds")
	}
	if config.Jitter == nil {
		config.Jitter = func(value time.Duration) time.Duration { return value }
	}
	if config.Observer == nil {
		config.Observer = ObserverFunc(func(LifecycleEvent) {})
	}
	return &Supervisor{config: config}, nil
}

// SetObserver replaces the no-op observer before Serve starts. The executable
// uses this to bind secret-safe lifecycle events to readiness and logs.
func (supervisor *Supervisor) SetObserver(observer LifecycleObserver) {
	if observer != nil {
		supervisor.config.Observer = observer
	}
}

func (supervisor *Supervisor) Serve(ctx context.Context) error {
	failures := 0
	supervisor.observe(LifecycleEvent{Code: "collector_started"})
	defer supervisor.observe(LifecycleEvent{Code: "collector_stopped"})
	for ctx.Err() == nil {
		worked, err := supervisor.config.Runner.RunOnce(ctx)
		delay := supervisor.config.PollInterval
		if err != nil {
			failures++
			delay = collectorBackoff(supervisor.config.InitialErrorBackoff, supervisor.config.MaximumErrorBackoff, failures)
			supervisor.observe(LifecycleEvent{Code: "cycle_failed", ConsecutiveErrors: failures, NextDelay: delay})
			if failures >= supervisor.config.MaxConsecutiveErrors {
				supervisor.observe(LifecycleEvent{Code: "failure_limit_reached", ConsecutiveErrors: failures})
				return ErrCycleFailed
			}
		} else {
			failures = 0
			code := "no_run"
			if worked {
				code = "run_completed"
			}
			supervisor.observe(LifecycleEvent{Code: code, NextDelay: delay})
		}
		delay = supervisor.config.Jitter(delay)
		if delay < 50*time.Millisecond {
			delay = 50 * time.Millisecond
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			if !timer.Stop() {
				<-timer.C
			}
			return nil
		case <-timer.C:
		}
	}
	return nil
}

func (supervisor *Supervisor) observe(event LifecycleEvent) {
	supervisor.config.Observer.Observe(event)
}

func collectorBackoff(initial, maximum time.Duration, failures int) time.Duration {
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
