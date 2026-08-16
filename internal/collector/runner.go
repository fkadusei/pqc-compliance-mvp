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
	PollInterval         time.Duration
	InitialErrorBackoff  time.Duration
	MaximumErrorBackoff  time.Duration
	MaxConsecutiveErrors int
	Jitter               func(time.Duration) time.Duration
}

type Supervisor struct{ config SupervisorConfig }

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
	return &Supervisor{config: config}, nil
}

func (supervisor *Supervisor) Serve(ctx context.Context) error {
	failures := 0
	for ctx.Err() == nil {
		_, err := supervisor.config.Runner.RunOnce(ctx)
		delay := supervisor.config.PollInterval
		if err != nil {
			failures++
			if failures >= supervisor.config.MaxConsecutiveErrors {
				return ErrCycleFailed
			}
			delay = collectorBackoff(supervisor.config.InitialErrorBackoff, supervisor.config.MaximumErrorBackoff, failures)
		} else {
			failures = 0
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
