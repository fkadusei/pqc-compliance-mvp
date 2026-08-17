package collector

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

type fakeControl struct {
	authority discovery.CollectorAuthority
	found     bool
	leaseErr  error
	coverage  discovery.CollectorCoverage
	complete  error
}

func (control *fakeControl) Lease(context.Context) (discovery.CollectorAuthority, bool, error) {
	return control.authority, control.found, control.leaseErr
}
func (control *fakeControl) Complete(_ context.Context, _ discovery.CollectorAuthority, coverage discovery.CollectorCoverage) error {
	control.coverage = coverage
	return control.complete
}

type fakeCollector struct {
	result discovery.CollectorResult
	err    error
}

func (collector fakeCollector) Collect(context.Context, discovery.CollectorAuthority) (discovery.CollectorResult, error) {
	return collector.result, collector.err
}

func TestRunnerClosesExactCoverageAndNoWork(t *testing.T) {
	authority := testAuthority()
	control := &fakeControl{authority: authority, found: true}
	runner, err := NewRunner(control, fakeCollector{result: discovery.CollectorResult{Coverage: discovery.CollectorCoverage{
		ScopeID: authority.ScopeID, State: discovery.CoverageComplete, ExpectedTargets: 1, ObservedTargets: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	worked, err := runner.RunOnce(t.Context())
	if err != nil || !worked || control.coverage.State != discovery.CoverageComplete {
		t.Fatalf("worked=%v coverage=%+v error=%v", worked, control.coverage, err)
	}
	control.found = false
	worked, err = runner.RunOnce(t.Context())
	if err != nil || worked {
		t.Fatalf("no work worked=%v error=%v", worked, err)
	}
}

func TestRunnerFailsClosedAndStillReportsCoverage(t *testing.T) {
	authority := testAuthority()
	control := &fakeControl{authority: authority, found: true}
	runner, _ := NewRunner(control, fakeCollector{result: discovery.CollectorResult{Coverage: discovery.CollectorCoverage{
		ScopeID: authority.ScopeID, State: discovery.CoverageFailed, ExpectedTargets: 1, FailureCode: "PROVIDER_UNAVAILABLE"}},
		err: errors.New("provider secret")})
	worked, err := runner.RunOnce(t.Context())
	if !worked || !errors.Is(err, ErrCycleFailed) || control.coverage.FailureCode != "PROVIDER_UNAVAILABLE" ||
		err.Error() != ErrCycleFailed.Error() {
		t.Fatalf("worked=%v coverage=%+v error=%v", worked, control.coverage, err)
	}
}

func TestSupervisorReportsClosedFailureAndRecoveryEvents(t *testing.T) {
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	control := &recoveringControl{}
	runner, err := NewRunner(control, fakeCollector{})
	if err != nil {
		t.Fatal(err)
	}
	var events []LifecycleEvent
	supervisor, err := NewSupervisor(SupervisorConfig{Runner: runner, PollInterval: 100 * time.Millisecond,
		InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: 100 * time.Millisecond, MaxConsecutiveErrors: 3,
		Observer: ObserverFunc(func(event LifecycleEvent) {
			events = append(events, event)
			if event.Code == "no_run" {
				cancel()
			}
		})})
	if err != nil {
		t.Fatal(err)
	}
	if err := supervisor.Serve(ctx); err != nil {
		t.Fatal(err)
	}
	want := []string{"collector_started", "cycle_failed", "no_run", "collector_stopped"}
	if len(events) != len(want) {
		t.Fatalf("events=%+v", events)
	}
	for index, code := range want {
		if events[index].Code != code {
			t.Fatalf("events[%d]=%+v want=%s", index, events[index], code)
		}
	}
	if events[1].ConsecutiveErrors != 1 || events[1].NextDelay != 100*time.Millisecond {
		t.Fatalf("failure event=%+v", events[1])
	}
}

type recoveringControl struct{ calls int }

func (control *recoveringControl) Lease(context.Context) (discovery.CollectorAuthority, bool, error) {
	control.calls++
	if control.calls == 1 {
		return discovery.CollectorAuthority{}, false, errors.New("database unavailable")
	}
	return discovery.CollectorAuthority{}, false, nil
}

func (*recoveringControl) Complete(context.Context, discovery.CollectorAuthority, discovery.CollectorCoverage) error {
	return nil
}

func testAuthority() discovery.CollectorAuthority {
	now := time.Date(2026, 8, 16, 4, 0, 0, 0, time.UTC)
	return discovery.CollectorAuthority{SchemaVersion: discovery.CollectorAuthoritySchemaVersion,
		OrganizationID: "org-001", CollectorID: "collector-001", IntegrationID: "github-001", ScopeID: "payments-main",
		RunID: "run-0123456789abcdef0123456789abcdef", AssetID: "payments", RepositoryID: "example/payments",
		Ref: "refs/heads/main", AuthorizedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}
