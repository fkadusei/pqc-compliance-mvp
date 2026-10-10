package worker

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

type completionHeartbeatControl struct {
	ControlPlane
	beats          atomic.Int32
	started        chan struct{}
	failed         chan struct{}
	reject         bool
	invalidReceipt bool
}

func (c *completionHeartbeatControl) Heartbeat(ctx context.Context, req HeartbeatRequest) (execution.LeaseHeartbeat, error) {
	if c.beats.Add(1) == 1 {
		return c.ControlPlane.Heartbeat(ctx, req)
	}
	select {
	case <-c.started:
	case <-ctx.Done():
		return execution.LeaseHeartbeat{}, ctx.Err()
	}
	close(c.failed)
	return execution.LeaseHeartbeat{}, errors.New("controlled terminal heartbeat conflict")
}

func (c *completionHeartbeatControl) Submit(ctx context.Context, s execution.HybridResultSubmission) (execution.AcceptanceDecision, error) {
	close(c.started)
	select {
	case <-c.failed:
	case <-time.After(3 * time.Second):
		return execution.AcceptanceDecision{}, errors.New("controlled heartbeat did not arrive")
	}
	// Model a receiver acknowledgment arriving concurrently with the final
	// heartbeat. The inner fake returns a receipt; no authority is inferred from
	// the heartbeat failure. Rejection/malformed receipt must still fail closed.
	if c.reject {
		return execution.AcceptanceDecision{}, errors.New("controlled submission rejection")
	}
	d, err := c.ControlPlane.Submit(ctx, s)
	if c.invalidReceipt {
		d.Receipt.JobID = "other-job"
	}
	return d, err
}

func TestAcknowledgedCompletionSurvivesLateHeartbeat(t *testing.T) {
	for _, tc := range []struct {
		name            string
		reject, invalid bool
	}{
		{"accepted", false, false}, {"submission rejected", true, false}, {"invalid receipt", false, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
			c := &completionHeartbeatControl{ControlPlane: f.control, started: make(chan struct{}), failed: make(chan struct{}), reject: tc.reject, invalidReceipt: tc.invalid}
			f.runner.config.Control = c
			f.runner.config.HeartbeatInterval = 100 * time.Millisecond
			ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
			defer cancel()
			result, err := f.runner.RunOnce(ctx)
			if tc.reject || tc.invalid {
				if err == nil || len(f.outbox.pending) != 1 || f.outbox.deletes != 0 {
					t.Fatal("unacknowledged result became success or lost retry")
				}
			} else if err != nil || result.Status != execution.AcceptanceNew || len(f.outbox.pending) != 0 || f.outbox.deletes != 1 {
				t.Fatal("acknowledged completion was overwritten", err)
			}
		})
	}
}
