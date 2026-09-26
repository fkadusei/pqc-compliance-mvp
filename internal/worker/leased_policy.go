package worker

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/policyprofile"
)

// ResolvePolicy has no generic profile-ID lookup and grants no activation authority.
// The worker execution loop does not consume this capability until signed policy
// execution/acceptance is integrated in the next boundary.
func (c *HTTPControlPlane) ResolvePolicy(ctx context.Context, g LeaseGrant) (execution.LeasedPolicy, error) {
	req := execution.PolicyReadRequest{JobID: g.Job.JobID, LeaseID: g.Lease.ID, LeaseAttempt: g.Lease.Attempt}
	if execution.ValidatePolicyReadRequest(req) != nil {
		return execution.LeasedPolicy{}, execution.ErrPolicyRead
	}
	resp, err := c.post(ctx, "/v1/runner/policy", req)
	if err != nil {
		return execution.LeasedPolicy{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return execution.LeasedPolicy{}, execution.ErrPolicyRead
	}
	var value execution.LeasedPolicy
	body, err := io.ReadAll(io.LimitReader(resp.Body, policyprofile.MaxProfileBytes+4097))
	if err != nil || len(body) > policyprofile.MaxProfileBytes+4096 {
		return execution.LeasedPolicy{}, execution.ErrPolicyRead
	}
	resp.Body = io.NopCloser(bytes.NewReader(body))
	if c.decode(resp, &value) != nil || execution.ValidateLeasedPolicy(value, g.Job, g.Lease, time.Now().UTC()) != nil {
		return execution.LeasedPolicy{}, execution.ErrPolicyRead
	}
	return value, nil
}
