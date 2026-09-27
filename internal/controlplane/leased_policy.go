package controlplane

import (
	"context"
	"net/http"
	"time"

	"github.com/example/pqcscan/internal/execution"
)

type leasedPolicyStore interface {
	ResolveLeasedPolicy(context.Context, string, string, execution.PolicyReadRequest, time.Time) (execution.LeasedPolicy, error)
}

func (s *Server) resolveLeasedPolicy(w http.ResponseWriter, r *http.Request) {
	if r.URL.RawQuery != "" {
		writeAPIError(w, r, http.StatusBadRequest, "invalid_request", "query parameters are not accepted")
		return
	}
	store, ok := s.store.(leasedPolicyStore)
	if !ok {
		writeAPIError(w, r, http.StatusServiceUnavailable, "unavailable", "policy resolution is unavailable")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 1024)
	var req execution.PolicyReadRequest
	if s.decodeJSON(w, r, &req) != nil {
		return
	}
	p := principalFrom(r)
	value, err := store.ResolveLeasedPolicy(r.Context(), p.OrganizationID, p.Subject, req, s.clock().UTC())
	if err != nil || value.OrganizationID != p.OrganizationID || value.RunnerID != p.Subject || value.JobID != req.JobID || value.LeaseID != req.LeaseID || value.LeaseAttempt != req.LeaseAttempt {
		writeAPIError(w, r, http.StatusForbidden, "policy_unavailable", "leased policy is unavailable")
		return
	}
	writeJSON(w, http.StatusOK, value)
}
