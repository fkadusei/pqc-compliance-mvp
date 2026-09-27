package execution

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"time"

	"github.com/example/pqcscan/internal/policyprofile"
)

var ErrPolicyRead = errors.New("leased policy is unavailable or invalid")
var policyReadID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

type PolicyReadRequest struct {
	JobID        string `json:"job_id"`
	LeaseID      string `json:"lease_id"`
	LeaseAttempt uint64 `json:"lease_attempt"`
}

// Exact keys and duplicate rejection prevent ambiguous authority requests.
func (r *PolicyReadRequest) UnmarshalJSON(body []byte) error {
	if len(body) > 1024 {
		return ErrPolicyRead
	}
	d := json.NewDecoder(bytes.NewReader(body))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return ErrPolicyRead
	}
	seen := map[string]bool{}
	var out PolicyReadRequest
	for d.More() {
		k, err := d.Token()
		if err != nil {
			return ErrPolicyRead
		}
		key, ok := k.(string)
		if !ok || seen[key] {
			return ErrPolicyRead
		}
		seen[key] = true
		switch key {
		case "job_id":
			err = d.Decode(&out.JobID)
		case "lease_id":
			err = d.Decode(&out.LeaseID)
		case "lease_attempt":
			err = d.Decode(&out.LeaseAttempt)
		default:
			return ErrPolicyRead
		}
		if err != nil {
			return ErrPolicyRead
		}
	}
	if t, err = d.Token(); err != nil || t != json.Delim('}') {
		return ErrPolicyRead
	}
	if _, err = d.Token(); err != io.EOF {
		return ErrPolicyRead
	}
	if ValidatePolicyReadRequest(out) != nil {
		return ErrPolicyRead
	}
	*r = out
	return nil
}
func ValidatePolicyReadRequest(r PolicyReadRequest) error {
	if !policyReadID.MatchString(r.JobID) || !policyReadID.MatchString(r.LeaseID) || r.LeaseAttempt == 0 {
		return ErrPolicyRead
	}
	return nil
}

type LeasedPolicy struct {
	RegistryDigest string                `json:"registry_digest"`
	SchemaVersion  string                `json:"schema_version"`
	OrganizationID string                `json:"organization_id"`
	RunnerID       string                `json:"runner_id"`
	JobID          string                `json:"job_id"`
	LeaseID        string                `json:"lease_id"`
	LeaseAttempt   uint64                `json:"lease_attempt"`
	Policy         PolicyRef             `json:"policy"`
	Profile        policyprofile.Profile `json:"profile"`
	ResolvedAt     time.Time             `json:"resolved_at"`
	ExpiresAt      time.Time             `json:"expires_at"`
}

func ValidateLeasedPolicy(p LeasedPolicy, job ScanJob, lease ResultLease, at time.Time) error {
	if !policyReadID.MatchString(p.OrganizationID) || !policyReadID.MatchString(p.RunnerID) || !isUTC(at) || !isUTC(p.ResolvedAt) || !isUTC(p.ExpiresAt) {
		return ErrPolicyRead
	}
	if p.SchemaVersion != "1.0.0" || p.OrganizationID != job.OrganizationID || p.OrganizationID != lease.OrganizationID || p.RunnerID != lease.RunnerID || p.JobID != job.JobID || p.JobID != lease.JobID || p.LeaseID != lease.ID || p.LeaseAttempt != lease.Attempt || p.Policy != job.Policy || !lease.Active {
		return ErrPolicyRead
	}
	// A current server heartbeat may extend the lease beyond the original
	// grant expiry; acceptance still checks the authoritative current lease.
	if at.IsZero() || p.ResolvedAt.IsZero() || p.ResolvedAt.After(at.Add(5*time.Second)) || !at.Before(p.ExpiresAt) || !p.ResolvedAt.Before(p.ExpiresAt) || p.ResolvedAt.Before(lease.AcquiredAt) || p.ExpiresAt.After(job.Deadline) {
		return ErrPolicyRead
	}
	if p.Profile.ID != job.Policy.Name || p.Profile.Version != job.Policy.Version || p.Profile.Issuer.Type != policyprofile.AuthorityOrganization || p.Profile.Issuer.ID != job.OrganizationID || policyprofile.VerifyDigest(p.Profile, job.Policy.Digest) != nil || policyprofile.VerifyDigest(p.Profile, p.RegistryDigest) != nil || !policyprofile.ActiveAt(p.Profile, at) || !policyprofile.ActiveAt(p.Profile, p.ResolvedAt) {
		return ErrPolicyRead
	}
	if p.Profile.ExpiresAt != nil && p.ExpiresAt.After(*p.Profile.ExpiresAt) {
		return ErrPolicyRead
	}
	return nil
}
