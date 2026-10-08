package execution

import (
	"errors"
	"time"
)

var errSourceContextCapability = errors.New("source context job/lease capability is unavailable or inconsistent")

// ValidateLeaseCapabilityForJob is the server-side lease-write guard. The
// current database migration additionally forbids non-nil capability storage.
func ValidateLeaseCapabilityForJob(job ScanJob, lease ResultLease) error {
	switch job.SchemaVersion {
	case JobSchemaVersion, PolicyJobSchemaVersion, NPMJobSchemaVersion:
		if lease.SourceContextCapability != nil {
			return errSourceContextCapability
		}
		return nil
	case SourceContextJobSchemaVersion:
		return ValidateSourceContextLeaseCapability(job, lease)
	default:
		return errSourceContextCapability
	}
}

// ValidateSourceContextLeaseCapability checks the exact dormant job/lease
// pairing. Current control-plane and worker paths do not issue this lease.
// Passing this check is not permission to execute or accept a report.
func ValidateSourceContextLeaseCapability(job ScanJob, lease ResultLease) error {
	if job.SchemaVersion != SourceContextJobSchemaVersion || ValidateJob(job) != nil ||
		job.SourceContextCapability == nil || lease.SourceContextCapability == nil ||
		*job.SourceContextCapability != *lease.SourceContextCapability ||
		lease.JobID != job.JobID || lease.OrganizationID != job.OrganizationID ||
		!policyReadID.MatchString(lease.ID) || !policyReadID.MatchString(lease.RunnerID) ||
		lease.Attempt == 0 || !lease.Active ||
		lease.SignatureProfile != HybridSignatureProfile ||
		ValidateHybridSignatureKeyRefs(lease.SignatureProfile, lease.Signers[:]) != nil ||
		lease.AcquiredAt.IsZero() || lease.ExpiresAt.IsZero() ||
		lease.AcquiredAt.Location() != time.UTC || lease.ExpiresAt.Location() != time.UTC ||
		lease.AcquiredAt.Before(job.RequestedAt) || !lease.ExpiresAt.After(lease.AcquiredAt) ||
		lease.ExpiresAt.After(job.Deadline) {
		return errSourceContextCapability
	}
	return nil
}
