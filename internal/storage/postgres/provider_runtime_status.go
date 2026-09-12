package postgres

import (
	"context"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
)

// ReadProviderRuntimeStatus projects deployment capability into a minimized
// private-admin status record. The supplied candidate is reloaded and matched
// exactly before the deployment source is consulted. The returned status is
// never reused as enablement or rollback authority.
func (s *Store) ReadProviderRuntimeStatus(ctx context.Context, authority providermanagement.Authority,
	candidate providermanagement.Candidate, at time.Time) (providermanagement.RuntimeCapabilityStatus, error) {
	if s == nil || providermanagement.ValidateAuthority(authority) != nil ||
		providermanagement.ValidateCandidate(candidate) != nil || authority.RequestedAt != at ||
		candidate.OrganizationID != authority.Principal.OrganizationID {
		return providermanagement.RuntimeCapabilityStatus{}, providermanagement.ErrForbidden
	}
	current, err := s.GetCandidate(ctx, authority, candidate.ProviderID)
	if err != nil || !sameRuntimeStatusCandidate(current, candidate) {
		return providermanagement.RuntimeCapabilityStatus{}, providermanagement.ErrConflict
	}
	return providermanagement.ReadRuntimeCapabilityStatus(ctx, s.providerRuntimeCapabilities, current, at)
}

func sameRuntimeStatusCandidate(left, right providermanagement.Candidate) bool {
	return left.OrganizationID == right.OrganizationID && left.ProviderID == right.ProviderID &&
		left.Version == right.Version && left.Plane == right.Plane &&
		left.Configuration.IdentityProfile == right.Configuration.IdentityProfile &&
		left.ConfigurationDigest == right.ConfigurationDigest
}
