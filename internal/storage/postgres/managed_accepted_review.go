package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/webaccess"
)

var ErrManagedAcceptedReviewUnavailable = errors.New("managed accepted review is unavailable or inconsistent")

// CheckManagedAcceptedReview is dormant C12B2B2B2B1 groundwork. The current
// managed-local selection and accepted hybrid integrity checks share ONE
// read-only tenant snapshot and DB time. It calls private transaction cores,
// never the standalone wrappers, and returns only nil/fixed error.
// This proves consistency in that view, NOT original creation, deliberate
// approval, current signing-key eligibility, or authority after return.
// No one-use ceremony, provenance/action receipt, write or product caller.
func (s *Store) CheckManagedAcceptedReview(ctx context.Context, org string, session, csrf webaccess.OpaqueValue,
	selection CurrentJobSelection, compatibility execution.CompatibilityPolicy) error {
	if s == nil || s.db == nil || ctx == nil || ctx.Err() != nil || validateOrganizationID(org) != nil || !validCurrentJobSelection(selection) ||
		execution.ValidateCurrentCompatibility(compatibility) != nil {
		return ErrManagedAcceptedReviewUnavailable
	}
	key, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil {
		return ErrManagedAcceptedReviewUnavailable
	}
	if _, err := webaccess.DigestOpaque(csrf, webaccess.PurposeCSRF); err != nil {
		return ErrManagedAcceptedReviewUnavailable
	}
	if err := s.withReadOnlyReviewSnapshot(ctx, org, func(bounded context.Context, tx *sql.Tx, at time.Time) error {
		if err := checkCurrentManagedSelectionSnapshot(bounded, tx, org, key, csrf, selection, at); err != nil {
			return err
		}
		return checkAcceptedHybridSnapshot(bounded, tx, org, selection.JobID, compatibility, at)
	}); err != nil {
		return ErrManagedAcceptedReviewUnavailable
	}
	return nil
}
