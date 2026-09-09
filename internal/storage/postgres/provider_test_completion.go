package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

type providerTestCompletion struct {
	proof      providermanagement.TestProof
	digest     string
	state      webaccess.CorrelationDigest
	persisted  bool
	recordedAt time.Time
}

type providerBrowserTestCompletion interface {
	providermanagement.Tester
	validate(*ProviderBrowserStore, context.Context, *sql.Tx, webaccess.SessionRecord, providermanagement.BrowserCommand, time.Time) error
	finish(*ProviderBrowserStore, context.Context, *sql.Tx, providermanagement.BrowserCommand, time.Time) error
	wasPersisted() bool
}

func (completion *providerTestCompletion) wasPersisted() bool { return completion.persisted }

// CompleteProviderTestAttempt is a trusted coordinator entry point, never a
// JSON endpoint accepting proof fields. Only verified, exclusively claimed
// ceremony facts may be supplied. B3D2 still authorizes and confirms the write.
func (browser *ProviderBrowserStore) CompleteProviderTestAttempt(ctx context.Context, session, csrf, confirmation, state webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, proof providermanagement.TestProof, at time.Time) (providermanagement.Result, error) {
	request, err := command.TestRequest()
	if err != nil || providermanagement.ValidateTestProof(proof) != nil || proof.TestID != request.TestID ||
		proof.ProviderID != request.ProviderID || proof.ProviderVersion != request.ExpectedProviderVersion || browser == nil || proof.OrganizationID != browser.organizationID {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	key, err := webaccess.DigestOpaque(state, webaccess.PurposeOAuthState)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrForbidden
	}
	body, err := json.Marshal(proof)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	digest, err := contentdigest.Compute(body, contentdigest.SHA3_384)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	completion := &providerTestCompletion{proof: proof.DefensiveCopy(), digest: digest, state: key, recordedAt: at}
	return browser.executeProviderConfirmation(ctx, session, csrf, confirmation, command, at, completion)
}

func (completion *providerTestCompletion) TestProvider(_ context.Context, candidate providermanagement.Candidate, request providermanagement.TestRequest) (providermanagement.TestProof, error) {
	proof := completion.proof.DefensiveCopy()
	proof.TestedAt = completion.recordedAt
	if providermanagement.ValidateTestProofAgainstCandidate(proof, candidate, request, completion.recordedAt) != nil {
		return providermanagement.TestProof{}, providermanagement.ErrConflict
	}
	return proof, nil
}

func (browser *ProviderBrowserStore) validateTestCompletion(ctx context.Context, tx *sql.Tx, session webaccess.SessionRecord,
	command providermanagement.BrowserCommand, at time.Time, completion *providerTestCompletion) error {
	completion.persisted = false
	digest, err := command.Digest()
	if err != nil {
		return err
	}
	var claimed, completed sql.NullTime
	var prior sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT claimed_at,completed_at,completion_digest FROM web_provider_test_attempts
	WHERE organization_id=$1 AND test_id=$2 AND request_id=$3 AND command_digest=$4
	AND provider_id=$5 AND provider_version=$6 AND configuration_digest=$7 AND access_plane=$8
	AND session_profile=$9 AND session_digest=$10 AND state_profile=$11 AND state_purpose=$12 AND state_digest=$13
	AND issued_at<=$14 AND expires_at>$14 FOR UPDATE`, browser.organizationID, completion.proof.TestID, command.RequestID(), digest,
		completion.proof.ProviderID, completion.proof.ProviderVersion, completion.proof.ConfigurationDigest, completion.proof.Plane,
		session.Key.ProfileVersion, session.Key.Value, completion.state.ProfileVersion, completion.state.Purpose, completion.state.Value, at).Scan(&claimed, &completed, &prior)
	if err == sql.ErrNoRows {
		return providermanagement.ErrConflict
	}
	if err != nil {
		return err
	}
	if !claimed.Valid || completion.proof.TestedAt.Before(claimed.Time) {
		return providermanagement.ErrConflict
	}
	if completed.Valid {
		if !prior.Valid || prior.String != completion.digest || completed.Time.Before(completion.proof.TestedAt) {
			return providermanagement.ErrConflict
		}
		completion.persisted = true
		return nil
	}
	if completion.proof.TestedAt.After(at) || !at.Before(completion.proof.ExpiresAt) {
		return providermanagement.ErrConflict
	}
	return nil
}

func (completion *providerTestCompletion) validate(browser *ProviderBrowserStore, ctx context.Context, tx *sql.Tx, session webaccess.SessionRecord,
	command providermanagement.BrowserCommand, at time.Time) error {
	return browser.validateTestCompletion(ctx, tx, session, command, at, completion)
}

func (browser *ProviderBrowserStore) finishTestCompletion(ctx context.Context, tx *sql.Tx, command providermanagement.BrowserCommand,
	at time.Time, completion *providerTestCompletion) error {
	result, err := tx.ExecContext(ctx, `UPDATE web_provider_test_attempts SET completed_at=$1,completion_digest=$2
	WHERE organization_id=$3 AND test_id=$4 AND request_id=$5 AND claimed_at IS NOT NULL AND completed_at IS NULL`,
		at, completion.digest, browser.organizationID, completion.proof.TestID, command.RequestID())
	if err != nil {
		return err
	}
	n, err := result.RowsAffected()
	if err != nil || n != 1 {
		return providermanagement.ErrConflict
	}
	return nil
}

func (completion *providerTestCompletion) finish(browser *ProviderBrowserStore, ctx context.Context, tx *sql.Tx, command providermanagement.BrowserCommand, at time.Time) error {
	return browser.finishTestCompletion(ctx, tx, command, at, completion)
}
