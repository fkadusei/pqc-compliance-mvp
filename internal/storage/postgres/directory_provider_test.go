package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

func (browser *ProviderBrowserStore) ClaimDirectoryProviderTest(ctx context.Context, session, csrf, confirmation webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time) (providermanagement.Candidate, time.Time, error) {
	request, requestErr := command.TestRequest()
	commandDigest, commandErr := command.Digest()
	confirmationDigest, confirmationErr := webaccess.DigestOpaque(confirmation, webaccess.PurposeProviderMutation)
	if browser == nil || requestErr != nil || commandErr != nil || confirmationErr != nil || !providerBrowserTime(at) {
		return providermanagement.Candidate{}, time.Time{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var candidate providermanagement.Candidate
	var expires time.Time
	err := browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorize(scoped, tx, session, csrf, command, at)
		if err != nil {
			return err
		}
		candidate, err = loadProviderCandidate(scoped, tx, browser.organizationID, request.ProviderID, true)
		if err != nil || candidate.Version != request.ExpectedProviderVersion || candidate.Configuration.IdentityProfile != identityprofile.IdentityLDAP ||
			(candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged && candidate.State != providermanagement.StateTested) {
			return providermanagement.ErrConflict
		}
		var issued time.Time
		var consumed sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT issued_at,expires_at,consumed_at FROM web_provider_browser_intents
		WHERE organization_id=$1 AND intent_profile=$2 AND intent_purpose=$3 AND intent_digest=$4
		AND session_profile=$5 AND session_digest=$6 AND action='test' AND command_digest=$7
		AND request_id=$8 AND provider_id=$9 FOR UPDATE`, browser.organizationID, confirmationDigest.ProfileVersion,
			confirmationDigest.Purpose, confirmationDigest.Value, record.Key.ProfileVersion, record.Key.Value,
			commandDigest, request.RequestID, request.ProviderID).Scan(&issued, &expires, &consumed)
		if err != nil || consumed.Valid || at.Before(issued) || !at.Before(expires) {
			return providermanagement.ErrConflict
		}
		if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,73001))`, browser.organizationID); err != nil {
			return err
		}
		var total, pending int
		if err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER(WHERE completed_at IS NULL AND expires_at>$2)
		FROM web_directory_provider_test_attempts WHERE organization_id=$1`, browser.organizationID, at).Scan(&total, &pending); err != nil {
			return err
		}
		if total >= 4096 || pending >= 64 {
			return providermanagement.ErrUnavailable
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO web_directory_provider_test_attempts(
		organization_id,test_id,request_id,command_digest,provider_id,provider_version,configuration_digest,access_plane,
		session_profile,session_digest,confirmation_profile,confirmation_purpose,confirmation_digest,claimed_at,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, browser.organizationID, request.TestID,
			request.RequestID, commandDigest, candidate.ProviderID, candidate.Version, candidate.ConfigurationDigest, candidate.Plane,
			record.Key.ProfileVersion, record.Key.Value, confirmationDigest.ProfileVersion, confirmationDigest.Purpose,
			confirmationDigest.Value, at, expires)
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, browser.organizationID, "user", authority.Principal.Subject,
			"identity_provider.directory_test_claimed", "identity_provider", candidate.ProviderID,
			map[string]any{"test_id": request.TestID, "access_plane": candidate.Plane, "provider_version": candidate.Version})
	})
	if err != nil {
		return providermanagement.Candidate{}, time.Time{}, providerBrowserError(err)
	}
	return candidate.DefensiveCopy(), expires.UTC(), nil
}

type directoryProviderTestCompletion struct {
	proof      providermanagement.TestProof
	digest     string
	key        webaccess.CorrelationDigest
	persisted  bool
	recordedAt time.Time
}

func (completion *directoryProviderTestCompletion) wasPersisted() bool { return completion.persisted }

func (completion *directoryProviderTestCompletion) TestProvider(_ context.Context, candidate providermanagement.Candidate,
	request providermanagement.TestRequest) (providermanagement.TestProof, error) {
	proof := completion.proof.DefensiveCopy()
	proof.TestedAt = completion.recordedAt
	proof.ExpiresAt = completion.recordedAt.Add(providermanagement.MaximumTestProofAge)
	if providermanagement.ValidateTestProofAgainstCandidate(proof, candidate, request, completion.recordedAt) != nil {
		return providermanagement.TestProof{}, providermanagement.ErrConflict
	}
	return proof, nil
}

func (browser *ProviderBrowserStore) CompleteDirectoryProviderTest(ctx context.Context, session, csrf, confirmation webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, proof providermanagement.TestProof, at time.Time) (providermanagement.Result, error) {
	request, err := command.TestRequest()
	if browser == nil || err != nil || proof.IdentityProfile != identityprofile.IdentityLDAP || proof.TestID != request.TestID ||
		proof.ProviderID != request.ProviderID || proof.ProviderVersion != request.ExpectedProviderVersion || proof.OrganizationID != browser.organizationID {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	if providermanagement.ValidateTestProof(proof) != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	key, err := webaccess.DigestOpaque(confirmation, webaccess.PurposeProviderMutation)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrForbidden
	}
	body, err := json.Marshal(proof)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	digest, err := contentdigest.Compute(body, contentdigest.SHA3_384)
	clear(body)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrUnavailable
	}
	completion := &directoryProviderTestCompletion{proof: proof.DefensiveCopy(), digest: digest, key: key, recordedAt: at}
	return browser.executeProviderConfirmation(ctx, session, csrf, confirmation, command, at, completion)
}

func (completion *directoryProviderTestCompletion) validate(browser *ProviderBrowserStore, ctx context.Context, tx *sql.Tx,
	session webaccess.SessionRecord, command providermanagement.BrowserCommand, at time.Time) error {
	completion.persisted = false
	commandDigest, err := command.Digest()
	if err != nil {
		return err
	}
	var claimed, expires time.Time
	var completed sql.NullTime
	var prior sql.NullString
	err = tx.QueryRowContext(ctx, `SELECT claimed_at,expires_at,completed_at,completion_digest
	FROM web_directory_provider_test_attempts WHERE organization_id=$1 AND test_id=$2 AND request_id=$3
	AND command_digest=$4 AND provider_id=$5 AND provider_version=$6 AND configuration_digest=$7 AND access_plane=$8
	AND session_profile=$9 AND session_digest=$10 AND confirmation_profile=$11 AND confirmation_purpose=$12
	AND confirmation_digest=$13 FOR UPDATE`, browser.organizationID, completion.proof.TestID, command.RequestID(), commandDigest,
		completion.proof.ProviderID, completion.proof.ProviderVersion, completion.proof.ConfigurationDigest, completion.proof.Plane,
		session.Key.ProfileVersion, session.Key.Value, completion.key.ProfileVersion, completion.key.Purpose, completion.key.Value).
		Scan(&claimed, &expires, &completed, &prior)
	if errors.Is(err, sql.ErrNoRows) {
		return providermanagement.ErrConflict
	}
	if err != nil {
		return err
	}
	if completion.proof.AuthenticatedAt.Before(claimed) || completion.proof.AuthenticatedAt.After(at) || !at.Before(expires) {
		return providermanagement.ErrConflict
	}
	if completed.Valid {
		if !prior.Valid || prior.String != completion.digest || completed.Time.Before(completion.proof.TestedAt) {
			return providermanagement.ErrConflict
		}
		completion.persisted = true
	}
	return nil
}

func (completion *directoryProviderTestCompletion) finish(browser *ProviderBrowserStore, ctx context.Context, tx *sql.Tx,
	command providermanagement.BrowserCommand, at time.Time) error {
	result, err := tx.ExecContext(ctx, `UPDATE web_directory_provider_test_attempts SET completed_at=$1,completion_digest=$2
	WHERE organization_id=$3 AND test_id=$4 AND request_id=$5 AND completed_at IS NULL`, at, completion.digest,
		browser.organizationID, completion.proof.TestID, command.RequestID())
	if err != nil {
		return fmt.Errorf("complete directory provider test: %w", err)
	}
	count, err := result.RowsAffected()
	if err != nil || count != 1 {
		return providermanagement.ErrConflict
	}
	return nil
}
