package postgres

import (
	"context"
	"database/sql"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

func (browser *ProviderBrowserStore) ReadProviderTestCandidate(ctx context.Context, session, csrf webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time) (providermanagement.Candidate, error) {
	request, err := command.TestRequest()
	if browser == nil || err != nil || !providerBrowserTime(at) {
		return providermanagement.Candidate{}, providermanagement.ErrInvalidContract
	}
	var candidate providermanagement.Candidate
	err = browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		if _, _, err := browser.authorize(scoped, tx, session, csrf, command, at); err != nil {
			return err
		}
		var err error
		candidate, err = loadProviderCandidate(ctx, tx, browser.organizationID, request.ProviderID, false)
		if err != nil {
			return err
		}
		if candidate.Version != request.ExpectedProviderVersion || (candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged && candidate.State != providermanagement.StateTested) {
			return providermanagement.ErrConflict
		}
		return nil
	})
	if err != nil {
		return providermanagement.Candidate{}, providerBrowserError(err)
	}
	return candidate.DefensiveCopy(), nil
}

// BeginProviderTestAttempt admits a server-created OAuth state digest after
// current session/group/custody/policy checks. It grants no provider authority.
// The private coordinator owns the matching raw intent in approved custody.
func (browser *ProviderBrowserStore) BeginProviderTestAttempt(ctx context.Context, session, csrf webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, state webaccess.CorrelationDigest, at time.Time) (time.Time, error) {
	request, err := command.TestRequest()
	digest, digestErr := command.Digest()
	if browser == nil || err != nil || digestErr != nil || !providerBrowserTime(at) ||
		webaccess.ValidateCorrelationDigest(state) != nil || state.Purpose != webaccess.PurposeOAuthState {
		return time.Time{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var expires time.Time
	err = browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorize(scoped, tx, session, csrf, command, at)
		if err != nil {
			return err
		}
		candidate, err := loadProviderCandidate(scoped, tx, browser.organizationID, request.ProviderID, true)
		if err != nil || candidate.Version != request.ExpectedProviderVersion ||
			(candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged && candidate.State != providermanagement.StateTested) {
			return providermanagement.ErrConflict
		}
		if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,69001))`, browser.organizationID); err != nil {
			return err
		}
		var oldDigest, oldSession, oldState string
		var issued time.Time
		var claimed sql.NullTime
		err = tx.QueryRowContext(ctx, `SELECT command_digest,session_digest,state_digest,expires_at,claimed_at,issued_at
		FROM web_provider_test_attempts WHERE organization_id=$1 AND test_id=$2`, browser.organizationID, request.TestID).
			Scan(&oldDigest, &oldSession, &oldState, &expires, &claimed, &issued)
		if err == nil {
			expires = expires.UTC()
			if oldDigest != digest || oldSession != record.Key.Value || oldState != state.Value || claimed.Valid || at.Before(issued) || !at.Before(expires) {
				return providermanagement.ErrConflict
			}
			return nil
		}
		if !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		var total, pending int
		if err := tx.QueryRowContext(ctx, `SELECT count(*), count(*) FILTER(WHERE claimed_at IS NULL AND expires_at>$2)
		FROM web_provider_test_attempts WHERE organization_id=$1`, browser.organizationID, at).Scan(&total, &pending); err != nil {
			return err
		}
		if total >= 4096 || pending >= 64 {
			return providermanagement.ErrUnavailable
		}
		expires = at.Add(5 * time.Minute)
		_, err = tx.ExecContext(ctx, `INSERT INTO web_provider_test_attempts(organization_id,test_id,request_id,command_digest,
		provider_id,provider_version,configuration_digest,access_plane,session_profile,session_digest,state_profile,state_purpose,state_digest,issued_at,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15)`, browser.organizationID, request.TestID, request.RequestID, digest,
			candidate.ProviderID, candidate.Version, candidate.ConfigurationDigest, candidate.Plane, record.Key.ProfileVersion, record.Key.Value,
			state.ProfileVersion, state.Purpose, state.Value, at, expires)
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, browser.organizationID, "user", authority.Principal.Subject, "identity_provider.test_started", "identity_provider", candidate.ProviderID, map[string]any{"test_id": request.TestID})
	})
	if err != nil {
		return time.Time{}, providerBrowserError(err)
	}
	return expires, nil
}

// ClaimProviderTestAttempt commits one exclusive claim before any provider
// code exchange. A repeated or interrupted claim never authorizes re-exchange.
func (browser *ProviderBrowserStore) ClaimProviderTestAttempt(ctx context.Context, session, csrf, state webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time) (providermanagement.Candidate, error) {
	request, err := command.TestRequest()
	digest, digestErr := command.Digest()
	key, keyErr := webaccess.DigestOpaque(state, webaccess.PurposeOAuthState)
	if browser == nil || err != nil || digestErr != nil || keyErr != nil || !providerBrowserTime(at) {
		return providermanagement.Candidate{}, providermanagement.ErrInvalidContract
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var candidate providermanagement.Candidate
	err = browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorize(scoped, tx, session, csrf, command, at)
		if err != nil {
			return err
		}
		candidate, err = loadProviderCandidate(scoped, tx, browser.organizationID, request.ProviderID, true)
		if err != nil || candidate.Version != request.ExpectedProviderVersion ||
			(candidate.State != providermanagement.StateDraft && candidate.State != providermanagement.StateStaged && candidate.State != providermanagement.StateTested) {
			return providermanagement.ErrConflict
		}
		result, err := tx.ExecContext(ctx, `UPDATE web_provider_test_attempts SET claimed_at=$1
		WHERE organization_id=$2 AND test_id=$3 AND command_digest=$4 AND session_profile=$5 AND session_digest=$6
		AND state_profile=$7 AND state_purpose=$8 AND state_digest=$9 AND provider_id=$10 AND provider_version=$11
		AND configuration_digest=$12 AND access_plane=$13 AND issued_at<=$1 AND expires_at>$1 AND claimed_at IS NULL`,
			at, browser.organizationID, request.TestID, digest, record.Key.ProfileVersion, record.Key.Value, key.ProfileVersion, key.Purpose, key.Value,
			candidate.ProviderID, candidate.Version, candidate.ConfigurationDigest, candidate.Plane)
		if err != nil {
			return err
		}
		count, err := result.RowsAffected()
		if err != nil || count != 1 {
			return providermanagement.ErrConflict
		}
		return insertAudit(ctx, tx, browser.organizationID, "user", authority.Principal.Subject, "identity_provider.test_claimed", "identity_provider", candidate.ProviderID, map[string]any{"test_id": request.TestID})
	})
	if err != nil {
		return providermanagement.Candidate{}, providerBrowserError(err)
	}
	return candidate.DefensiveCopy(), nil
}
