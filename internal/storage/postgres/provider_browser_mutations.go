package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

// ProviderBrowserGovernance is trusted server governance, not browser input.
// Implementations must independently revalidate current group membership,
// credential/token custody and organization policy. Stored session roles alone
// cannot satisfy these checks. No permissive default is provided.
type ProviderBrowserGovernance interface {
	VerifyCurrentAdministrator(context.Context, webaccess.SessionRecord, providermanagement.Authority, time.Time) error
	CurrentChangePolicy(context.Context, webaccess.SessionRecord, providermanagement.Authority, identityprofile.AccessPlane, time.Time) (providermanagement.BrowserChangePolicy, error)
	VerifyChangePolicy(context.Context, webaccess.SessionRecord, providermanagement.Authority, identityprofile.AccessPlane, providermanagement.BrowserCommand, time.Time) error
	VerifyChangePolicyDigest(context.Context, webaccess.SessionRecord, providermanagement.Authority, identityprofile.AccessPlane, string, time.Time) error
	VerifyPolicyReplacement(context.Context, webaccess.SessionRecord, providermanagement.Authority, identityprofile.AccessPlane, string, bool, time.Time) error
	DeploymentMode() (webaccess.DeploymentMode, error)
	ValidateProviderTestSource(providermanagement.BrowserGovernanceSource) error
}

type ProviderBrowserStore struct {
	store          *Store
	service        *providermanagement.Service
	governance     ProviderBrowserGovernance
	organizationID string
}

func (browser *ProviderBrowserStore) ProviderOrganizationID() string {
	if browser == nil {
		return ""
	}
	return browser.organizationID
}

type providerBrowserTxKey struct{}
type providerBrowserTx struct {
	store          *Store
	organizationID string
	tx             *sql.Tx
}

func NewProviderBrowserStore(store *Store, tester providermanagement.Tester, governance ProviderBrowserGovernance, organizationID string) (*ProviderBrowserStore, error) {
	return newProviderBrowserStore(webaccess.ModeEvaluation, store, tester, governance, organizationID)
}

func NewProductionProviderBrowserStore(store *Store, tester providermanagement.Tester,
	governance ProviderBrowserGovernance, organizationID string) (*ProviderBrowserStore, error) {
	return newProviderBrowserStore(webaccess.ModeProduction, store, tester, governance, organizationID)
}

func newProviderBrowserStore(mode webaccess.DeploymentMode, store *Store, tester providermanagement.Tester,
	governance ProviderBrowserGovernance, organizationID string) (*ProviderBrowserStore, error) {
	if store == nil || governance == nil || validateOrganizationID(organizationID) != nil ||
		(mode != webaccess.ModeEvaluation && mode != webaccess.ModeProduction) {
		return nil, providermanagement.ErrInvalidContract
	}
	governanceMode, err := governance.DeploymentMode()
	if err != nil || governanceMode != mode {
		return nil, providermanagement.ErrUnavailable
	}
	testSource, ok := tester.(providermanagement.BrowserProviderTestSource)
	if !ok || governance.ValidateProviderTestSource(testSource) != nil {
		return nil, providermanagement.ErrUnavailable
	}
	service, err := providermanagement.NewService(store, tester)
	if err != nil {
		return nil, err
	}
	return &ProviderBrowserStore{store: store, service: service, governance: governance,
		organizationID: organizationID}, nil
}

func (browser *ProviderBrowserStore) IssueProviderConfirmation(ctx context.Context, session, csrf webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time) (webaccess.OpaqueValue, time.Time, error) {
	digest, err := command.Digest()
	if browser == nil || err != nil || !providerBrowserTime(at) {
		return webaccess.OpaqueValue{}, time.Time{}, providermanagement.ErrInvalidContract
	}
	value, key, err := webaccess.IssueCorrelation(webaccess.PurposeProviderMutation)
	if err != nil {
		return webaccess.OpaqueValue{}, time.Time{}, providermanagement.ErrUnavailable
	}
	expires := at.Add(5 * time.Minute)
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	err = browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorize(scoped, tx, session, csrf, command, at)
		if err != nil {
			return err
		}
		if _, err = tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,66001))`, browser.organizationID); err != nil {
			return err
		}
		var total, pending int
		if err = tx.QueryRowContext(ctx, `SELECT count(*),count(*) FILTER (WHERE consumed_at IS NULL AND expires_at>$2)
		FROM web_provider_browser_intents WHERE organization_id=$1`, browser.organizationID, at).Scan(&total, &pending); err != nil {
			return err
		}
		if total >= 4096 || pending >= 64 {
			return providermanagement.ErrUnavailable
		}
		_, err = tx.ExecContext(ctx, `INSERT INTO web_provider_browser_intents
		(organization_id,intent_profile,intent_purpose,intent_digest,session_profile,session_digest,action,command_digest,request_id,provider_id,issued_at,expires_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12)`, browser.organizationID, key.ProfileVersion, key.Purpose, key.Value,
			record.Key.ProfileVersion, record.Key.Value, command.Action(), digest, command.RequestID(), command.ProviderID(), at, expires)
		if err != nil {
			return err
		}
		return insertAudit(ctx, tx, browser.organizationID, "user", authority.Principal.Subject, "identity_provider.confirmation_issued", "identity_provider", command.ProviderID(), map[string]any{"operation": command.Action()})
	})
	if err != nil {
		return webaccess.OpaqueValue{}, time.Time{}, providerBrowserError(err)
	}
	return value, expires, nil
}

func (browser *ProviderBrowserStore) ExecuteProviderConfirmation(ctx context.Context, session, csrf, confirmation webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time) (providermanagement.Result, error) {
	return browser.executeProviderConfirmation(ctx, session, csrf, confirmation, command, at, nil)
}

func (browser *ProviderBrowserStore) executeProviderConfirmation(ctx context.Context, session, csrf, confirmation webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time, completion providerBrowserTestCompletion) (providermanagement.Result, error) {
	digest, err := command.Digest()
	if browser == nil || err != nil || !providerBrowserTime(at) {
		return providermanagement.Result{}, providermanagement.ErrInvalidContract
	}
	key, err := webaccess.DigestOpaque(confirmation, webaccess.PurposeProviderMutation)
	if err != nil {
		return providermanagement.Result{}, providermanagement.ErrForbidden
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var result providermanagement.Result
	err = browser.store.withTenantTx(ctx, browser.organizationID, sql.LevelSerializable, func(tx *sql.Tx) error {
		scoped := context.WithValue(ctx, providerBrowserTxKey{}, &providerBrowserTx{browser.store, browser.organizationID, tx})
		record, authority, err := browser.authorize(scoped, tx, session, csrf, command, at)
		if err != nil {
			return err
		}
		var consumed sql.NullTime
		if completion != nil {
			if err := completion.validate(browser, ctx, tx, record, command, at); err != nil {
				return err
			}
		}
		var outcome []byte
		err = tx.QueryRowContext(ctx, `SELECT consumed_at,outcome_json FROM web_provider_browser_intents
		WHERE organization_id=$1 AND intent_digest=$2 AND session_profile=$3 AND session_digest=$4
		AND action=$5 AND command_digest=$6 AND request_id=$7 AND provider_id=$8 AND issued_at<=$9 AND expires_at>$9 FOR UPDATE`,
			browser.organizationID, key.Value, record.Key.ProfileVersion, record.Key.Value, command.Action(), digest, command.RequestID(), command.ProviderID(), at).Scan(&consumed, &outcome)
		if errors.Is(err, sql.ErrNoRows) {
			return providermanagement.ErrConflict
		}
		if err != nil {
			return err
		}
		if completion != nil && consumed.Valid != completion.wasPersisted() {
			return providermanagement.ErrConflict
		}
		if consumed.Valid {
			if len(outcome) == 0 || json.Unmarshal(outcome, &result) != nil || !browserResultMatches(result, browser.organizationID, command.ProviderID()) {
				return providermanagement.ErrConflict
			}
			result.Replayed = true
			return nil
		}
		service := browser.service
		if completion != nil {
			service, err = providermanagement.NewService(browser.store, completion)
			if err != nil {
				return err
			}
		} else if command.Action() == "test" {
			request, requestErr := command.TestRequest()
			candidate, candidateErr := loadProviderCandidate(scoped, tx, browser.organizationID, request.ProviderID, true)
			if requestErr != nil || candidateErr != nil {
				return providermanagement.ErrConflict
			}
			if candidate.Configuration.IdentityProfile == identityprofile.IdentityLDAP {
				return providermanagement.ErrForbidden
			}
		}
		result, err = command.Execute(scoped, service, authority)
		if err != nil {
			return err
		}
		if completion != nil {
			if err := completion.finish(browser, ctx, tx, command, at); err != nil {
				return err
			}
		}
		outcome, err = json.Marshal(result)
		if err != nil || len(outcome) > providermanagement.MaximumRequestBytes || !browserResultMatches(result, browser.organizationID, command.ProviderID()) {
			return providermanagement.ErrUnavailable
		}
		updated, err := tx.ExecContext(ctx, `UPDATE web_provider_browser_intents SET consumed_at=$1,outcome_json=$12
		WHERE organization_id=$2 AND intent_profile=$3 AND intent_purpose=$4 AND intent_digest=$5
		AND session_profile=$6 AND session_digest=$7 AND action=$8 AND command_digest=$9
		AND request_id=$10 AND provider_id=$11 AND consumed_at IS NULL AND issued_at<=$1 AND expires_at>$1`,
			at, browser.organizationID, key.ProfileVersion, key.Purpose, key.Value, record.Key.ProfileVersion, record.Key.Value,
			command.Action(), digest, command.RequestID(), command.ProviderID(), outcome)
		if err != nil {
			return err
		}
		count, err := updated.RowsAffected()
		if err != nil || count != 1 {
			return providermanagement.ErrConflict
		}
		return insertAudit(ctx, tx, browser.organizationID, "user", authority.Principal.Subject, "identity_provider.confirmation_consumed", "identity_provider", command.ProviderID(), map[string]any{"operation": command.Action()})
	})
	if err != nil {
		return providermanagement.Result{}, providerBrowserError(err)
	}
	return result, nil
}

func browserResultMatches(result providermanagement.Result, organizationID, providerID string) bool {
	if providermanagement.ValidateCandidate(result.Candidate) != nil || result.Candidate.OrganizationID != organizationID || result.Candidate.ProviderID != providerID {
		return false
	}
	for _, candidate := range []*providermanagement.Candidate{result.ReplacedCandidate, result.RestoredCandidate} {
		if candidate != nil && (providermanagement.ValidateCandidate(*candidate) != nil || candidate.OrganizationID != organizationID) {
			return false
		}
	}
	return result.Binding == nil || (providermanagement.ValidateBinding(*result.Binding) == nil && result.Binding.OrganizationID == organizationID)
}

func (browser *ProviderBrowserStore) authorize(ctx context.Context, tx *sql.Tx, session, csrf webaccess.OpaqueValue,
	command providermanagement.BrowserCommand, at time.Time) (webaccess.SessionRecord, providermanagement.Authority, error) {
	record, authority, err := browser.authorizeCurrent(ctx, tx, session, &csrf, at)
	if err != nil {
		return webaccess.SessionRecord{}, providermanagement.Authority{}, err
	}
	plane, err := command.Plane(ctx, browser.service, authority)
	if err != nil {
		return webaccess.SessionRecord{}, providermanagement.Authority{}, err
	}
	if err = browser.governance.VerifyChangePolicy(ctx, record.DefensiveCopy(), authority, plane, command, at); err != nil {
		return webaccess.SessionRecord{}, providermanagement.Authority{}, providermanagement.ErrForbidden
	}
	return record, authority, nil
}

func (browser *ProviderBrowserStore) authorizeCurrent(ctx context.Context, tx *sql.Tx, session webaccess.OpaqueValue,
	csrf *webaccess.OpaqueValue, at time.Time) (webaccess.SessionRecord, providermanagement.Authority, error) {
	var record webaccess.SessionRecord
	var authority providermanagement.Authority
	if browser == nil || browser.store == nil || browser.governance == nil || tx == nil || !providerBrowserTime(at) {
		return record, authority, providermanagement.ErrForbidden
	}
	key, err := webaccess.DigestOpaque(session, webaccess.PurposeSession)
	if err != nil {
		return record, authority, providermanagement.ErrForbidden
	}
	record, err = loadWebSession(ctx, tx, browser.organizationID, key, true)
	if err != nil || (csrf != nil && !webaccess.MatchCorrelation(*csrf, record.CSRF)) {
		return webaccess.SessionRecord{}, authority, providermanagement.ErrForbidden
	}
	authority, err = browser.store.AuthorizeProviderRead(ctx, session, at)
	if err != nil || authority.Principal.OrganizationID != browser.organizationID {
		return webaccess.SessionRecord{}, providermanagement.Authority{}, providermanagement.ErrForbidden
	}
	if err = browser.governance.VerifyCurrentAdministrator(ctx, record.DefensiveCopy(), authority, at); err != nil {
		return webaccess.SessionRecord{}, providermanagement.Authority{}, providermanagement.ErrForbidden
	}
	return record, authority, nil
}

func providerBrowserTime(at time.Time) bool {
	return !at.IsZero() && at.Location() == time.UTC && at.Nanosecond() == 0
}
func providerBrowserError(err error) error {
	if err == providermanagement.ErrForbidden || err == providermanagement.ErrConflict || err == providermanagement.ErrInvalidContract {
		return err
	}
	return providermanagement.ErrUnavailable
}
