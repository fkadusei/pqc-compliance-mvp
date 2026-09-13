package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/providermanagement"
	"github.com/example/pqcscan/internal/webaccess"
)

const ProductionProviderIngressAdmissionName = "production-postgres-provider-ingress-v1"

type ProductionProviderIngressAdmission struct {
	store          *Store
	organizationID string
	limit          int
	window         time.Duration
}

func NewProductionProviderIngressAdmission(store *Store, organizationID string, limit int,
	window time.Duration) (*ProductionProviderIngressAdmission, error) {
	if store == nil || validateOrganizationID(organizationID) != nil || limit < 1 || limit > 300 ||
		window < time.Second || window > time.Minute || window%time.Second != 0 {
		return nil, providermanagement.ErrInvalidContract
	}
	return &ProductionProviderIngressAdmission{store: store, organizationID: organizationID, limit: limit, window: window}, nil
}

func (*ProductionProviderIngressAdmission) Descriptor() webaccess.AdapterDescriptor {
	return webaccess.AdapterDescriptor{Name: ProductionProviderIngressAdmissionName, Class: webaccess.ClassProduction}
}

func (admission *ProductionProviderIngressAdmission) AdmitProviderIngress(ctx context.Context, session webaccess.OpaqueValue,
	operation providermanagement.IngressOperation, at time.Time) (providermanagement.IngressDecision, error) {
	if admission == nil || ctx == nil || ctx.Err() != nil ||
		providermanagement.ValidateIngressOperation(operation) != nil || !providerBrowserTime(at) {
		return providermanagement.IngressDecision{}, providermanagement.ErrInvalidContract
	}
	authority, err := admission.store.AuthorizeProviderRead(ctx, session, at)
	if err != nil || authority.Principal.OrganizationID != admission.organizationID {
		return providermanagement.IngressDecision{}, providermanagement.ErrForbidden
	}
	windowSeconds := int64(admission.window / time.Second)
	windowStart := time.Unix(at.Unix()-(at.Unix()%windowSeconds), 0).UTC()
	allowed := false
	err = admission.store.withTenantTx(ctx, admission.organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var count int
		err := tx.QueryRowContext(ctx, `INSERT INTO web_provider_ingress_rate_windows(
			organization_id,actor_subject,operation,window_started_at,window_seconds,request_count,last_seen_at
		) VALUES($1,$2,$3,$4,$5,1,$6)
		ON CONFLICT(organization_id,actor_subject,operation) DO UPDATE SET
			window_started_at=CASE WHEN EXCLUDED.last_seen_at>=web_provider_ingress_rate_windows.window_started_at
				+make_interval(secs=>web_provider_ingress_rate_windows.window_seconds)
				THEN EXCLUDED.window_started_at ELSE web_provider_ingress_rate_windows.window_started_at END,
			window_seconds=CASE WHEN EXCLUDED.last_seen_at>=web_provider_ingress_rate_windows.window_started_at
				+make_interval(secs=>web_provider_ingress_rate_windows.window_seconds)
				THEN EXCLUDED.window_seconds ELSE web_provider_ingress_rate_windows.window_seconds END,
			request_count=CASE WHEN EXCLUDED.last_seen_at>=web_provider_ingress_rate_windows.window_started_at
				+make_interval(secs=>web_provider_ingress_rate_windows.window_seconds)
				THEN 1 ELSE web_provider_ingress_rate_windows.request_count+1 END,
			last_seen_at=EXCLUDED.last_seen_at
		WHERE EXCLUDED.last_seen_at>=web_provider_ingress_rate_windows.window_started_at
			+make_interval(secs=>web_provider_ingress_rate_windows.window_seconds)
			OR (web_provider_ingress_rate_windows.window_seconds=EXCLUDED.window_seconds
				AND EXCLUDED.window_started_at>=web_provider_ingress_rate_windows.window_started_at
				AND web_provider_ingress_rate_windows.request_count<$7)
		RETURNING request_count`, admission.organizationID, authority.Principal.Subject, operation,
			windowStart, windowSeconds, at, admission.limit).Scan(&count)
		if errors.Is(err, sql.ErrNoRows) {
			var currentStart time.Time
			var currentWindowSeconds int64
			if queryErr := tx.QueryRowContext(ctx, `SELECT window_started_at,window_seconds
				FROM web_provider_ingress_rate_windows WHERE organization_id=$1 AND actor_subject=$2 AND operation=$3`,
				admission.organizationID, authority.Principal.Subject, operation).Scan(&currentStart, &currentWindowSeconds); queryErr != nil {
				return queryErr
			}
			if currentStart.After(windowStart) || currentWindowSeconds != windowSeconds {
				return providermanagement.ErrUnavailable
			}
			return nil
		}
		if err != nil {
			return err
		}
		allowed = count <= admission.limit
		return nil
	})
	if err != nil {
		return providermanagement.IngressDecision{}, providermanagement.ErrUnavailable
	}
	if allowed {
		return providermanagement.IngressDecision{Allowed: true}, nil
	}
	retry := windowStart.Add(admission.window).Sub(at)
	if retry < time.Second {
		retry = time.Second
	}
	return providermanagement.IngressDecision{RetryAfter: retry}, nil
}

// RetainProviderHistory is a database-operator operation. Runtime application
// roles have no execute or delete authority. It removes only old expired
// operational rows and old expired proposals; current policies and immutable
// audit events remain. Exact request replay returns the original receipt.
func RetainProviderHistory(ctx context.Context, database *sql.DB,
	request providermanagement.RetentionRequest) (providermanagement.RetentionResult, error) {
	if ctx == nil || database == nil || providermanagement.ValidateRetentionRequest(request) != nil {
		return providermanagement.RetentionResult{}, providermanagement.ErrInvalidContract
	}
	tx, err := database.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelReadCommitted})
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: begin transaction")
	}
	defer tx.Rollback()
	var currentUser string
	var executedAt time.Time
	if err := tx.QueryRowContext(ctx, `SELECT current_user,date_trunc('second',statement_timestamp())`).Scan(&currentUser, &executedAt); err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: read database authority")
	}
	if currentUser == "pqcscan_app" {
		return providermanagement.RetentionResult{}, providermanagement.ErrForbidden
	}
	executedAt = executedAt.UTC()
	if _, err := tx.ExecContext(ctx, `SELECT set_config('app.organization_id',$1,true)`, request.OrganizationID); err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: set tenant scope")
	}
	var organizationExists bool
	if err := tx.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM organizations WHERE id=$1)`, request.OrganizationID).Scan(&organizationExists); err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: inspect organization")
	}
	if !organizationExists {
		return providermanagement.RetentionResult{}, providermanagement.ErrForbidden
	}
	if _, err := tx.ExecContext(ctx, `SELECT pg_advisory_xact_lock(hashtextextended($1,80001))`, request.OrganizationID); err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: acquire organization lock")
	}
	result, found, err := loadProviderRetentionReceipt(ctx, tx, request.OrganizationID, request.RequestID)
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: read retention receipt")
	}
	if found {
		if providermanagement.ValidateRetentionResult(result, request) != nil {
			return providermanagement.RetentionResult{}, providermanagement.ErrConflict
		}
		result.Replayed = true
		if err := tx.Commit(); err != nil {
			return providermanagement.RetentionResult{}, errors.New("retain provider history: unavailable")
		}
		return result, nil
	}
	result = providermanagement.RetentionResult{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: request.RequestID, OrganizationID: request.OrganizationID,
		OperationalRetentionDays: request.OperationalRetentionDays,
		ProposalRetentionDays:    request.ProposalRetentionDays, BatchLimit: request.BatchLimit,
		OperationalCutoff: executedAt.Add(-time.Duration(request.OperationalRetentionDays) * 24 * time.Hour),
		ProposalCutoff:    executedAt.Add(-time.Duration(request.ProposalRetentionDays) * 24 * time.Hour), ExecutedAt: executedAt}
	result.DirectoryAttemptsRemoved, err = deleteProviderHistoryBatch(ctx, tx, `web_directory_provider_test_attempts`,
		"test_id", request.OrganizationID, result.OperationalCutoff, request.BatchLimit)
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: remove directory attempts")
	}
	result.FederatedAttemptsRemoved, err = deleteProviderHistoryBatch(ctx, tx, `web_provider_test_attempts`,
		"test_id", request.OrganizationID, result.OperationalCutoff, request.BatchLimit)
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: remove federated attempts")
	}
	result.BrowserIntentsRemoved, err = deleteProviderHistoryBatch(ctx, tx, `web_provider_browser_intents`,
		"intent_digest", request.OrganizationID, result.OperationalCutoff, request.BatchLimit)
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: remove browser intents")
	}
	result.PolicyProposalsRemoved, err = deleteProviderHistoryBatch(ctx, tx, `web_provider_change_policy_proposals`,
		"proposal_id", request.OrganizationID, result.ProposalCutoff, request.BatchLimit)
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: remove policy proposals")
	}
	if providermanagement.ValidateRetentionResult(result, request) != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: validate result")
	}
	_, err = tx.ExecContext(ctx, `INSERT INTO web_provider_history_retention_receipts(
		organization_id,request_id,schema_version,operational_retention_days,proposal_retention_days,batch_limit,
		operational_cutoff,proposal_cutoff,browser_intents_removed,federated_attempts_removed,
		directory_attempts_removed,policy_proposals_removed,executed_at)
		VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13)`, request.OrganizationID, request.RequestID,
		result.SchemaVersion, request.OperationalRetentionDays, request.ProposalRetentionDays, request.BatchLimit,
		result.OperationalCutoff, result.ProposalCutoff, result.BrowserIntentsRemoved, result.FederatedAttemptsRemoved,
		result.DirectoryAttemptsRemoved, result.PolicyProposalsRemoved, result.ExecutedAt)
	if err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: write receipt")
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO audit_events(
		organization_id,actor_type,actor_id,action,object_type,object_id,details)
		VALUES($1,'system','pqcscan-db','identity_provider.history_retained','identity_provider_history',$2,
		jsonb_build_object('operational_retention_days',$3::integer,'proposal_retention_days',$4::integer,'batch_limit',$5::integer,
		'browser_intents_removed',$6::integer,'federated_attempts_removed',$7::integer,'directory_attempts_removed',$8::integer,
		'policy_proposals_removed',$9::integer))`, request.OrganizationID, request.RequestID,
		request.OperationalRetentionDays, request.ProposalRetentionDays, request.BatchLimit,
		result.BrowserIntentsRemoved, result.FederatedAttemptsRemoved, result.DirectoryAttemptsRemoved,
		result.PolicyProposalsRemoved); err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: write audit")
	}
	if err := tx.Commit(); err != nil {
		return providermanagement.RetentionResult{}, errors.New("retain provider history: commit")
	}
	return result, nil
}

func deleteProviderHistoryBatch(ctx context.Context, tx *sql.Tx, table, key, organizationID string,
	cutoff time.Time, limit uint16) (uint16, error) {
	query := fmt.Sprintf(`WITH doomed AS (
		SELECT %s FROM %s WHERE organization_id=$1 AND expires_at<$2 ORDER BY expires_at,%s LIMIT $3 FOR UPDATE
	) DELETE FROM %s target USING doomed
	WHERE target.organization_id=$1 AND target.%s=doomed.%s`, key, table, key, table, key, key)
	result, err := tx.ExecContext(ctx, query, organizationID, cutoff, limit)
	if err != nil {
		return 0, err
	}
	count, err := result.RowsAffected()
	if err != nil || count < 0 || count > int64(limit) {
		return 0, errors.New("invalid retention count")
	}
	return uint16(count), nil
}

func loadProviderRetentionReceipt(ctx context.Context, tx *sql.Tx, organizationID,
	requestID string) (providermanagement.RetentionResult, bool, error) {
	var result providermanagement.RetentionResult
	var operationalDays, proposalDays, batchLimit uint16
	err := tx.QueryRowContext(ctx, `SELECT schema_version,operational_retention_days,proposal_retention_days,batch_limit,
		operational_cutoff,proposal_cutoff,browser_intents_removed,federated_attempts_removed,
		directory_attempts_removed,policy_proposals_removed,executed_at
		FROM web_provider_history_retention_receipts WHERE organization_id=$1 AND request_id=$2`, organizationID, requestID).
		Scan(&result.SchemaVersion, &operationalDays, &proposalDays, &batchLimit,
			&result.OperationalCutoff, &result.ProposalCutoff, &result.BrowserIntentsRemoved,
			&result.FederatedAttemptsRemoved, &result.DirectoryAttemptsRemoved,
			&result.PolicyProposalsRemoved, &result.ExecutedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return providermanagement.RetentionResult{}, false, nil
	}
	if err != nil {
		return providermanagement.RetentionResult{}, false, err
	}
	result.RequestID, result.OrganizationID = requestID, organizationID
	result.OperationalRetentionDays, result.ProposalRetentionDays, result.BatchLimit = operationalDays, proposalDays, batchLimit
	result.OperationalCutoff = result.OperationalCutoff.UTC()
	result.ProposalCutoff = result.ProposalCutoff.UTC()
	result.ExecutedAt = result.ExecutedAt.UTC()
	request := providermanagement.RetentionRequest{SchemaVersion: providermanagement.SchemaVersion,
		RequestID: requestID, OrganizationID: organizationID, OperationalRetentionDays: operationalDays,
		ProposalRetentionDays: proposalDays, BatchLimit: batchLimit}
	if providermanagement.ValidateRetentionResult(result, request) != nil {
		return providermanagement.RetentionResult{}, false, providermanagement.ErrConflict
	}
	return result, true, nil
}

var _ providermanagement.ProviderIngressAdmission = (*ProductionProviderIngressAdmission)(nil)
