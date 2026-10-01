package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/assetgraph"
	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/model"
)

const dashboardLatestEvidenceCTE = `WITH evidence AS (
	SELECT sr.organization_id,sj.asset_id,'NATIVE_SIGNED_SCAN'::text source_kind,sr.job_id evidence_id,
		sr.accepted_at observed_at,sr.accepted_at persisted_at,'LEASE_BOUND_HYBRID_SIGNED'::text trust,
		CASE sr.outcome WHEN 'COMPLETED' THEN 'COMPLETE' ELSE 'PARTIAL' END visibility,
		sr.report_json->>'readiness_status' pqc_status,
		COALESCE(sr.report_json->'classical_posture'->>'status','GRAY') classical_status,
		COALESCE(sr.report_json->'standards_compliance'->>'status','GRAY') standards_status
	FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id
	WHERE sr.organization_id=$1 AND sr.accepted_at<=$2
	UNION ALL
	SELECT ei.organization_id,ei.asset_id,'EXTERNAL_EVIDENCE_IMPORT',ei.import_id,ei.collected_at,ei.created_at,
		ei.trust,ei.visibility,ei.readiness_status,ei.classical_status,ei.standards_status
	FROM evidence_imports ei WHERE ei.organization_id=$1 AND ei.created_at<=$2
), ranked_evidence AS (
	SELECT e.*,row_number() OVER(PARTITION BY e.asset_id ORDER BY e.observed_at DESC,e.evidence_id DESC) rank
	FROM evidence e
), latest_evidence AS (
	SELECT * FROM ranked_evidence WHERE rank=1
) `

func (s *Store) ListDashboardAssets(ctx context.Context, organizationID string, query dashboard.AssetQuery, now time.Time) (dashboard.AssetPage, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return dashboard.AssetPage{}, invalidInput(err)
	}
	if query.Limit < 1 || query.Limit > dashboard.MaximumLimit || now.IsZero() {
		return dashboard.AssetPage{}, dashboard.ErrInvalidQuery
	}
	if dashboard.ValidateAssetFilters(query.Filters) != nil {
		return dashboard.AssetPage{}, dashboard.ErrInvalidQuery
	}
	now = now.UTC().Truncate(time.Microsecond)
	cursor := dashboard.Cursor{}
	snapshotAt := now
	if query.Cursor != "" {
		var err error
		cursor, err = dashboard.DecodeCursor(query.Cursor)
		if err != nil || cursor.SnapshotAt.After(now.Add(5*time.Second)) || now.Sub(cursor.SnapshotAt) > dashboard.MaximumSnapshotAge {
			return dashboard.AssetPage{}, dashboard.ErrInvalidQuery
		}
		if cursor.Resource != dashboard.CursorResourceAssets || cursor.Filters != query.Filters {
			return dashboard.AssetPage{}, dashboard.ErrInvalidQuery
		}
		snapshotAt = cursor.SnapshotAt
	}

	page := dashboard.AssetPage{SchemaVersion: dashboard.AssetPageSchemaVersion, SnapshotAt: snapshotAt, Items: []dashboard.AssetSummary{}}
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if query.Cursor != "" {
			var changed bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM assets WHERE organization_id=$1 AND updated_at>$2
				UNION ALL SELECT 1 FROM scan_results WHERE organization_id=$1 AND accepted_at>$2
				UNION ALL SELECT 1 FROM evidence_imports WHERE organization_id=$1 AND created_at>$2
			)`, organizationID, snapshotAt).Scan(&changed); err != nil {
				return fmt.Errorf("list dashboard assets: inspect snapshot: %w", err)
			}
			if changed {
				return dashboard.ErrSnapshotStale
			}
		}
		rows, err := tx.QueryContext(ctx, dashboardLatestEvidenceCTE+`SELECT a.id,a.name,a.type,a.platform,a.owner_name,a.owner_team,a.updated_at,lower(a.name),
			e.source_kind,e.observed_at,e.trust,e.visibility,e.pqc_status,e.classical_status,e.standards_status
			FROM assets a LEFT JOIN latest_evidence e ON e.asset_id=a.id
			WHERE a.organization_id=$1 AND ($3='' OR (lower(a.name),a.id)>($3,$4))
			AND ($5='' OR a.type=$5) AND ($6='' OR lower(a.platform)=lower($6))
			AND ($7='' OR lower(a.owner_team)=lower($7)) AND ($8='' OR e.source_kind=$8)
			AND ($9='' OR e.pqc_status=$9) AND ($10='' OR e.classical_status=$10)
			AND ($11='' OR e.standards_status=$11)
			ORDER BY lower(a.name),a.id LIMIT $12`, organizationID, snapshotAt, cursor.AfterName, cursor.AfterID,
			query.Filters.Type, query.Filters.Platform, query.Filters.OwnerTeam, query.Filters.SourceKind,
			query.Filters.PQCStatus, query.Filters.ClassicalStatus, query.Filters.StandardsStatus, query.Limit+1)
		if err != nil {
			return fmt.Errorf("list dashboard assets: query: %w", err)
		}
		defer rows.Close()
		type listedAsset struct {
			item     dashboard.AssetSummary
			sortName string
		}
		listed := make([]listedAsset, 0, query.Limit+1)
		for rows.Next() {
			var value listedAsset
			var sourceKind, trust, visibility, pqcStatus, classicalStatus, standardsStatus sql.NullString
			var observedAt sql.NullTime
			if err := rows.Scan(&value.item.ID, &value.item.Name, &value.item.Type, &value.item.Platform,
				&value.item.Owner.Name, &value.item.Owner.Team, &value.item.UpdatedAt, &value.sortName,
				&sourceKind, &observedAt, &trust, &visibility, &pqcStatus, &classicalStatus, &standardsStatus); err != nil {
				return fmt.Errorf("list dashboard assets: scan: %w", err)
			}
			value.item.UpdatedAt = value.item.UpdatedAt.UTC()
			if sourceKind.Valid {
				summary := dashboard.PortfolioEvidenceSummary{SourceKind: sourceKind.String, ObservedAt: observedAt.Time.UTC(), Trust: trust.String,
					Visibility: visibility.String, PQCStatus: model.Status(pqcStatus.String), ClassicalStatus: model.Status(classicalStatus.String), StandardsStatus: model.Status(standardsStatus.String)}
				if (summary.SourceKind != "NATIVE_SIGNED_SCAN" && summary.SourceKind != "EXTERNAL_EVIDENCE_IMPORT") ||
					(summary.SourceKind == "NATIVE_SIGNED_SCAN" && summary.Trust != "LEASE_BOUND_HYBRID_SIGNED") ||
					(summary.SourceKind == "EXTERNAL_EVIDENCE_IMPORT" && summary.Trust != "CUSTOMER_ATTESTED") ||
					(summary.Visibility != "COMPLETE" && summary.Visibility != "PARTIAL") || !dashboard.ValidStatus(summary.PQCStatus) ||
					!dashboard.ValidStatus(summary.ClassicalStatus) || !dashboard.ValidStatus(summary.StandardsStatus) || !observedAt.Valid {
					return fmt.Errorf("list dashboard assets: invalid evidence summary")
				}
				value.item.LatestEvidence = &summary
			}
			listed = append(listed, value)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("list dashboard assets: rows: %w", err)
		}
		if len(listed) > query.Limit {
			last := listed[query.Limit-1]
			next, err := dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion, Resource: dashboard.CursorResourceAssets,
				SnapshotAt: snapshotAt, Filters: query.Filters, AfterName: last.sortName, AfterID: last.item.ID})
			if err != nil {
				return fmt.Errorf("list dashboard assets: encode cursor: %w", err)
			}
			page.NextCursor = next
			listed = listed[:query.Limit]
		}
		for _, value := range listed {
			page.Items = append(page.Items, value.item)
		}
		return nil
	})
	if err != nil {
		if errors.Is(err, dashboard.ErrSnapshotStale) || errors.Is(err, dashboard.ErrInvalidQuery) {
			return dashboard.AssetPage{}, err
		}
		return dashboard.AssetPage{}, err
	}
	return page, nil
}

func (s *Store) GetDashboardPortfolioSummary(ctx context.Context, organizationID string, now time.Time) (dashboard.PortfolioSummary, error) {
	if validateOrganizationID(organizationID) != nil || now.IsZero() {
		return dashboard.PortfolioSummary{}, dashboard.ErrInvalidQuery
	}
	snapshotAt := now.UTC().Truncate(time.Microsecond)
	result := dashboard.PortfolioSummary{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: snapshotAt}
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, dashboardLatestEvidenceCTE+`SELECT count(*),
			count(*) FILTER (WHERE e.source_kind='NATIVE_SIGNED_SCAN'),count(*) FILTER (WHERE e.source_kind='EXTERNAL_EVIDENCE_IMPORT'),count(*) FILTER (WHERE e.source_kind IS NULL),
			count(*) FILTER (WHERE e.visibility='COMPLETE'),count(*) FILTER (WHERE e.visibility='PARTIAL'),count(*) FILTER (WHERE e.source_kind IS NULL),
			count(*) FILTER (WHERE e.pqc_status='RED'),count(*) FILTER (WHERE e.pqc_status='YELLOW'),count(*) FILTER (WHERE e.pqc_status='GREEN'),count(*) FILTER (WHERE e.pqc_status='GRAY'),count(*) FILTER (WHERE e.source_kind IS NULL),
			count(*) FILTER (WHERE e.classical_status='RED'),count(*) FILTER (WHERE e.classical_status='YELLOW'),count(*) FILTER (WHERE e.classical_status='GREEN'),count(*) FILTER (WHERE e.classical_status='GRAY'),count(*) FILTER (WHERE e.source_kind IS NULL),
			count(*) FILTER (WHERE e.standards_status='RED'),count(*) FILTER (WHERE e.standards_status='YELLOW'),count(*) FILTER (WHERE e.standards_status='GREEN'),count(*) FILTER (WHERE e.standards_status='GRAY'),count(*) FILTER (WHERE e.source_kind IS NULL)
			FROM assets a LEFT JOIN latest_evidence e ON e.asset_id=a.id WHERE a.organization_id=$1`, organizationID, snapshotAt).Scan(
			&result.TotalAssets, &result.Source.Native, &result.Source.Imported, &result.Source.NoEvidence,
			&result.Visibility.Complete, &result.Visibility.Partial, &result.Visibility.NoEvidence,
			&result.PQC.Red, &result.PQC.Yellow, &result.PQC.Green, &result.PQC.Gray, &result.PQC.NoEvidence,
			&result.Classical.Red, &result.Classical.Yellow, &result.Classical.Green, &result.Classical.Gray, &result.Classical.NoEvidence,
			&result.Standards.Red, &result.Standards.Yellow, &result.Standards.Green, &result.Standards.Gray, &result.Standards.NoEvidence)
	})
	if err != nil {
		return dashboard.PortfolioSummary{}, fmt.Errorf("get dashboard portfolio summary: %w", err)
	}
	statusTotal := func(v dashboard.CountByStatus) int { return v.Red + v.Yellow + v.Green + v.Gray + v.NoEvidence }
	if result.Source.Native+result.Source.Imported+result.Source.NoEvidence != result.TotalAssets ||
		result.Visibility.Complete+result.Visibility.Partial+result.Visibility.NoEvidence != result.TotalAssets ||
		statusTotal(result.PQC) != result.TotalAssets || statusTotal(result.Classical) != result.TotalAssets || statusTotal(result.Standards) != result.TotalAssets {
		return dashboard.PortfolioSummary{}, fmt.Errorf("get dashboard portfolio summary: invalid persisted posture")
	}
	return result, nil
}

func (s *Store) GetDashboardAssetDetail(ctx context.Context, organizationID, assetID string, now time.Time) (dashboard.AssetDetail, error) {
	if err := validateOrganizationID(organizationID); err != nil || !assetIDPattern.MatchString(assetID) || now.IsZero() {
		return dashboard.AssetDetail{}, dashboard.ErrInvalidQuery
	}
	detail := dashboard.AssetDetail{SchemaVersion: dashboard.AssetDetailSchemaVersion, SnapshotAt: now.UTC().Truncate(time.Microsecond)}
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		err := tx.QueryRowContext(ctx, `SELECT id,name,type,platform,owner_name,owner_email,owner_team,updated_at
			FROM assets WHERE organization_id=$1 AND id=$2`, organizationID, assetID).Scan(
			&detail.ID, &detail.Name, &detail.Type, &detail.Platform, &detail.Owner.Name, &detail.Owner.Email, &detail.Owner.Team, &detail.UpdatedAt)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("get dashboard asset detail: asset: %w", err)
		}
		detail.UpdatedAt = detail.UpdatedAt.UTC()
		detail.Owner.Authority = "GOVERNED_ASSET_RECORD"
		detail.Owner.DirectoryStatus = "NOT_DIRECTORY_VERIFIED"

		var contextBody []byte
		var contextDigest, contextState string
		err = tx.QueryRowContext(ctx, `SELECT attribute_set_json,digest,state FROM asset_attribute_sets
			WHERE organization_id=$1 AND asset_id=$2 AND valid_from<=$3 AND (valid_until IS NULL OR valid_until>$3)
			ORDER BY version DESC LIMIT 1`, organizationID, assetID, detail.SnapshotAt).Scan(&contextBody, &contextDigest, &contextState)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return fmt.Errorf("get dashboard asset detail: enterprise context: %w", err)
		}
		if err == nil {
			set, parseErr := assetgraph.ParseAttributeSet(contextBody)
			if parseErr != nil || set.AssetID != assetID || contextState != assetgraph.StateRegistered || assetgraph.VerifyAttributeSetDigest(set, contextDigest) != nil || set.Provenance.ObservedAt.After(detail.SnapshotAt.Add(5*time.Second)) {
				return errors.New("get dashboard asset detail: enterprise context failed persisted validation")
			}
			projected, projectErr := dashboard.ProjectEnterpriseContext(set)
			if projectErr != nil {
				return fmt.Errorf("get dashboard asset detail: enterprise context projection: %w", projectErr)
			}
			if len(projected.Fields) > 0 {
				detail.EnterpriseContext = &projected
			}
		}

		var kind, evidenceID string
		var observedAt time.Time
		var document []byte
		var signatureProfile, sourceName, sourceVersion, integrationID sql.NullString
		var jobSchemaVersion, resultSchemaVersion, reportSchemaVersion sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT source_kind,evidence_id,observed_at,document,
			signature_profile,source_name,source_version,integration_id,job_schema_version,result_schema_version,report_schema_version
			FROM (
				SELECT 'NATIVE_SIGNED_SCAN'::text source_kind,sr.job_id evidence_id,sr.accepted_at observed_at,
					sr.report_json document,sr.signature_profile,NULL::text source_name,NULL::text source_version,NULL::text integration_id,
					sj.job_schema_version,sr.result_schema_version,sr.report_schema_version
				FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id
				WHERE sr.organization_id=$1 AND sj.asset_id=$2
				UNION ALL
				SELECT 'EXTERNAL_EVIDENCE_IMPORT',ei.import_id,ei.collected_at,ei.normalized_json,
					NULL::text,ei.source_name,ei.source_version,ei.integration_id,NULL::text,NULL::text,NULL::text
				FROM evidence_imports ei WHERE ei.organization_id=$1 AND ei.asset_id=$2
			) evidence ORDER BY observed_at DESC,evidence_id DESC LIMIT 1`, organizationID, assetID).Scan(
			&kind, &evidenceID, &observedAt, &document, &signatureProfile, &sourceName, &sourceVersion, &integrationID,
			&jobSchemaVersion, &resultSchemaVersion, &reportSchemaVersion)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get dashboard asset detail: evidence: %w", err)
		}
		summary := dashboard.EvidenceSummary{SourceKind: kind, EvidenceID: evidenceID, ObservedAt: observedAt.UTC(),
			SignatureProfile: signatureProfile.String, SourceName: sourceName.String, SourceVersion: sourceVersion.String, IntegrationID: integrationID.String}
		switch kind {
		case "NATIVE_SIGNED_SCAN":
			var report model.Report
			if err := json.Unmarshal(document, &report); err != nil || !dashboard.ValidStatus(report.Status) {
				return fmt.Errorf("get dashboard asset detail: invalid native evidence")
			}
			summary.Trust = "LEASE_BOUND_HYBRID_SIGNED"
			summary.Visibility = "COMPLETE"
			summary.PQCStatus = report.Status
			summary.ClassicalStatus, summary.StandardsStatus = model.Gray, model.Gray
			if report.Classical != nil && dashboard.ValidStatus(report.Classical.Status) {
				summary.ClassicalStatus = report.Classical.Status
			}
			if report.Standards != nil && dashboard.ValidStatus(report.Standards.Status) {
				summary.StandardsStatus = report.Standards.Status
			}
			summary.Coverage = summarizeDashboardCoverage(report.Coverage, len(report.Errors), report.Coverage.Complete())
			if summary.Coverage.State != "COMPLETE" {
				summary.Visibility = "PARTIAL"
			}
			inventory, inventoryErr := dashboard.BuildAlgorithmInventory(report.Findings, report.CBOM)
			if inventoryErr != nil {
				return fmt.Errorf("get dashboard asset detail: native algorithm inventory: %w", inventoryErr)
			}
			summary.Algorithms = inventory
			policies, policyErr := loadDashboardNativePolicies(ctx, tx, organizationID, assetID, map[string]time.Time{evidenceID: observedAt})
			if policyErr != nil {
				return policyErr
			}
			summary.OrganizationPolicy = policies[evidenceID]
			summary.NPMReconciliation, err = dashboard.ProjectNativeNPM(report, jobSchemaVersion.String, resultSchemaVersion.String, reportSchemaVersion.String)
			if err != nil {
				return fmt.Errorf("get dashboard asset detail: npm comparison projection: %w", err)
			}
		case "EXTERNAL_EVIDENCE_IMPORT":
			var batch evidence.Batch
			if err := json.Unmarshal(document, &batch); err != nil || evidence.ValidateBatch(batch) != nil {
				return fmt.Errorf("get dashboard asset detail: invalid imported evidence")
			}
			summary.Trust, summary.Visibility = string(batch.Trust), string(batch.Visibility)
			summary.PQCStatus, summary.ClassicalStatus, summary.StandardsStatus = batch.ReadinessStatus, batch.ClassicalPosture.Status, batch.StandardsPosture.Status
			summary.Coverage = summarizeDashboardCoverage(batch.Coverage, len(batch.Notices), false)
			inventory, inventoryErr := dashboard.BuildAlgorithmInventory(batch.Findings, batch.CBOM)
			if inventoryErr != nil {
				return fmt.Errorf("get dashboard asset detail: imported algorithm inventory: %w", inventoryErr)
			}
			summary.Algorithms = inventory
			summary.OrganizationPolicy = dashboard.ImportedPolicy()
			summary.NPMReconciliation = dashboard.ImportedNPM()
		default:
			return fmt.Errorf("get dashboard asset detail: unsupported evidence source")
		}
		if !dashboard.ValidStatus(summary.PQCStatus) || !dashboard.ValidStatus(summary.ClassicalStatus) || !dashboard.ValidStatus(summary.StandardsStatus) {
			return fmt.Errorf("get dashboard asset detail: invalid posture")
		}
		detail.LatestEvidence = &summary
		return nil
	})
	if err != nil {
		return dashboard.AssetDetail{}, err
	}
	return detail, nil
}

func summarizeDashboardCoverage(coverage model.Coverage, issueCount int, complete bool) dashboard.CoverageSummary {
	state := "PARTIAL"
	if complete && issueCount == 0 {
		state = "COMPLETE"
	}
	return dashboard.CoverageSummary{State: state, FilesDiscovered: coverage.FilesDiscovered, FilesScanned: coverage.FilesScanned,
		FilesUnsupported: coverage.FilesUnsupported, FilesFailed: coverage.FilesFailed,
		CertificatesDiscovered: coverage.CertificatesDiscovered, CertificatesAnalyzed: coverage.CertificatesAnalyzed,
		CertificatesFailed: coverage.CertificatesFailed}
}

func (s *Store) GetDashboardAssetArtifacts(ctx context.Context, organizationID, assetID string, now time.Time) (dashboard.AssetArtifacts, error) {
	if err := validateOrganizationID(organizationID); err != nil || !assetIDPattern.MatchString(assetID) || now.IsZero() {
		return dashboard.AssetArtifacts{}, dashboard.ErrInvalidQuery
	}
	result := dashboard.AssetArtifacts{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: now.UTC(), AssetID: assetID, Findings: []dashboard.FindingSummary{}, CBOM: []dashboard.ComponentSummary{}}
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		kind, evidenceID, findings, components, err := loadLatestDashboardArtifacts(ctx, tx, organizationID, assetID)
		if err != nil {
			return err
		}
		result.SourceKind, result.EvidenceID = kind, evidenceID
		result.FindingTotal, result.CBOMTotal = len(findings), len(components)
		result.FindingsTruncated, result.CBOMTruncated = len(findings) > 100, len(components) > 100
		for _, f := range findings[:min(len(findings), 100)] {
			result.Findings = append(result.Findings, dashboard.FindingSummary{ID: f.ID, RuleID: f.RuleID, Category: f.Category, Algorithm: f.Algorithm, Use: f.Use, Status: f.Status, Confidence: f.Confidence})
		}
		for _, c := range components[:min(len(components), 100)] {
			algorithms := append([]string(nil), c.Algorithms...)
			result.CBOM = append(result.CBOM, dashboard.ComponentSummary{Name: c.Name, Type: c.Type, Algorithms: algorithms, Version: c.Version, Ecosystem: c.Ecosystem})
		}
		return nil
	})
	if err != nil {
		return dashboard.AssetArtifacts{}, err
	}
	return result, nil
}

func loadLatestDashboardArtifacts(ctx context.Context, tx *sql.Tx, organizationID, assetID string) (string, string, []model.Finding, []model.Component, error) {
	if err := requireAsset(ctx, tx, organizationID, assetID); err != nil {
		return "", "", nil, nil, err
	}
	var sourceKind, evidenceID string
	var document []byte
	err := tx.QueryRowContext(ctx, `SELECT source_kind,evidence_id,document FROM (
		SELECT 'NATIVE_SIGNED_SCAN'::text source_kind,sr.job_id evidence_id,sr.accepted_at observed_at,sr.report_json document
		FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id WHERE sr.organization_id=$1 AND sj.asset_id=$2
		UNION ALL SELECT 'EXTERNAL_EVIDENCE_IMPORT',ei.import_id,ei.collected_at,ei.normalized_json FROM evidence_imports ei WHERE ei.organization_id=$1 AND ei.asset_id=$2
	) evidence ORDER BY observed_at DESC,evidence_id DESC LIMIT 1`, organizationID, assetID).Scan(&sourceKind, &evidenceID, &document)
	if errors.Is(err, sql.ErrNoRows) {
		return "", "", []model.Finding{}, []model.Component{}, nil
	}
	if err != nil {
		return "", "", nil, nil, fmt.Errorf("get dashboard artifacts: %w", err)
	}
	if sourceKind == "NATIVE_SIGNED_SCAN" {
		var report model.Report
		if json.Unmarshal(document, &report) != nil {
			return "", "", nil, nil, fmt.Errorf("get dashboard artifacts: invalid native evidence")
		}
		return sourceKind, evidenceID, report.Findings, report.CBOM, nil
	}
	if sourceKind == "EXTERNAL_EVIDENCE_IMPORT" {
		var batch evidence.Batch
		if json.Unmarshal(document, &batch) != nil || evidence.ValidateBatch(batch) != nil {
			return "", "", nil, nil, fmt.Errorf("get dashboard artifacts: invalid import")
		}
		return sourceKind, evidenceID, batch.Findings, batch.CBOM, nil
	}
	return "", "", nil, nil, fmt.Errorf("get dashboard artifacts: unsupported evidence source")
}

func decodeDashboardPageCursor(query dashboard.PageQuery, now time.Time, resource, assetID string) (dashboard.Cursor, time.Time, error) {
	if query.Limit < 1 || query.Limit > dashboard.MaximumLimit || now.IsZero() {
		return dashboard.Cursor{}, time.Time{}, dashboard.ErrInvalidQuery
	}
	snapshotAt := now.UTC().Truncate(time.Microsecond)
	if query.Cursor == "" {
		return dashboard.Cursor{}, snapshotAt, nil
	}
	cursor, err := dashboard.DecodeCursor(query.Cursor)
	if err != nil || cursor.Resource != resource || cursor.AssetID != assetID || cursor.SnapshotAt.After(now.Add(5*time.Second)) || now.Sub(cursor.SnapshotAt) > dashboard.MaximumSnapshotAge {
		return dashboard.Cursor{}, time.Time{}, dashboard.ErrInvalidQuery
	}
	return cursor, cursor.SnapshotAt, nil
}

func (s *Store) ListDashboardAssetFindings(ctx context.Context, organizationID, assetID string, query dashboard.PageQuery, now time.Time) (dashboard.FindingPage, error) {
	if validateOrganizationID(organizationID) != nil || !assetIDPattern.MatchString(assetID) {
		return dashboard.FindingPage{}, dashboard.ErrInvalidQuery
	}
	cursor, snapshotAt, err := decodeDashboardPageCursor(query, now, dashboard.CursorResourceFindings, assetID)
	if err != nil {
		return dashboard.FindingPage{}, err
	}
	result := dashboard.FindingPage{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: snapshotAt, AssetID: assetID, Items: []dashboard.FindingSummary{}}
	err = s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		kind, evidenceID, findings, _, err := loadLatestDashboardArtifacts(ctx, tx, organizationID, assetID)
		if err != nil {
			return err
		}
		result.SourceKind, result.EvidenceID, result.Total = kind, evidenceID, len(findings)
		if query.Cursor != "" && (cursor.SourceKind != kind || cursor.EvidenceID != evidenceID) {
			return dashboard.ErrSnapshotStale
		}
		start := cursor.AfterIndex
		if start > len(findings) {
			return dashboard.ErrInvalidQuery
		}
		end := min(start+query.Limit, len(findings))
		for _, f := range findings[start:end] {
			result.Items = append(result.Items, dashboard.FindingSummary{ID: f.ID, RuleID: f.RuleID, Category: f.Category, Algorithm: f.Algorithm, Use: f.Use, Status: f.Status, Confidence: f.Confidence})
		}
		if end < len(findings) {
			result.NextCursor, err = dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion, Resource: dashboard.CursorResourceFindings,
				SnapshotAt: snapshotAt, AssetID: assetID, SourceKind: kind, EvidenceID: evidenceID, AfterIndex: end})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return dashboard.FindingPage{}, err
	}
	return result, nil
}

func (s *Store) ListDashboardAssetCBOM(ctx context.Context, organizationID, assetID string, query dashboard.PageQuery, now time.Time) (dashboard.ComponentPage, error) {
	if validateOrganizationID(organizationID) != nil || !assetIDPattern.MatchString(assetID) {
		return dashboard.ComponentPage{}, dashboard.ErrInvalidQuery
	}
	cursor, snapshotAt, err := decodeDashboardPageCursor(query, now, dashboard.CursorResourceCBOM, assetID)
	if err != nil {
		return dashboard.ComponentPage{}, err
	}
	result := dashboard.ComponentPage{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: snapshotAt, AssetID: assetID, Items: []dashboard.ComponentSummary{}}
	err = s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		kind, evidenceID, _, components, err := loadLatestDashboardArtifacts(ctx, tx, organizationID, assetID)
		if err != nil {
			return err
		}
		result.SourceKind, result.EvidenceID, result.Total = kind, evidenceID, len(components)
		if query.Cursor != "" && (cursor.SourceKind != kind || cursor.EvidenceID != evidenceID) {
			return dashboard.ErrSnapshotStale
		}
		start := cursor.AfterIndex
		if start > len(components) {
			return dashboard.ErrInvalidQuery
		}
		end := min(start+query.Limit, len(components))
		for _, c := range components[start:end] {
			result.Items = append(result.Items, dashboard.ComponentSummary{Name: c.Name, Type: c.Type, Algorithms: append([]string(nil), c.Algorithms...), Version: c.Version, Ecosystem: c.Ecosystem})
		}
		if end < len(components) {
			result.NextCursor, err = dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion, Resource: dashboard.CursorResourceCBOM,
				SnapshotAt: snapshotAt, AssetID: assetID, SourceKind: kind, EvidenceID: evidenceID, AfterIndex: end})
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return dashboard.ComponentPage{}, err
	}
	return result, nil
}

func (s *Store) ListDashboardAssetHistory(ctx context.Context, organizationID, assetID string, query dashboard.PageQuery, now time.Time) (dashboard.AssetHistory, error) {
	if validateOrganizationID(organizationID) != nil || !assetIDPattern.MatchString(assetID) || now.IsZero() {
		return dashboard.AssetHistory{}, dashboard.ErrInvalidQuery
	}
	cursor, snapshotAt, err := decodeDashboardPageCursor(query, now, dashboard.CursorResourceHistory, assetID)
	if err != nil {
		return dashboard.AssetHistory{}, err
	}
	result := dashboard.AssetHistory{SchemaVersion: dashboard.AssetHistorySchemaVersion, SnapshotAt: snapshotAt, AssetID: assetID, Entries: []dashboard.EvidenceHistoryEntry{}}
	err = s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if err := requireAsset(ctx, tx, organizationID, assetID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `WITH history AS (
		SELECT 'NATIVE_SIGNED_SCAN'::text source_kind,sr.job_id evidence_id,sr.accepted_at observed_at,'LEASE_BOUND_HYBRID_SIGNED'::text trust,CASE sr.outcome WHEN 'COMPLETED' THEN 'COMPLETE' ELSE 'PARTIAL' END visibility,sr.report_json->>'readiness_status' pqc_status,COALESCE(sr.report_json->'classical_posture'->>'status','GRAY') classical_status,COALESCE(sr.report_json->'standards_compliance'->>'status','GRAY') standards_status FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id WHERE sr.organization_id=$1 AND sj.asset_id=$2 AND sr.accepted_at<=$3
		UNION ALL SELECT 'EXTERNAL_EVIDENCE_IMPORT',import_id,collected_at,trust,visibility,readiness_status,classical_status,standards_status FROM evidence_imports WHERE organization_id=$1 AND asset_id=$2 AND created_at<=$3
		) SELECT source_kind,evidence_id,observed_at,trust,visibility,pqc_status,classical_status,standards_status,(SELECT count(*) FROM history)
		FROM history WHERE ($4::timestamptz IS NULL OR (observed_at,source_kind,evidence_id)<($4,$5,$6))
		ORDER BY observed_at DESC,source_kind DESC,evidence_id DESC LIMIT $7`, organizationID, assetID, snapshotAt,
			nullTime(cursor.AfterObservedAt), cursor.AfterKind, cursor.AfterID, query.Limit+1)
		if err != nil {
			return fmt.Errorf("list dashboard history: %w", err)
		}
		defer rows.Close()
		for rows.Next() {
			var e dashboard.EvidenceHistoryEntry
			if err := rows.Scan(&e.SourceKind, &e.EvidenceID, &e.ObservedAt, &e.Trust, &e.Visibility, &e.PQCStatus, &e.ClassicalStatus, &e.StandardsStatus, &result.Total); err != nil {
				return err
			}
			if !dashboard.ValidStatus(e.PQCStatus) || !dashboard.ValidStatus(e.ClassicalStatus) || !dashboard.ValidStatus(e.StandardsStatus) {
				return fmt.Errorf("list dashboard history: invalid posture")
			}
			e.ObservedAt = e.ObservedAt.UTC()
			result.Entries = append(result.Entries, e)
		}
		if err := rows.Err(); err != nil {
			return err
		}
		if len(result.Entries) > query.Limit {
			last := result.Entries[query.Limit-1]
			result.NextCursor, err = dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion, Resource: dashboard.CursorResourceHistory,
				SnapshotAt: snapshotAt, AssetID: assetID, AfterObservedAt: last.ObservedAt, AfterKind: last.SourceKind, AfterID: last.EvidenceID})
			if err != nil {
				return err
			}
			result.Entries = result.Entries[:query.Limit]
		}
		result.Truncated = result.NextCursor != ""
		native := map[string]time.Time{}
		for index := range result.Entries {
			entry := &result.Entries[index]
			if entry.SourceKind == "NATIVE_SIGNED_SCAN" {
				native[entry.EvidenceID] = entry.ObservedAt
			} else {
				entry.OrganizationPolicy = dashboard.ImportedPolicy()
			}
		}
		if len(native) > 0 {
			policies, err := loadDashboardNativePolicies(ctx, tx, organizationID, assetID, native)
			if err != nil {
				return err
			}
			for index := range result.Entries {
				entry := &result.Entries[index]
				if entry.SourceKind == "NATIVE_SIGNED_SCAN" {
					entry.OrganizationPolicy = policies[entry.EvidenceID]
				}
			}
		}
		return nil
	})
	if err != nil {
		return dashboard.AssetHistory{}, err
	}
	return result, nil
}

func nullTime(value time.Time) any {
	if value.IsZero() {
		return nil
	}
	return value
}

func (s *Store) CompareDashboardEvidence(ctx context.Context, organizationID, assetID string, baseline, current dashboard.EvidenceRef, now time.Time) (dashboard.EvidenceComparison, error) {
	validKind := func(v string) bool { return v == "NATIVE_SIGNED_SCAN" || v == "EXTERNAL_EVIDENCE_IMPORT" }
	if validateOrganizationID(organizationID) != nil || !assetIDPattern.MatchString(assetID) || now.IsZero() || !validKind(baseline.SourceKind) || !validKind(current.SourceKind) || !organizationIDPattern.MatchString(baseline.EvidenceID) || !organizationIDPattern.MatchString(current.EvidenceID) {
		return dashboard.EvidenceComparison{}, dashboard.ErrInvalidQuery
	}
	var b, c dashboard.EvidenceHistoryEntry
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if err := requireAsset(ctx, tx, organizationID, assetID); err != nil {
			return err
		}
		var err error
		b, err = getDashboardEvidenceHistoryEntry(ctx, tx, organizationID, assetID, baseline)
		if err != nil {
			return err
		}
		c, err = getDashboardEvidenceHistoryEntry(ctx, tx, organizationID, assetID, current)
		return err
	})
	if err != nil {
		return dashboard.EvidenceComparison{}, err
	}
	if c.ObservedAt.Before(b.ObservedAt) {
		return dashboard.EvidenceComparison{}, dashboard.ErrInvalidQuery
	}
	equal := b.SourceKind == c.SourceKind
	reason := ""
	if !equal {
		reason = "NON_EQUIVALENT_ACQUISITION"
	}
	return dashboard.EvidenceComparison{SchemaVersion: dashboard.EvidenceComparisonSchemaVersion, AssetID: assetID, Baseline: b, Current: c, AcquisitionEquivalent: equal, NonEquivalenceReason: reason, PQCChanged: b.PQCStatus != c.PQCStatus, ClassicalChanged: b.ClassicalStatus != c.ClassicalStatus, StandardsChanged: b.StandardsStatus != c.StandardsStatus}, nil
}

func getDashboardEvidenceHistoryEntry(ctx context.Context, tx *sql.Tx, organizationID, assetID string, ref dashboard.EvidenceRef) (dashboard.EvidenceHistoryEntry, error) {
	var entry dashboard.EvidenceHistoryEntry
	var err error
	if ref.SourceKind == "NATIVE_SIGNED_SCAN" {
		err = tx.QueryRowContext(ctx, `SELECT 'NATIVE_SIGNED_SCAN',sr.job_id,sr.accepted_at,'LEASE_BOUND_HYBRID_SIGNED',CASE sr.outcome WHEN 'COMPLETED' THEN 'COMPLETE' ELSE 'PARTIAL' END,sr.report_json->>'readiness_status',COALESCE(sr.report_json->'classical_posture'->>'status','GRAY'),COALESCE(sr.report_json->'standards_compliance'->>'status','GRAY') FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id WHERE sr.organization_id=$1 AND sj.asset_id=$2 AND sr.job_id=$3`, organizationID, assetID, ref.EvidenceID).Scan(&entry.SourceKind, &entry.EvidenceID, &entry.ObservedAt, &entry.Trust, &entry.Visibility, &entry.PQCStatus, &entry.ClassicalStatus, &entry.StandardsStatus)
	} else {
		err = tx.QueryRowContext(ctx, `SELECT 'EXTERNAL_EVIDENCE_IMPORT',import_id,collected_at,trust,visibility,readiness_status,classical_status,standards_status FROM evidence_imports WHERE organization_id=$1 AND asset_id=$2 AND import_id=$3`, organizationID, assetID, ref.EvidenceID).Scan(&entry.SourceKind, &entry.EvidenceID, &entry.ObservedAt, &entry.Trust, &entry.Visibility, &entry.PQCStatus, &entry.ClassicalStatus, &entry.StandardsStatus)
	}
	if errors.Is(err, sql.ErrNoRows) {
		return dashboard.EvidenceHistoryEntry{}, ErrNotFound
	}
	if err != nil {
		return dashboard.EvidenceHistoryEntry{}, err
	}
	entry.ObservedAt = entry.ObservedAt.UTC()
	if !dashboard.ValidStatus(entry.PQCStatus) || !dashboard.ValidStatus(entry.ClassicalStatus) || !dashboard.ValidStatus(entry.StandardsStatus) {
		return dashboard.EvidenceHistoryEntry{}, fmt.Errorf("get dashboard history entry: invalid posture")
	}
	if entry.SourceKind == "NATIVE_SIGNED_SCAN" {
		policies, err := loadDashboardNativePolicies(ctx, tx, organizationID, assetID, map[string]time.Time{entry.EvidenceID: entry.ObservedAt})
		if err != nil {
			return dashboard.EvidenceHistoryEntry{}, err
		}
		entry.OrganizationPolicy = policies[entry.EvidenceID]
	} else {
		entry.OrganizationPolicy = dashboard.ImportedPolicy()
	}
	return entry, nil
}

func (s *Store) ListDashboardAssetRelationships(ctx context.Context, organizationID, assetID string, query dashboard.PageQuery, now time.Time) (dashboard.RelationshipPage, error) {
	if validateOrganizationID(organizationID) != nil || !assetIDPattern.MatchString(assetID) || now.IsZero() {
		return dashboard.RelationshipPage{}, dashboard.ErrInvalidQuery
	}
	cursor, snapshotAt, err := decodeDashboardPageCursor(query, now, dashboard.CursorResourceRelationships, assetID)
	if err != nil {
		return dashboard.RelationshipPage{}, err
	}
	catalog, err := assetgraph.Catalog()
	if err != nil {
		return dashboard.RelationshipPage{}, err
	}
	types := map[string]assetgraph.RelationshipType{}
	for _, v := range catalog.Types {
		types[v.ID] = v
	}
	result := dashboard.RelationshipPage{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: snapshotAt, AssetID: assetID, Items: []dashboard.RelationshipSummary{}}
	err = s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if err := requireAsset(ctx, tx, organizationID, assetID); err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, `WITH latest AS (
			SELECT r.*,row_number() OVER(PARTITION BY id ORDER BY version DESC) rn FROM asset_relationships r
			WHERE organization_id=$1 AND (source_asset_id=$2 OR target_asset_id=$2) AND created_at<=$3
		), current_relationships AS (
			SELECT l.* FROM latest l WHERE l.rn=1 AND l.valid_from<=$3 AND (l.valid_until IS NULL OR l.valid_until>$3)
		) SELECT l.id,l.version,l.source_asset_id,l.target_asset_id,l.type_id,l.provenance_kind,l.relationship_json->'provenance'->>'confidence',l.valid_from,l.valid_until,a.id,a.name,a.type,(SELECT count(*) FROM current_relationships)
		FROM current_relationships l JOIN assets a ON a.organization_id=l.organization_id AND a.id=CASE WHEN l.source_asset_id=$2 THEN l.target_asset_id ELSE l.source_asset_id END
		WHERE ($4='' OR (l.type_id,l.id)>($4,$5)) ORDER BY l.type_id,l.id LIMIT $6`, organizationID, assetID, snapshotAt, cursor.AfterType, cursor.AfterID, query.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x dashboard.RelationshipSummary
			var source, target string
			var until sql.NullTime
			if err := rows.Scan(&x.ID, &x.Version, &source, &target, &x.TypeID, &x.ProvenanceKind, &x.ProvenanceConfidence, &x.ValidFrom, &until, &x.RelatedAssetID, &x.RelatedAssetName, &x.RelatedAssetType, &result.Total); err != nil {
				return err
			}
			t := types[x.TypeID]
			if source == assetID {
				x.Direction = "OUTBOUND"
				x.Label = t.ForwardLabel
			} else {
				x.Direction = "INBOUND"
				x.Label = t.InverseLabel
			}
			x.ValidFrom = x.ValidFrom.UTC()
			if until.Valid {
				v := until.Time.UTC()
				x.ValidUntil = &v
			}
			result.Items = append(result.Items, x)
		}
		if len(result.Items) > query.Limit {
			last := result.Items[query.Limit-1]
			result.NextCursor, err = dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion, Resource: dashboard.CursorResourceRelationships,
				SnapshotAt: snapshotAt, AssetID: assetID, AfterType: last.TypeID, AfterID: last.ID})
			if err != nil {
				return err
			}
			result.Items = result.Items[:query.Limit]
		}
		result.Truncated = result.NextCursor != ""
		return rows.Err()
	})
	if err != nil {
		return dashboard.RelationshipPage{}, err
	}
	return result, nil
}

func (s *Store) ListDashboardAudit(ctx context.Context, organizationID string, query dashboard.PageQuery, now time.Time) (dashboard.AuditPage, error) {
	if validateOrganizationID(organizationID) != nil || now.IsZero() {
		return dashboard.AuditPage{}, dashboard.ErrInvalidQuery
	}
	cursor, snapshotAt, err := decodeDashboardPageCursor(query, now, dashboard.CursorResourceAudit, "")
	if err != nil {
		return dashboard.AuditPage{}, err
	}
	result := dashboard.AuditPage{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: snapshotAt, Items: []dashboard.AuditSummary{}}
	err = s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		rows, err := tx.QueryContext(ctx, `WITH current_audit AS (SELECT sequence,occurred_at,actor_type,action,object_type,object_id FROM audit_events WHERE organization_id=$1 AND occurred_at<=$2)
		SELECT sequence,occurred_at,actor_type,action,object_type,object_id,(SELECT count(*) FROM current_audit) FROM current_audit
		WHERE ($3::bigint=0 OR sequence<$3) ORDER BY sequence DESC LIMIT $4`, organizationID, snapshotAt, cursor.AfterSequence, query.Limit+1)
		if err != nil {
			return err
		}
		defer rows.Close()
		for rows.Next() {
			var x dashboard.AuditSummary
			if err := rows.Scan(&x.Sequence, &x.OccurredAt, &x.ActorType, &x.Action, &x.ObjectType, &x.ObjectID, &result.Total); err != nil {
				return err
			}
			x.OccurredAt = x.OccurredAt.UTC()
			result.Items = append(result.Items, x)
		}
		if len(result.Items) > query.Limit {
			last := result.Items[query.Limit-1]
			result.NextCursor, err = dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion, Resource: dashboard.CursorResourceAudit,
				SnapshotAt: snapshotAt, AfterSequence: last.Sequence})
			if err != nil {
				return err
			}
			result.Items = result.Items[:query.Limit]
		}
		result.Truncated = result.NextCursor != ""
		return rows.Err()
	})
	if err != nil {
		return dashboard.AuditPage{}, err
	}
	return result, nil
}
