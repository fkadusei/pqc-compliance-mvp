package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/dashboard"
	"github.com/example/pqcscan/internal/evidence"
	"github.com/example/pqcscan/internal/model"
)

func (s *Store) ListDashboardAssets(ctx context.Context, organizationID string, query dashboard.AssetQuery, now time.Time) (dashboard.AssetPage, error) {
	if err := validateOrganizationID(organizationID); err != nil {
		return dashboard.AssetPage{}, invalidInput(err)
	}
	if query.Limit < 1 || query.Limit > dashboard.MaximumLimit || now.IsZero() {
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
		snapshotAt = cursor.SnapshotAt
	}

	page := dashboard.AssetPage{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: snapshotAt, Items: []dashboard.AssetSummary{}}
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		if query.Cursor != "" {
			var changed bool
			if err := tx.QueryRowContext(ctx, `SELECT EXISTS(
				SELECT 1 FROM assets WHERE organization_id=$1 AND updated_at > $2
			)`, organizationID, snapshotAt).Scan(&changed); err != nil {
				return fmt.Errorf("list dashboard assets: inspect snapshot: %w", err)
			}
			if changed {
				return dashboard.ErrSnapshotStale
			}
		}
		rows, err := tx.QueryContext(ctx, `SELECT id,name,type,platform,owner_name,owner_team,updated_at,lower(name)
			FROM assets
			WHERE organization_id=$1 AND ($2='' OR (lower(name),id) > ($2,$3))
			ORDER BY lower(name),id LIMIT $4`, organizationID, cursor.AfterName, cursor.AfterID, query.Limit+1)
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
			if err := rows.Scan(&value.item.ID, &value.item.Name, &value.item.Type, &value.item.Platform,
				&value.item.Owner.Name, &value.item.Owner.Team, &value.item.UpdatedAt, &value.sortName); err != nil {
				return fmt.Errorf("list dashboard assets: scan: %w", err)
			}
			value.item.UpdatedAt = value.item.UpdatedAt.UTC()
			listed = append(listed, value)
		}
		if err := rows.Err(); err != nil {
			return fmt.Errorf("list dashboard assets: rows: %w", err)
		}
		if len(listed) > query.Limit {
			last := listed[query.Limit-1]
			next, err := dashboard.EncodeCursor(dashboard.Cursor{SchemaVersion: dashboard.SchemaVersion,
				SnapshotAt: snapshotAt, AfterName: last.sortName, AfterID: last.item.ID})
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

func (s *Store) GetDashboardAssetDetail(ctx context.Context, organizationID, assetID string, now time.Time) (dashboard.AssetDetail, error) {
	if err := validateOrganizationID(organizationID); err != nil || !assetIDPattern.MatchString(assetID) || now.IsZero() {
		return dashboard.AssetDetail{}, dashboard.ErrInvalidQuery
	}
	detail := dashboard.AssetDetail{SchemaVersion: dashboard.SchemaVersion, SnapshotAt: now.UTC().Truncate(time.Microsecond)}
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

		var kind, evidenceID string
		var observedAt time.Time
		var document []byte
		var signatureProfile, sourceName, sourceVersion, integrationID sql.NullString
		err = tx.QueryRowContext(ctx, `SELECT source_kind,evidence_id,observed_at,document,
			signature_profile,source_name,source_version,integration_id
			FROM (
				SELECT 'NATIVE_SIGNED_SCAN'::text source_kind,sr.job_id evidence_id,sr.accepted_at observed_at,
					sr.report_json document,sr.signature_profile,NULL::text source_name,NULL::text source_version,NULL::text integration_id
				FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id
				WHERE sr.organization_id=$1 AND sj.asset_id=$2
				UNION ALL
				SELECT 'EXTERNAL_EVIDENCE_IMPORT',ei.import_id,ei.collected_at,ei.normalized_json,
					NULL::text,ei.source_name,ei.source_version,ei.integration_id
				FROM evidence_imports ei WHERE ei.organization_id=$1 AND ei.asset_id=$2
			) evidence ORDER BY observed_at DESC,evidence_id DESC LIMIT 1`, organizationID, assetID).Scan(
			&kind, &evidenceID, &observedAt, &document, &signatureProfile, &sourceName, &sourceVersion, &integrationID)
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
		case "EXTERNAL_EVIDENCE_IMPORT":
			var batch evidence.Batch
			if err := json.Unmarshal(document, &batch); err != nil || evidence.ValidateBatch(batch) != nil {
				return fmt.Errorf("get dashboard asset detail: invalid imported evidence")
			}
			summary.Trust, summary.Visibility = string(batch.Trust), string(batch.Visibility)
			summary.PQCStatus, summary.ClassicalStatus, summary.StandardsStatus = batch.ReadinessStatus, batch.ClassicalPosture.Status, batch.StandardsPosture.Status
			summary.Coverage = summarizeDashboardCoverage(batch.Coverage, len(batch.Notices), false)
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
		if err := requireAsset(ctx, tx, organizationID, assetID); err != nil {
			return err
		}
		var document []byte
		err := tx.QueryRowContext(ctx, `SELECT source_kind,evidence_id,document FROM (
			SELECT 'NATIVE_SIGNED_SCAN'::text source_kind,sr.job_id evidence_id,sr.accepted_at observed_at,sr.report_json document
			FROM scan_results sr JOIN scan_jobs sj ON sj.organization_id=sr.organization_id AND sj.id=sr.job_id WHERE sr.organization_id=$1 AND sj.asset_id=$2
			UNION ALL SELECT 'EXTERNAL_EVIDENCE_IMPORT',ei.import_id,ei.collected_at,ei.normalized_json FROM evidence_imports ei WHERE ei.organization_id=$1 AND ei.asset_id=$2
		) evidence ORDER BY observed_at DESC,evidence_id DESC LIMIT 1`, organizationID, assetID).Scan(&result.SourceKind, &result.EvidenceID, &document)
		if errors.Is(err, sql.ErrNoRows) {
			return nil
		}
		if err != nil {
			return fmt.Errorf("get dashboard artifacts: %w", err)
		}
		var findings []model.Finding
		var components []model.Component
		if result.SourceKind == "NATIVE_SIGNED_SCAN" {
			var report model.Report
			if json.Unmarshal(document, &report) != nil {
				return fmt.Errorf("get dashboard artifacts: invalid native evidence")
			}
			findings, components = report.Findings, report.CBOM
		} else {
			var batch evidence.Batch
			if json.Unmarshal(document, &batch) != nil || evidence.ValidateBatch(batch) != nil {
				return fmt.Errorf("get dashboard artifacts: invalid import")
			}
			findings, components = batch.Findings, batch.CBOM
		}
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
