package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/dashboard"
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
