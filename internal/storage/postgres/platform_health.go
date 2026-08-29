package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/platformhealth"
)

func (s *Store) RecordPlatformComponentHeartbeat(ctx context.Context, organizationID string, component platformhealth.Component,
	componentID string, observedAt time.Time) error {
	if validateOrganizationID(organizationID) != nil || !actorIDPattern.MatchString(componentID) || observedAt.IsZero() || !isUTC(observedAt) ||
		(component != platformhealth.ComponentWorker && component != platformhealth.ComponentCollector) {
		return invalidInput(errors.New("platform component heartbeat: invalid authority"))
	}
	return s.withTenantTx(ctx, organizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		_, err := tx.ExecContext(ctx, `INSERT INTO platform_component_heartbeats(
			organization_id,component_type,component_id,last_seen_at
		) VALUES($1,$2,$3,$4)
		ON CONFLICT(organization_id,component_type,component_id) DO UPDATE
		SET last_seen_at=greatest(platform_component_heartbeats.last_seen_at,EXCLUDED.last_seen_at)`,
			organizationID, component, componentID, observedAt)
		if err != nil {
			return fmt.Errorf("platform component heartbeat: persist: %w", err)
		}
		return nil
	})
}

func (s *Store) GetPlatformComponentFreshness(ctx context.Context, now time.Time, freshnessWindow time.Duration) (platformhealth.Snapshot, error) {
	if ctx == nil || now.IsZero() || !isUTC(now) || freshnessWindow < time.Minute || freshnessWindow > 30*time.Minute {
		return platformhealth.Snapshot{}, invalidInput(errors.New("platform component freshness: invalid authority"))
	}
	rows, err := s.db.QueryContext(ctx, `SELECT component_type,last_seen_at FROM pqcscan_platform_component_freshness()`)
	if err != nil {
		return platformhealth.Snapshot{}, fmt.Errorf("platform component freshness: query aggregate: %w", err)
	}
	defer rows.Close()
	var workerSeenAt, collectorSeenAt time.Time
	seen := map[platformhealth.Component]bool{}
	for rows.Next() {
		var component platformhealth.Component
		var observedAt time.Time
		if err := rows.Scan(&component, &observedAt); err != nil {
			return platformhealth.Snapshot{}, fmt.Errorf("platform component freshness: read aggregate: %w", err)
		}
		if seen[component] || (component != platformhealth.ComponentWorker && component != platformhealth.ComponentCollector) {
			return platformhealth.Snapshot{}, errors.New("platform component freshness: invalid aggregate row")
		}
		seen[component] = true
		if component == platformhealth.ComponentWorker {
			workerSeenAt = observedAt.UTC().Truncate(time.Microsecond)
		} else {
			collectorSeenAt = observedAt.UTC().Truncate(time.Microsecond)
		}
	}
	if err := rows.Err(); err != nil {
		return platformhealth.Snapshot{}, fmt.Errorf("platform component freshness: iterate aggregate: %w", err)
	}
	snapshot, err := platformhealth.BuildSnapshot(now.UTC().Truncate(time.Microsecond), freshnessWindow, workerSeenAt, collectorSeenAt)
	if err != nil {
		return platformhealth.Snapshot{}, errors.New("platform component freshness: aggregate failed validation")
	}
	return snapshot, nil
}
