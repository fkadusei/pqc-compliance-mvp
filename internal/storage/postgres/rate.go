package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/discovery"
)

// Allow coordinates one fixed-window admission row per tenant integration.
// It deliberately stores no request, signature, secret, repository, or asset
// material. PostgreSQL row locking makes the decision shared by all replicas.
func (s *Store) Allow(ctx context.Context, identity discovery.SourceIdentity, now time.Time,
	limit int, window time.Duration) (discovery.RateDecision, error) {
	if err := validateOrganizationID(identity.OrganizationID); err != nil ||
		!organizationIDPattern.MatchString(identity.IntegrationID) || now.IsZero() || !isUTC(now) ||
		limit < 1 || limit > 10000 || window < time.Second || window > time.Hour || window%time.Second != 0 {
		return discovery.RateDecision{}, discovery.ErrRateAuthorityUnavailable
	}
	windowSeconds := int64(window / time.Second)
	windowStart := time.Unix(now.Unix()-(now.Unix()%windowSeconds), 0).UTC()
	var admitted bool
	err := s.withTenantTx(ctx, identity.OrganizationID, sql.LevelReadCommitted, func(tx *sql.Tx) error {
		var count int
		err := tx.QueryRowContext(ctx, `INSERT INTO discovery_ingress_rate_windows(
			organization_id,integration_id,window_started_at,window_seconds,request_count,last_seen_at
		) VALUES($1,$2,$3,$4,1,$5)
		ON CONFLICT(organization_id,integration_id) DO UPDATE SET
			window_started_at=CASE
				WHEN EXCLUDED.last_seen_at >= discovery_ingress_rate_windows.window_started_at
					+ make_interval(secs => discovery_ingress_rate_windows.window_seconds)
					OR discovery_ingress_rate_windows.window_started_at < EXCLUDED.window_started_at
				THEN EXCLUDED.window_started_at ELSE discovery_ingress_rate_windows.window_started_at END,
			window_seconds=CASE
				WHEN EXCLUDED.last_seen_at >= discovery_ingress_rate_windows.window_started_at
					+ make_interval(secs => discovery_ingress_rate_windows.window_seconds)
				THEN EXCLUDED.window_seconds ELSE discovery_ingress_rate_windows.window_seconds END,
			request_count=CASE
				WHEN EXCLUDED.last_seen_at >= discovery_ingress_rate_windows.window_started_at
					+ make_interval(secs => discovery_ingress_rate_windows.window_seconds)
					OR discovery_ingress_rate_windows.window_started_at < EXCLUDED.window_started_at
				THEN 1 ELSE discovery_ingress_rate_windows.request_count+1 END,
			last_seen_at=EXCLUDED.last_seen_at
		WHERE EXCLUDED.last_seen_at >= discovery_ingress_rate_windows.window_started_at
			+ make_interval(secs => discovery_ingress_rate_windows.window_seconds)
			OR (discovery_ingress_rate_windows.window_seconds = EXCLUDED.window_seconds
				AND EXCLUDED.window_started_at >= discovery_ingress_rate_windows.window_started_at
				AND discovery_ingress_rate_windows.request_count < $6)
		RETURNING request_count`, identity.OrganizationID, identity.IntegrationID, windowStart,
			windowSeconds, now, limit).Scan(&count)
		if errors.Is(err, sql.ErrNoRows) {
			var currentStart time.Time
			var currentWindowSeconds int64
			if queryErr := tx.QueryRowContext(ctx, `SELECT window_started_at,window_seconds FROM discovery_ingress_rate_windows
				WHERE organization_id=$1 AND integration_id=$2`, identity.OrganizationID, identity.IntegrationID).Scan(&currentStart, &currentWindowSeconds); queryErr != nil {
				return fmt.Errorf("distributed discovery admission: inspect closed window: %w", queryErr)
			}
			if currentStart.After(windowStart) || currentWindowSeconds != windowSeconds {
				return errors.New("distributed discovery admission: clock or configuration changed inside active window")
			}
			return nil
		}
		if err != nil {
			return fmt.Errorf("distributed discovery admission: %w", err)
		}
		admitted = count <= limit
		return nil
	})
	if err != nil {
		return discovery.RateDecision{}, discovery.ErrRateAuthorityUnavailable
	}
	if admitted {
		return discovery.RateDecision{Allowed: true}, nil
	}
	retry := windowStart.Add(window).Sub(now)
	if retry < time.Second {
		retry = time.Second
	}
	return discovery.RateDecision{RetryAfter: retry}, nil
}
