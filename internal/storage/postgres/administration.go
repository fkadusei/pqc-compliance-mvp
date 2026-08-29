package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/example/pqcscan/internal/administration"
)

func (s *Store) GetOrganizationAdministrationStatus(ctx context.Context, organizationID string, now time.Time) (administration.StatusSnapshot, error) {
	if !organizationIDPattern.MatchString(organizationID) || now.IsZero() || !isUTC(now) {
		return administration.StatusSnapshot{}, invalidInput(errors.New("organization administration status: invalid organization or time"))
	}
	var integrations, schedules, policies, auditAvailable bool
	err := s.withTenantTx(ctx, organizationID, sql.LevelRepeatableRead, func(tx *sql.Tx) error {
		return tx.QueryRowContext(ctx, `SELECT
			EXISTS(SELECT 1 FROM discovery_dispatch_configs current_config
				WHERE current_config.organization_id=$1 AND current_config.enabled
				AND current_config.version=(SELECT max(candidate.version) FROM discovery_dispatch_configs candidate
					WHERE candidate.organization_id=current_config.organization_id AND candidate.asset_id=current_config.asset_id)
				AND COALESCE((SELECT event.state FROM discovery_lifecycle_events event
					WHERE event.organization_id=current_config.organization_id AND event.asset_id=current_config.asset_id
					ORDER BY event.recorded_at DESC,event.effective_at DESC,event.event_digest DESC LIMIT 1),'')<>'RETIRED'),
			EXISTS(SELECT 1 FROM discovery_lifecycle_configs current_schedule
				WHERE current_schedule.organization_id=$1
				AND current_schedule.version=(SELECT max(candidate.version) FROM discovery_lifecycle_configs candidate
					WHERE candidate.organization_id=current_schedule.organization_id AND candidate.asset_id=current_schedule.asset_id)
				AND COALESCE((SELECT event.state FROM discovery_lifecycle_events event
					WHERE event.organization_id=current_schedule.organization_id AND event.asset_id=current_schedule.asset_id
					ORDER BY event.recorded_at DESC,event.effective_at DESC,event.event_digest DESC LIMIT 1),'')<>'RETIRED'),
			EXISTS(SELECT 1 FROM policy_profiles WHERE organization_id=$1 AND state='REGISTERED'),
			(SELECT count(*)>=0 FROM audit_events WHERE organization_id=$1)`, organizationID).
			Scan(&integrations, &schedules, &policies, &auditAvailable)
	})
	if err != nil {
		return administration.StatusSnapshot{}, fmt.Errorf("organization administration status: %w", err)
	}
	snapshot, err := administration.BuildOrganizationStatusSnapshot(organizationID, now.UTC().Truncate(time.Microsecond), administration.OrganizationStatusFacts{
		IntegrationsConfigured: integrations, SchedulesConfigured: schedules, PoliciesConfigured: policies, AuditAvailable: auditAvailable,
	})
	if err != nil {
		return administration.StatusSnapshot{}, errors.New("organization administration status: projection failed validation")
	}
	return snapshot, nil
}
