// Package administration defines secret-free, role-scoped administration
// projections. It contains no provider credentials or configuration bodies.
package administration

import (
	"errors"
	"regexp"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/platformhealth"
)

const StatusSchemaVersion = "1.2.0"

const MaximumStatusRecords = 16

type Scope string

const (
	ScopeOrganization Scope = "ORGANIZATION_ADMINISTRATION"
	ScopePlatform     Scope = "PLATFORM_OPERATIONS"
)

type Area string

const (
	AreaAuditDelivery     Area = "AUDIT_DELIVERY"
	AreaCollectors        Area = "COLLECTORS"
	AreaControlPlane      Area = "CONTROL_PLANE"
	AreaDiagnosticLogging Area = "DIAGNOSTIC_LOGGING"
	AreaIdentityProvider  Area = "IDENTITY_PROVIDER"
	AreaIntegrations      Area = "INTEGRATIONS"
	AreaNotifications     Area = "NOTIFICATIONS"
	AreaPolicies          Area = "POLICIES"
	AreaPostgreSQL        Area = "POSTGRESQL"
	AreaSchedules         Area = "SCHEDULES"
	AreaSecurityAudit     Area = "SECURITY_AUDIT"
	AreaWebBFF            Area = "WEB_BFF"
	AreaWorkers           Area = "WORKERS"
)

type ConfigurationState string

const (
	ConfigurationConfigured    ConfigurationState = "CONFIGURED"
	ConfigurationNotConfigured ConfigurationState = "NOT_CONFIGURED"
	ConfigurationUnknown       ConfigurationState = "UNKNOWN"
)

type HealthState string

const (
	HealthHealthy       HealthState = "HEALTHY"
	HealthDegraded      HealthState = "DEGRADED"
	HealthUnavailable   HealthState = "UNAVAILABLE"
	HealthUnknown       HealthState = "UNKNOWN"
	HealthNotApplicable HealthState = "NOT_APPLICABLE"
)

type ReasonCode string

const (
	ReasonCapabilityNotBuilt            ReasonCode = "CAPABILITY_NOT_BUILT"
	ReasonConfigurationPresentCheckOpen ReasonCode = "CONFIGURATION_PRESENT_LIVE_CHECK_PENDING"
	ReasonGovernedStateNotConnected     ReasonCode = "GOVERNED_STATE_NOT_CONNECTED"
	ReasonLiveCheckHealthy              ReasonCode = "LIVE_CHECK_HEALTHY"
	ReasonLiveCheckDegraded             ReasonCode = "LIVE_CHECK_DEGRADED"
	ReasonLiveCheckUnavailable          ReasonCode = "LIVE_CHECK_UNAVAILABLE"
	ReasonGovernedConfigurationPresent  ReasonCode = "GOVERNED_CONFIGURATION_PRESENT"
	ReasonNoGovernedConfiguration       ReasonCode = "NO_GOVERNED_CONFIGURATION"
	ReasonDependencyCheckBlocked        ReasonCode = "DEPENDENCY_CHECK_BLOCKED"
	ReasonAuthenticatedHeartbeatFresh   ReasonCode = "AUTHENTICATED_HEARTBEAT_FRESH"
	ReasonAuthenticatedHeartbeatStale   ReasonCode = "AUTHENTICATED_HEARTBEAT_STALE"
	ReasonAuthenticatedHeartbeatMissing ReasonCode = "AUTHENTICATED_HEARTBEAT_NOT_OBSERVED"
)

type OrganizationStatusFacts struct {
	IntegrationsConfigured bool
	SchedulesConfigured    bool
	PoliciesConfigured     bool
	AuditAvailable         bool
}

type StatusRecord struct {
	Area                 Area               `json:"area"`
	ConfigurationState   ConfigurationState `json:"configuration_state"`
	HealthState          HealthState        `json:"health_state"`
	ReasonCode           ReasonCode         `json:"reason_code"`
	ConfigurationVersion string             `json:"configuration_version,omitempty"`
	ObservedAt           time.Time          `json:"observed_at"`
}

type StatusSnapshot struct {
	SchemaVersion  string         `json:"schema_version"`
	Scope          Scope          `json:"scope"`
	OrganizationID string         `json:"organization_id,omitempty"`
	GeneratedAt    time.Time      `json:"generated_at"`
	Records        []StatusRecord `json:"records"`
}

var identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)
var versionPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,63}$`)

var organizationAreas = map[Area]struct{}{
	AreaDiagnosticLogging: {}, AreaIdentityProvider: {}, AreaIntegrations: {}, AreaNotifications: {}, AreaPolicies: {}, AreaSchedules: {}, AreaSecurityAudit: {},
}

var platformAreas = map[Area]struct{}{
	AreaAuditDelivery: {}, AreaCollectors: {}, AreaControlPlane: {}, AreaDiagnosticLogging: {}, AreaPostgreSQL: {}, AreaWebBFF: {}, AreaWorkers: {},
}

func ValidateStatusSnapshot(snapshot StatusSnapshot) error {
	if snapshot.SchemaVersion != StatusSchemaVersion || !canonicalTime(snapshot.GeneratedAt) || len(snapshot.Records) < 1 || len(snapshot.Records) > MaximumStatusRecords {
		return errors.New("administration: invalid status snapshot")
	}
	areas := organizationAreas
	if snapshot.Scope == ScopeOrganization {
		if !identifierPattern.MatchString(snapshot.OrganizationID) {
			return errors.New("administration: invalid organization scope")
		}
	} else if snapshot.Scope == ScopePlatform {
		if snapshot.OrganizationID != "" {
			return errors.New("administration: platform scope contains organization")
		}
		areas = platformAreas
	} else {
		return errors.New("administration: invalid scope")
	}
	if len(snapshot.Records) != len(areas) || !sort.SliceIsSorted(snapshot.Records, func(i, j int) bool { return snapshot.Records[i].Area < snapshot.Records[j].Area }) {
		return errors.New("administration: incomplete or unordered status")
	}
	seen := map[Area]struct{}{}
	for _, record := range snapshot.Records {
		if _, allowed := areas[record.Area]; !allowed {
			return errors.New("administration: status area is outside scope")
		}
		if _, exists := seen[record.Area]; exists {
			return errors.New("administration: duplicate status area")
		}
		seen[record.Area] = struct{}{}
		if validateStatusRecord(record, snapshot.GeneratedAt) != nil {
			return errors.New("administration: invalid status record")
		}
	}
	return nil
}

func validateStatusRecord(record StatusRecord, generatedAt time.Time) error {
	if !canonicalTime(record.ObservedAt) || record.ObservedAt.After(generatedAt) ||
		(record.ConfigurationVersion != "" && !versionPattern.MatchString(record.ConfigurationVersion)) {
		return errors.New("administration: invalid status time or version")
	}
	switch record.ConfigurationState {
	case ConfigurationConfigured, ConfigurationNotConfigured, ConfigurationUnknown:
	default:
		return errors.New("administration: invalid configuration state")
	}
	switch record.HealthState {
	case HealthHealthy, HealthDegraded, HealthUnavailable, HealthUnknown, HealthNotApplicable:
	default:
		return errors.New("administration: invalid health state")
	}
	switch record.ReasonCode {
	case ReasonCapabilityNotBuilt:
		if record.ConfigurationState != ConfigurationNotConfigured || record.HealthState != HealthNotApplicable || record.ConfigurationVersion != "" {
			return errors.New("administration: invalid unbuilt status")
		}
	case ReasonConfigurationPresentCheckOpen:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthUnknown {
			return errors.New("administration: invalid pending health status")
		}
	case ReasonGovernedStateNotConnected:
		if record.ConfigurationState != ConfigurationUnknown || record.HealthState != HealthUnknown || record.ConfigurationVersion != "" {
			return errors.New("administration: invalid disconnected status")
		}
	case ReasonLiveCheckHealthy:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthHealthy {
			return errors.New("administration: invalid healthy status")
		}
	case ReasonLiveCheckDegraded:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthDegraded {
			return errors.New("administration: invalid degraded status")
		}
	case ReasonLiveCheckUnavailable:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthUnavailable {
			return errors.New("administration: invalid unavailable status")
		}
	case ReasonGovernedConfigurationPresent:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthUnknown || record.ConfigurationVersion != "" {
			return errors.New("administration: invalid governed configuration status")
		}
	case ReasonNoGovernedConfiguration:
		if record.ConfigurationState != ConfigurationNotConfigured || record.HealthState != HealthNotApplicable || record.ConfigurationVersion != "" {
			return errors.New("administration: invalid missing governed configuration status")
		}
	case ReasonDependencyCheckBlocked:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthUnknown {
			return errors.New("administration: invalid blocked dependency status")
		}
	case ReasonAuthenticatedHeartbeatFresh:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthHealthy || record.ConfigurationVersion != platformhealth.SchemaVersion {
			return errors.New("administration: invalid fresh heartbeat status")
		}
	case ReasonAuthenticatedHeartbeatStale:
		if record.ConfigurationState != ConfigurationConfigured || record.HealthState != HealthUnavailable || record.ConfigurationVersion != platformhealth.SchemaVersion {
			return errors.New("administration: invalid stale heartbeat status")
		}
	case ReasonAuthenticatedHeartbeatMissing:
		if record.ConfigurationState != ConfigurationUnknown || record.HealthState != HealthUnknown || record.ConfigurationVersion != platformhealth.SchemaVersion {
			return errors.New("administration: invalid missing heartbeat status")
		}
	default:
		return errors.New("administration: invalid reason code")
	}
	return nil
}

type PlatformStatusFacts struct {
	ControlPlane       HealthState
	PostgreSQL         HealthState
	FreshnessAvailable bool
	Worker             platformhealth.Aggregate
	Collector          platformhealth.Aggregate
	ProductVersion     string
}

func BuildPlatformStatusSnapshot(generatedAt time.Time, facts PlatformStatusFacts) (StatusSnapshot, error) {
	dependency := func(area Area, state HealthState) StatusRecord {
		reason := ReasonDependencyCheckBlocked
		if state == HealthHealthy {
			reason = ReasonLiveCheckHealthy
		} else if state == HealthUnavailable {
			reason = ReasonLiveCheckUnavailable
		}
		return StatusRecord{Area: area, ConfigurationState: ConfigurationConfigured, HealthState: state, ReasonCode: reason, ObservedAt: generatedAt}
	}
	workload := func(area Area, aggregate platformhealth.Aggregate) StatusRecord {
		if !facts.FreshnessAvailable {
			return StatusRecord{Area: area, ConfigurationState: ConfigurationConfigured, HealthState: HealthUnknown,
				ReasonCode: ReasonDependencyCheckBlocked, ConfigurationVersion: platformhealth.SchemaVersion, ObservedAt: generatedAt}
		}
		record := StatusRecord{Area: area, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown,
			ReasonCode: ReasonAuthenticatedHeartbeatMissing, ConfigurationVersion: platformhealth.SchemaVersion, ObservedAt: generatedAt}
		switch aggregate.State {
		case platformhealth.StateFresh:
			record.ConfigurationState, record.HealthState, record.ReasonCode = ConfigurationConfigured, HealthHealthy, ReasonAuthenticatedHeartbeatFresh
			record.ObservedAt = aggregate.ObservedAt
		case platformhealth.StateStale:
			record.ConfigurationState, record.HealthState, record.ReasonCode = ConfigurationConfigured, HealthUnavailable, ReasonAuthenticatedHeartbeatStale
			record.ObservedAt = aggregate.ObservedAt
		}
		return record
	}
	if !canonicalTime(generatedAt) || (facts.ControlPlane != HealthHealthy && facts.ControlPlane != HealthUnavailable) ||
		(facts.PostgreSQL != HealthHealthy && facts.PostgreSQL != HealthUnavailable && facts.PostgreSQL != HealthUnknown) ||
		!versionPattern.MatchString(facts.ProductVersion) {
		return StatusSnapshot{}, errors.New("administration: invalid platform status facts")
	}
	if facts.FreshnessAvailable {
		freshness := platformhealth.Snapshot{SchemaVersion: platformhealth.SchemaVersion, GeneratedAt: generatedAt, Worker: facts.Worker, Collector: facts.Collector}
		if platformhealth.ValidateSnapshot(freshness) != nil {
			return StatusSnapshot{}, errors.New("administration: invalid platform workload freshness")
		}
	} else if facts.Worker != (platformhealth.Aggregate{}) || facts.Collector != (platformhealth.Aggregate{}) {
		return StatusSnapshot{}, errors.New("administration: unavailable freshness contains aggregate state")
	}
	records := []StatusRecord{
		{Area: AreaAuditDelivery, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: generatedAt},
		workload(AreaCollectors, facts.Collector),
		dependency(AreaControlPlane, facts.ControlPlane),
		{Area: AreaDiagnosticLogging, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: generatedAt},
		dependency(AreaPostgreSQL, facts.PostgreSQL),
		{Area: AreaWebBFF, ConfigurationState: ConfigurationConfigured, HealthState: HealthHealthy, ReasonCode: ReasonLiveCheckHealthy,
			ConfigurationVersion: facts.ProductVersion, ObservedAt: generatedAt},
		workload(AreaWorkers, facts.Worker),
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Area < records[j].Area })
	snapshot := StatusSnapshot{SchemaVersion: StatusSchemaVersion, Scope: ScopePlatform, GeneratedAt: generatedAt, Records: records}
	if err := ValidateStatusSnapshot(snapshot); err != nil {
		return StatusSnapshot{}, err
	}
	return snapshot, nil
}

func BuildOrganizationStatusSnapshot(organizationID string, generatedAt time.Time, facts OrganizationStatusFacts) (StatusSnapshot, error) {
	configured := func(area Area, present bool) StatusRecord {
		record := StatusRecord{Area: area, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable,
			ReasonCode: ReasonNoGovernedConfiguration, ObservedAt: generatedAt}
		if present {
			record.ConfigurationState = ConfigurationConfigured
			record.HealthState = HealthUnknown
			record.ReasonCode = ReasonGovernedConfigurationPresent
		}
		return record
	}
	records := []StatusRecord{
		{Area: AreaDiagnosticLogging, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: generatedAt},
		{Area: AreaIdentityProvider, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown, ReasonCode: ReasonGovernedStateNotConnected, ObservedAt: generatedAt},
		configured(AreaIntegrations, facts.IntegrationsConfigured),
		{Area: AreaNotifications, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: generatedAt},
		configured(AreaPolicies, facts.PoliciesConfigured),
		configured(AreaSchedules, facts.SchedulesConfigured),
		{Area: AreaSecurityAudit, ConfigurationState: ConfigurationConfigured, HealthState: HealthHealthy, ReasonCode: ReasonLiveCheckHealthy,
			ConfigurationVersion: StatusSchemaVersion, ObservedAt: generatedAt},
	}
	if !facts.AuditAvailable {
		return StatusSnapshot{}, errors.New("administration: audit persistence is unavailable")
	}
	sort.Slice(records, func(i, j int) bool { return records[i].Area < records[j].Area })
	snapshot := StatusSnapshot{SchemaVersion: StatusSchemaVersion, Scope: ScopeOrganization, OrganizationID: organizationID,
		GeneratedAt: generatedAt, Records: records}
	if err := ValidateStatusSnapshot(snapshot); err != nil {
		return StatusSnapshot{}, err
	}
	return snapshot, nil
}

func (snapshot StatusSnapshot) DefensiveCopy() StatusSnapshot {
	snapshot.Records = append([]StatusRecord(nil), snapshot.Records...)
	return snapshot
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond()%1000 == 0
}
