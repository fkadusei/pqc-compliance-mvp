package administration

import (
	"testing"
	"time"

	"github.com/example/pqcscan/internal/platformhealth"
)

func TestStatusSnapshotValidationClosesScopeStateAndFreeFormFields(t *testing.T) {
	now := time.Date(2026, 8, 29, 17, 0, 0, 0, time.UTC)
	valid := StatusSnapshot{SchemaVersion: StatusSchemaVersion, Scope: ScopeOrganization, OrganizationID: "org-001", GeneratedAt: now,
		Records: organizationRecords(now)}
	if err := ValidateStatusSnapshot(valid); err != nil {
		t.Fatal(err)
	}
	mutations := map[string]func(*StatusSnapshot){
		"schema":       func(value *StatusSnapshot) { value.SchemaVersion = "2.0.0" },
		"organization": func(value *StatusSnapshot) { value.OrganizationID = "bad organization" },
		"scope":        func(value *StatusSnapshot) { value.Scope = "TENANT_FROM_BROWSER" },
		"missing":      func(value *StatusSnapshot) { value.Records = value.Records[:len(value.Records)-1] },
		"duplicate":    func(value *StatusSnapshot) { value.Records[1].Area = value.Records[0].Area },
		"cross scope":  func(value *StatusSnapshot) { value.Records[0].Area = AreaPostgreSQL },
		"free reason":  func(value *StatusSnapshot) { value.Records[0].ReasonCode = "password=secret-canary" },
		"free version": func(value *StatusSnapshot) { value.Records[0].ConfigurationVersion = "v1\nsecret" },
		"future":       func(value *StatusSnapshot) { value.Records[0].ObservedAt = now.Add(time.Second) },
		"contradictory": func(value *StatusSnapshot) {
			value.Records[0].ConfigurationState = ConfigurationNotConfigured
			value.Records[0].HealthState = HealthHealthy
			value.Records[0].ReasonCode = ReasonLiveCheckHealthy
		},
	}
	for name, mutate := range mutations {
		t.Run(name, func(t *testing.T) {
			candidate := valid.DefensiveCopy()
			mutate(&candidate)
			if ValidateStatusSnapshot(candidate) == nil {
				t.Fatal("invalid snapshot accepted")
			}
		})
	}
}

func TestPlatformSnapshotRejectsOrganizationAndAcceptsCompleteClosedAreas(t *testing.T) {
	now := time.Date(2026, 8, 29, 17, 0, 0, 0, time.UTC)
	snapshot := StatusSnapshot{SchemaVersion: StatusSchemaVersion, Scope: ScopePlatform, GeneratedAt: now, Records: platformRecords(now)}
	if err := ValidateStatusSnapshot(snapshot); err != nil {
		t.Fatal(err)
	}
	snapshot.OrganizationID = "org-001"
	if ValidateStatusSnapshot(snapshot) == nil {
		t.Fatal("platform snapshot accepted organization context")
	}
}

func TestBuildOrganizationStatusSnapshotPreservesAuthoritativeAbsenceWithoutClaimingHealth(t *testing.T) {
	now := time.Date(2026, 8, 29, 19, 0, 0, 0, time.UTC)
	snapshot, err := BuildOrganizationStatusSnapshot("org-001", now, OrganizationStatusFacts{
		IntegrationsConfigured: true, PoliciesConfigured: true, AuditAvailable: true,
	})
	if err != nil || ValidateStatusSnapshot(snapshot) != nil {
		t.Fatalf("snapshot=%+v error=%v", snapshot, err)
	}
	states := map[Area]StatusRecord{}
	for _, record := range snapshot.Records {
		states[record.Area] = record
	}
	if states[AreaIntegrations].ReasonCode != ReasonGovernedConfigurationPresent || states[AreaIntegrations].HealthState != HealthUnknown ||
		states[AreaSchedules].ReasonCode != ReasonNoGovernedConfiguration || states[AreaSchedules].HealthState != HealthNotApplicable ||
		states[AreaSecurityAudit].HealthState != HealthHealthy {
		t.Fatalf("authoritative states=%+v", states)
	}
	if _, err := BuildOrganizationStatusSnapshot("org-001", now, OrganizationStatusFacts{}); err == nil {
		t.Fatal("unavailable audit persistence accepted")
	}
}

func TestBuildPlatformStatusSnapshotSeparatesHealthyUnavailableAndBlocked(t *testing.T) {
	now := time.Date(2026, 8, 29, 21, 0, 0, 0, time.UTC)
	snapshot, err := BuildPlatformStatusSnapshot(now, PlatformStatusFacts{ControlPlane: HealthHealthy, PostgreSQL: HealthUnavailable, ProductVersion: "0.61.0"})
	if err != nil || ValidateStatusSnapshot(snapshot) != nil || statusByArea(snapshot, AreaControlPlane).ReasonCode != ReasonLiveCheckHealthy ||
		statusByArea(snapshot, AreaPostgreSQL).ReasonCode != ReasonLiveCheckUnavailable || snapshot.OrganizationID != "" {
		t.Fatalf("snapshot=%+v error=%v", snapshot, err)
	}
	blocked, err := BuildPlatformStatusSnapshot(now, PlatformStatusFacts{ControlPlane: HealthUnavailable, PostgreSQL: HealthUnknown, ProductVersion: "0.61.0"})
	if err != nil || statusByArea(blocked, AreaPostgreSQL).ReasonCode != ReasonDependencyCheckBlocked {
		t.Fatalf("blocked=%+v error=%v", blocked, err)
	}
}

func TestBuildPlatformStatusSnapshotMapsOnlyValidatedAggregateFreshness(t *testing.T) {
	now := time.Date(2026, 8, 29, 21, 0, 0, 0, time.UTC)
	snapshot, err := BuildPlatformStatusSnapshot(now, PlatformStatusFacts{ControlPlane: HealthHealthy, PostgreSQL: HealthHealthy,
		FreshnessAvailable: true,
		Worker:             platformhealth.Aggregate{State: platformhealth.StateFresh, ObservedAt: now.Add(-time.Minute)},
		Collector:          platformhealth.Aggregate{State: platformhealth.StateStale, ObservedAt: now.Add(-11 * time.Minute)},
		ProductVersion:     "0.61.0"})
	if err != nil || statusByArea(snapshot, AreaWorkers).ReasonCode != ReasonAuthenticatedHeartbeatFresh ||
		statusByArea(snapshot, AreaWorkers).HealthState != HealthHealthy ||
		statusByArea(snapshot, AreaCollectors).ReasonCode != ReasonAuthenticatedHeartbeatStale ||
		statusByArea(snapshot, AreaCollectors).HealthState != HealthUnavailable {
		t.Fatalf("snapshot=%+v error=%v", snapshot, err)
	}
	unknown, err := BuildPlatformStatusSnapshot(now, PlatformStatusFacts{ControlPlane: HealthHealthy, PostgreSQL: HealthHealthy,
		FreshnessAvailable: true, Worker: platformhealth.Aggregate{State: platformhealth.StateUnknown},
		Collector: platformhealth.Aggregate{State: platformhealth.StateUnknown}, ProductVersion: "0.61.0"})
	if err != nil || statusByArea(unknown, AreaWorkers).ReasonCode != ReasonAuthenticatedHeartbeatMissing {
		t.Fatalf("unknown=%+v error=%v", unknown, err)
	}
}

func statusByArea(snapshot StatusSnapshot, area Area) StatusRecord {
	for _, record := range snapshot.Records {
		if record.Area == area {
			return record
		}
	}
	return StatusRecord{}
}

func organizationRecords(now time.Time) []StatusRecord {
	return []StatusRecord{
		{Area: AreaDiagnosticLogging, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: AreaIdentityProvider, ConfigurationState: ConfigurationConfigured, HealthState: HealthUnknown, ReasonCode: ReasonConfigurationPresentCheckOpen, ConfigurationVersion: "1.1.0", ObservedAt: now},
		{Area: AreaIntegrations, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown, ReasonCode: ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: AreaNotifications, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: AreaPolicies, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown, ReasonCode: ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: AreaSchedules, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown, ReasonCode: ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: AreaSecurityAudit, ConfigurationState: ConfigurationConfigured, HealthState: HealthUnknown, ReasonCode: ReasonConfigurationPresentCheckOpen, ConfigurationVersion: "1.0.0", ObservedAt: now},
	}
}

func platformRecords(now time.Time) []StatusRecord {
	return []StatusRecord{
		{Area: AreaAuditDelivery, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: AreaCollectors, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown, ReasonCode: ReasonGovernedStateNotConnected, ObservedAt: now},
		{Area: AreaControlPlane, ConfigurationState: ConfigurationConfigured, HealthState: HealthUnknown, ReasonCode: ReasonConfigurationPresentCheckOpen, ObservedAt: now},
		{Area: AreaDiagnosticLogging, ConfigurationState: ConfigurationNotConfigured, HealthState: HealthNotApplicable, ReasonCode: ReasonCapabilityNotBuilt, ObservedAt: now},
		{Area: AreaPostgreSQL, ConfigurationState: ConfigurationConfigured, HealthState: HealthUnknown, ReasonCode: ReasonConfigurationPresentCheckOpen, ObservedAt: now},
		{Area: AreaWebBFF, ConfigurationState: ConfigurationConfigured, HealthState: HealthHealthy, ReasonCode: ReasonLiveCheckHealthy, ObservedAt: now},
		{Area: AreaWorkers, ConfigurationState: ConfigurationUnknown, HealthState: HealthUnknown, ReasonCode: ReasonGovernedStateNotConnected, ObservedAt: now},
	}
}
