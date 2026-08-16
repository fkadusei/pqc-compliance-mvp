package discovery

import (
	"testing"
	"time"
)

func TestCollectorOperationalContractsRejectOpenVocabulary(t *testing.T) {
	now := time.Date(2026, 8, 16, 12, 0, 0, 0, time.UTC)
	telemetry := CollectorTelemetry{SchemaVersion: CollectorOperationsSchemaVersion,
		WindowStart: now.Add(-CollectorTelemetryWindow), WindowEnd: now, FailureCodeCounts: map[string]int64{"PROVIDER_UNAVAILABLE": 1}}
	if err := ValidateCollectorTelemetry(telemetry); err != nil {
		t.Fatal(err)
	}
	telemetry.FailureCodeCounts["raw provider timeout: token=secret"] = 1
	if ValidateCollectorTelemetry(telemetry) == nil {
		t.Fatal("open failure vocabulary accepted")
	}
	valid := CollectorRecoveryRequest{SchemaVersion: CollectorOperationsSchemaVersion, RequestID: "recovery-001",
		ReasonCode: CollectorRecoveryTransient}
	if err := ValidateCollectorRecoveryRequest(valid); err != nil {
		t.Fatal(err)
	}
	for _, invalid := range []CollectorRecoveryRequest{
		{SchemaVersion: CollectorOperationsSchemaVersion, RequestID: "recovery-001", ReasonCode: "PLEASE RETRY repo=secret"},
		{SchemaVersion: "0.9.0", RequestID: "recovery-001", ReasonCode: CollectorRecoveryTransient},
		{SchemaVersion: CollectorOperationsSchemaVersion, RequestID: "../recovery", ReasonCode: CollectorRecoveryTransient},
	} {
		if ValidateCollectorRecoveryRequest(invalid) == nil {
			t.Fatalf("invalid recovery accepted: %+v", invalid)
		}
	}
}
