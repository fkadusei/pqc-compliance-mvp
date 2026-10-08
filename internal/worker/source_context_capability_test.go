package worker

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/execution"
)

func TestWorkerRejectsDormantSourceContextGrantBeforeAcquisition(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	capability := &execution.SourceContextCapability{ReportSchemaVersion: "1.7.0",
		SourceContextSchemaVersion: "1.0.0", ResultSchemaVersion: execution.PolicyResultSchemaVersion}
	fixture.control.grant.Job.SchemaVersion = execution.SourceContextJobSchemaVersion
	fixture.control.grant.Job.SourceContextCapability = capability
	fixture.control.grant.Lease.SourceContextCapability = capability
	_, err := fixture.runner.RunOnce(t.Context())
	if err == nil || !strings.Contains(err.Error(), "report 1.7 issuance is disabled") {
		t.Fatalf("dormant job was not explicitly denied: %v", err)
	}
	if fixture.control.leaseCalls != 1 || fixture.acquirer.calls != 0 || fixture.scanEngine.calls != 0 || fixture.outbox.puts != 0 || fixture.control.submitCalls != 0 {
		t.Fatal("dormant source-context grant reached acquisition, scanning, signing, or upload")
	}
}

func TestWorkerRejectsSourceContextCapabilityOnLegacyGrant(t *testing.T) {
	fixture := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	fixture.control.grant.Lease.SourceContextCapability = &execution.SourceContextCapability{
		ReportSchemaVersion: "1.7.0", SourceContextSchemaVersion: "1.0.0",
		ResultSchemaVersion: execution.PolicyResultSchemaVersion}
	_, err := fixture.runner.RunOnce(t.Context())
	if err == nil || !strings.Contains(err.Error(), "legacy job cannot carry source-context") {
		t.Fatalf("legacy job accepted a substituted capability: %v", err)
	}
	if fixture.acquirer.calls != 0 || fixture.scanEngine.calls != 0 || fixture.outbox.puts != 0 {
		t.Fatal("substituted legacy lease reached acquisition or result publication")
	}
}
