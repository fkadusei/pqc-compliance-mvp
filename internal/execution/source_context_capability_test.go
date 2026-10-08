package execution

import (
	"encoding/json"
	"testing"
	"time"
)

func sourceContextJob() ScanJob {
	job := validJob()
	job.SchemaVersion = SourceContextJobSchemaVersion
	job.SourceContextCapability = &SourceContextCapability{
		ReportSchemaVersion: "1.7.0", SourceContextSchemaVersion: "1.0.0",
		ResultSchemaVersion: PolicyResultSchemaVersion,
	}
	return job
}

func TestSourceContextJobIsStrictAndNonIssuing(t *testing.T) {
	job := sourceContextJob()
	if err := ValidateJob(job); err != nil {
		t.Fatalf("dormant governed job contract rejected: %v", err)
	}
	body, err := json.Marshal(job)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseJob(body)
	if err != nil || parsed.SourceContextCapability == nil || *parsed.SourceContextCapability != *job.SourceContextCapability {
		t.Fatalf("dormant job did not round-trip: %+v %v", parsed, err)
	}
	for name, mutate := range map[string]func(*ScanJob){
		"missing capability": func(j *ScanJob) { j.SourceContextCapability = nil },
		"wrong report":       func(j *ScanJob) { j.SourceContextCapability.ReportSchemaVersion = "1.5.0" },
		"wrong context":      func(j *ScanJob) { j.SourceContextCapability.SourceContextSchemaVersion = "2.0.0" },
		"wrong result":       func(j *ScanJob) { j.SourceContextCapability.ResultSchemaVersion = ResultSchemaVersion },
		"TLS target": func(j *ScanJob) {
			j.Asset.Type, j.Target = "tls-endpoint", Target{Kind: "tls-endpoint", TLS: &TLSTarget{Endpoint: "example.com:443", ServerName: "example.com", AllowHosts: []string{"example.com"}, TimeoutSeconds: 3}}
		},
		"legacy 1.0": func(j *ScanJob) { j.SchemaVersion = JobSchemaVersion },
		"legacy 1.1": func(j *ScanJob) { j.SchemaVersion = PolicyJobSchemaVersion },
		"npm 1.2":    func(j *ScanJob) { j.SchemaVersion = NPMJobSchemaVersion },
	} {
		t.Run(name, func(t *testing.T) {
			changed := sourceContextJob()
			mutate(&changed)
			if ValidateJob(changed) == nil {
				t.Fatal("ambiguous or wrong-schema job was accepted")
			}
		})
	}
	var raw map[string]any
	if err := json.Unmarshal(body, &raw); err != nil {
		t.Fatal(err)
	}
	capability := raw["source_context_capability"].(map[string]any)
	capability["unreviewed_authority"] = "SELECTED_PRODUCTION_BUILD"
	forged, err := json.Marshal(raw)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := ParseJob(forged); err == nil {
		t.Fatal("unknown authority in source-context capability was admitted")
	}
	if err := ValidateResultForJob(job, validResult()); err == nil {
		t.Fatal("dormant job accepted a legacy result")
	}
}

func TestSourceContextLeaseRequiresExactBoundCapability(t *testing.T) {
	job := sourceContextJob()
	lease := ResultLease{ID: "lease-001", Attempt: 1, JobID: job.JobID,
		OrganizationID: job.OrganizationID, RunnerID: "runner-001",
		SignatureProfile: HybridSignatureProfile, Signers: HybridSignatureKeyRefs("ml-001", "ed-001"),
		SourceContextCapability: job.SourceContextCapability,
		AcquiredAt:              job.RequestedAt.Add(time.Minute), ExpiresAt: job.RequestedAt.Add(5 * time.Minute), Active: true}
	if err := ValidateSourceContextLeaseCapability(job, lease); err != nil {
		t.Fatalf("exact dormant job/lease contract rejected: %v", err)
	}
	for name, mutate := range map[string]func(*ResultLease){
		"missing capability": func(l *ResultLease) { l.SourceContextCapability = nil },
		"substituted capability": func(l *ResultLease) {
			wrong := *l.SourceContextCapability
			wrong.ReportSchemaVersion = "1.5.0"
			l.SourceContextCapability = &wrong
		},
		"other job":               func(l *ResultLease) { l.JobID = "job-other" },
		"other tenant":            func(l *ResultLease) { l.OrganizationID = "organization-other" },
		"invalid runner":          func(l *ResultLease) { l.RunnerID = "../other" },
		"inactive":                func(l *ResultLease) { l.Active = false },
		"wrong signature profile": func(l *ResultLease) { l.SignatureProfile = LegacySignatureProfile },
		"wrong signer":            func(l *ResultLease) { l.Signers[0].Algorithm = SignatureEd25519 },
		"after deadline":          func(l *ResultLease) { l.ExpiresAt = job.Deadline.Add(time.Second) },
		"before request":          func(l *ResultLease) { l.AcquiredAt = job.RequestedAt.Add(-time.Second) },
	} {
		t.Run(name, func(t *testing.T) {
			changed := lease
			mutate(&changed)
			if ValidateSourceContextLeaseCapability(job, changed) == nil {
				t.Fatal("substituted or inactive lease capability was accepted")
			}
		})
	}
}

func TestCurrentResultAcceptanceRejectsSourceContextLeaseSubstitution(t *testing.T) {
	capability := &SourceContextCapability{ReportSchemaVersion: "1.7.0",
		SourceContextSchemaVersion: "1.0.0", ResultSchemaVersion: PolicyResultSchemaVersion}
	legacy, _, _ := validAcceptanceFixture(t)
	legacy.Lease.SourceContextCapability = capability
	if err := validateAcceptanceInput(legacy); err == nil {
		t.Fatal("legacy acceptance admitted report-1.7 lease capability")
	}
	hybrid, _, _, _ := validHybridAcceptanceFixture(t)
	hybrid.Lease.SourceContextCapability = capability
	if err := validateHybridAcceptanceInput(hybrid); err == nil {
		t.Fatal("hybrid acceptance admitted report-1.7 lease capability")
	}
}
