package execution

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
)

func npmSignedAcceptanceFixture(t *testing.T) (HybridAcceptanceInput, HybridResultSubmission, *mldsa65.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	input, old, ml, ed := policyAcceptanceFixture(t, 2048)
	input.Job.SchemaVersion = NPMJobSchemaVersion
	profile := *input.PolicyProfile
	profile.Compatibility.JobSchemaVersions = []string{NPMJobSchemaVersion}
	profile.Compatibility.ReportSchemaVersions = []string{"1.5.0", "1.6.0"}
	registryDigest, err := policyprofile.Digest(profile)
	if err != nil {
		t.Fatal(err)
	}
	jobDigest, err := policyprofile.DigestWithAlgorithm(profile, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	input.PolicyProfile, input.PolicyRegistryDigest = &profile, registryDigest
	input.Job.Policy.Digest = jobDigest
	input.Compatibility.ReportSchemaVersions = []string{"1.5.0", "1.6.0"}
	envelope := old.Envelope
	envelope.Policy = input.Job.Policy
	envelope.Report.SchemaVersion = "1.6.0"
	envelope.Report.Coverage.ManifestsDiscovered = 2
	envelope.Report.Coverage.ManifestsAnalyzed = 2
	envelope.Report.CBOM = []model.Component{
		{Name: "jose", Type: "crypto-library-dependency", Path: "package.json", Ecosystem: "npm", Version: "6.0.0", DependencyType: "runtime", Algorithms: []string{}},
		{Name: "jose", Type: "crypto-library-lock-entry", Path: "package-lock.json", Ecosystem: "npm", Version: "6.0.0", DependencyType: "lockfile", Algorithms: []string{}},
	}
	envelope.Report.NPMReconciliation = &model.NPMReconciliationEvidence{SchemaVersion: "1.0.0", Mode: "NATIVE_REPOSITORY_ROOT_PAIR", EvidenceTrust: "TARGET_CONTROLLED_RECORDS", ManifestSource: "package.json", LockSource: "package-lock.json", Claims: []model.NPMReconciliationClaim{{Name: "jose", Scope: "runtime", RequestedVersion: "6.0.0", RootRequestedVersion: "6.0.0", TopLevelRecordedVersion: "6.0.0", TopLevelSlot: "node_modules/jose", State: "MATCHED_ROOT_RECORD", Reason: "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH"}}}
	decision, err := policyeval.EvaluateHosted(context.Background(), policyeval.Request{Profile: profile, ExpectedProfileDigest: registryDigest, Report: envelope.Report, At: envelope.Report.GeneratedAt}, input.Job.SchemaVersion, input.Job.Ruleset.Digest, input.Job.Ruleset.Version)
	if err != nil {
		t.Fatal(err)
	}
	envelope.PolicyDecision = &decision
	newSubmission, err := SignHybridResultSubmission(ml, ed, old.LeaseID, old.LeaseAttempt, old.IdempotencyKey, old.Signatures[0].KeyID, old.Signatures[1].KeyID, old.SignedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return input, newSubmission, ml, ed
}

func TestNPMReceiverFirstHybridAcceptanceAndDowngradeClosure(t *testing.T) {
	input, signed, ml, ed := npmSignedAcceptanceFixture(t)
	if signed.Envelope.Report.Status != model.Red || signed.Envelope.PolicyDecision.Outcome != "PASS" || signed.Envelope.Report.NPMReconciliation.Claims[0].State != "MATCHED_ROOT_RECORD" {
		t.Fatal("record match changed or obscured independent posture and policy outcomes")
	}
	wire, err := json.Marshal(signed.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := ParseResult(wire)
	if err != nil || parsed.Report.NPMReconciliation == nil || parsed.Report.SchemaVersion != "1.6.0" {
		t.Fatalf("signed wire result did not preserve npm evidence: %v", err)
	}
	if _, err := AcceptHybridResultSubmission(input, signed); err != nil {
		t.Fatalf("compatible receiver rejected signed evidence: %v", err)
	}
	oldReceiver := input
	oldReceiver.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
	if _, err := AcceptHybridResultSubmission(oldReceiver, signed); err == nil {
		t.Fatal("old receiver accepted new report without negotiation")
	}
	oldJob := input
	oldJob.Job.SchemaVersion = PolicyJobSchemaVersion
	if _, err := AcceptHybridResultSubmission(oldJob, signed); err == nil {
		t.Fatal("old policy job accepted npm report without job capability")
	}
	downgraded := signed.Envelope
	downgraded.Report.SchemaVersion = "1.5.0"
	downgraded.Report.NPMReconciliation = nil
	downgradedSubmission, err := SignHybridResultSubmission(ml, ed, signed.LeaseID, signed.LeaseAttempt, strings.Repeat("d", 32), signed.Signatures[0].KeyID, signed.Signatures[1].KeyID, signed.SignedAt, downgraded)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptHybridResultSubmission(input, downgradedSubmission); err == nil {
		t.Fatal("npm job accepted a signed 1.5 fallback")
	}
	oldProfile := *input.PolicyProfile
	oldProfile.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
	oldProfileDigest, err := policyprofile.Digest(oldProfile)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := policyeval.EvaluateHosted(context.Background(), policyeval.Request{Profile: oldProfile, ExpectedProfileDigest: oldProfileDigest, Report: signed.Envelope.Report, At: signed.Envelope.Report.GeneratedAt}, input.Job.SchemaVersion, input.Job.Ruleset.Digest, input.Job.Ruleset.Version); err == nil {
		t.Fatal("profile not listing report 1.6 evaluated new evidence")
	}
	mutated := deepCopyHybrid(t, signed)
	mutated.Envelope.Report.NPMReconciliation.Claims[0].State = "UNKNOWN"
	mutated.Envelope.Report.NPMReconciliation.Claims[0].Reason = "WORKSPACE_LAYOUT_UNSUPPORTED"
	mutated.Envelope.Report.NPMReconciliation.Claims[0].RootRequestedVersion = ""
	mutated.Envelope.Report.NPMReconciliation.Claims[0].TopLevelRecordedVersion = ""
	mutated.Envelope.Report.NPMReconciliation.Claims[0].TopLevelSlot = ""
	mutated.Envelope.Report.Errors = []model.ScanError{{Scanner: model.NPMReconciliationScanner, Target: model.NPMReconciliationTarget, Message: model.NPMReconciliationUnresolvedMessage}}
	assessment := policy.Overall(mutated.Envelope.Report.Findings, mutated.Envelope.Report.Coverage, len(mutated.Envelope.Report.Errors))
	mutated.Envelope.Report.Assessment = &assessment
	mutated.Envelope.Report.Status = policy.Evaluate(mutated.Envelope.Report.Findings, mutated.Envelope.Report.Coverage, len(mutated.Envelope.Report.Errors))
	mutated.Envelope.Outcome = OutcomePartial
	if _, err := AcceptHybridResultSubmission(input, mutated); err == nil {
		t.Fatal("changed npm evidence retained signature authority")
	}
	resigned, err := SignHybridResultSubmission(ml, ed, signed.LeaseID, signed.LeaseAttempt, strings.Repeat("n", 32), signed.Signatures[0].KeyID, signed.Signatures[1].KeyID, signed.SignedAt, mutated.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptHybridResultSubmission(input, resigned); err == nil {
		t.Fatal("re-signed npm change reused a stale policy decision digest")
	}
	legacy := signed.Envelope
	legacy.SchemaVersion = ResultSchemaVersion
	legacy.PolicyDecision = nil
	if _, err := SignHybridResultSubmission(ml, ed, signed.LeaseID, signed.LeaseAttempt, strings.Repeat("l", 32), signed.Signatures[0].KeyID, signed.Signatures[1].KeyID, signed.SignedAt, legacy); err == nil {
		t.Fatal("legacy result accepted report 1.6 evidence")
	}
}

func TestNPMJobCannotTargetTLS(t *testing.T) {
	input, _, _, _ := npmSignedAcceptanceFixture(t)
	job := input.Job
	job.Asset.Type = "tls-endpoint"
	job.Target = Target{Kind: "tls-endpoint", TLS: &TLSTarget{Endpoint: "example.com:443", ServerName: "example.com", AllowHosts: []string{"example.com"}, TimeoutSeconds: 3}}
	if err := ValidateJob(job); err == nil {
		t.Fatal("npm root-pair job accepted a TLS target")
	}
}
