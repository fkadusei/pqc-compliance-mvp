package execution

import (
	"context"
	"crypto/ed25519"
	"strings"
	"testing"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/policyeval"
	"github.com/example/pqcscan/internal/policyprofile"
	"github.com/example/pqcscan/internal/policyresult"
)

func policyAcceptanceFixture(t *testing.T, minimum int) (HybridAcceptanceInput, HybridResultSubmission, *mldsa65.PrivateKey, ed25519.PrivateKey) {
	t.Helper()
	input, old, ml, ed := validHybridAcceptanceFixture(t)
	job := input.Job
	job.SchemaVersion = PolicyJobSchemaVersion
	p := policyprofile.Profile{SchemaVersion: policyprofile.SchemaVersion, ID: "organization.rsa-minimum", Version: "1", Name: "RSA minimum", Description: "Synthetic policy for exact decision acceptance", Issuer: policyprofile.Issuer{ID: job.OrganizationID, Name: "Synthetic Organization", Type: policyprofile.AuthorityOrganization}, Mode: policyprofile.ModeEnforced, EffectiveAt: job.RequestedAt.Add(-time.Hour), Source: policyprofile.Source{Title: "Synthetic source", URI: "urn:example:policy:rsa", PublishedAt: job.RequestedAt.Add(-2 * time.Hour)}, Compatibility: policyprofile.Compatibility{EngineVersions: []string{old.Envelope.Runner.Version}, JobSchemaVersions: []string{PolicyJobSchemaVersion}, ReportSchemaVersions: []string{"1.5.0"}}, Rules: []policyprofile.Rule{{ID: "rsa-minimum", Title: "RSA key-size minimum", Reference: "EXAMPLE-RSA-1", Selector: policyprofile.Selector{CryptoRules: []string{"rsa"}}, Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: minimum}, Violation: model.ComplianceDisallowed}}}
	registry, err := policyprofile.Digest(p)
	if err != nil {
		t.Fatal(err)
	}
	jobDigest, err := policyprofile.DigestWithAlgorithm(p, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	job.Policy = PolicyRef{Name: p.ID, Version: p.Version, Digest: jobDigest}
	input.Job, input.PolicyProfile, input.PolicyRegistryDigest = job, &p, registry
	input.Compatibility.ResultSchemaVersions = []string{PolicyResultSchemaVersion}
	input.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
	envelope := old.Envelope
	envelope.SchemaVersion, envelope.Policy = PolicyResultSchemaVersion, job.Policy
	envelope.Report.SchemaVersion = "1.5.0"
	envelope.Report.Findings = policy.Annotate([]model.Finding{{ID: "finding-001", RuleID: "rsa", RuleVersion: "1", Scanner: "repository", Category: "asymmetric", Algorithm: "RSA", Use: "signing", QuantumRisk: true, Confidence: "HIGH", Detector: "test", EvidenceKind: "code", Location: model.Location{File: "main.go", Line: 1}, Remediation: "migrate", Parameters: &model.CryptographicParameters{KeySizeBits: 2048}}})
	envelope.Report.Summary = map[model.Status]int{model.Red: 1, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	envelope.Report.Status = model.Red
	assessment := policy.Overall(envelope.Report.Findings, envelope.Report.Coverage, 0)
	envelope.Report.Assessment = &assessment
	decision, err := policyeval.EvaluateHosted(context.Background(), policyeval.Request{Profile: p, ExpectedProfileDigest: registry, Report: envelope.Report, At: envelope.Report.GeneratedAt}, job.SchemaVersion, job.Ruleset.Digest, job.Ruleset.Version)
	if err != nil {
		t.Fatal(err)
	}
	envelope.PolicyDecision = &decision
	submission, err := SignHybridResultSubmission(ml, ed, old.LeaseID, old.LeaseAttempt, old.IdempotencyKey, old.Signatures[0].KeyID, old.Signatures[1].KeyID, old.SignedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	return input, submission, ml, ed
}

func TestPolicyBoundHybridAcceptanceRecomputesExactDecision(t *testing.T) {
	passInput, pass, _, _ := policyAcceptanceFixture(t, 2048)
	if pass.Envelope.PolicyDecision.Outcome != "PASS" || pass.Envelope.Report.Assessment.Status != model.Red {
		t.Fatal("scoped requirement pass incorrectly changed built-in quantum risk")
	}
	if _, err := AcceptHybridResultSubmission(passInput, pass); err != nil {
		t.Fatal(err)
	}
	failInput, fail, ml, ed := policyAcceptanceFixture(t, 3072)
	if fail.Envelope.PolicyDecision.Outcome != "FAIL" {
		t.Fatal("stricter policy did not produce a different decision")
	}
	if _, err := AcceptHybridResultSubmission(failInput, fail); err != nil {
		t.Fatal(err)
	}
	legacyRegistry := failInput
	legacyRegistry.PolicyRegistryDigest = failInput.Job.Policy.Digest
	legacyDecision, err := policyeval.EvaluateHosted(context.Background(), policyeval.Request{Profile: *legacyRegistry.PolicyProfile, ExpectedProfileDigest: legacyRegistry.PolicyRegistryDigest, Report: fail.Envelope.Report, At: fail.Envelope.Report.GeneratedAt}, legacyRegistry.Job.SchemaVersion, legacyRegistry.Job.Ruleset.Digest, legacyRegistry.Job.Ruleset.Version)
	if err != nil {
		t.Fatal("approved legacy registry digest was not verified", err)
	}
	legacyEnvelope := fail.Envelope
	legacyEnvelope.PolicyDecision = &legacyDecision
	legacyDigestSubmission, err := SignHybridResultSubmission(ml, ed, fail.LeaseID, fail.LeaseAttempt, strings.Repeat("h", 32), fail.Signatures[0].KeyID, fail.Signatures[1].KeyID, fail.SignedAt, legacyEnvelope)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptHybridResultSubmission(legacyRegistry, legacyDigestSubmission); err != nil {
		t.Fatal("approved algorithm-labelled legacy registry digest was rejected", err)
	}
	changed := fail.Envelope
	copyResult := *changed.PolicyDecision
	copyResult.Decisions = append([]policyresult.Decision(nil), copyResult.Decisions...)
	copyResult.Decisions[0].Minimum = 2048
	copyResult.Decisions[0].Reason = "MINIMUM_MET"
	copyResult.Decisions[0].Outcome = "PASS"
	copyResult.Summary = map[policyresult.Outcome]int{policyresult.Pass: 1, policyresult.Fail: 0, policyresult.Unknown: 0, policyresult.NotApplicable: 0}
	copyResult.Outcome = policyresult.Pass
	changed.PolicyDecision = &copyResult
	resigned, err := SignHybridResultSubmission(ml, ed, fail.LeaseID, fail.LeaseAttempt, strings.Repeat("z", 32), fail.Signatures[0].KeyID, fail.Signatures[1].KeyID, fail.SignedAt, changed)
	if err != nil {
		t.Fatal("internally coherent but false result could not be signed", err)
	}
	if _, err := AcceptHybridResultSubmission(failInput, resigned); err == nil || !strings.Contains(err.Error(), "policy decision") {
		t.Fatal("validly signed false policy decision was accepted", err)
	}
	missing := fail.Envelope
	missing.SchemaVersion, missing.PolicyDecision = ResultSchemaVersion, nil
	legacy, err := SignHybridResultSubmission(ml, ed, fail.LeaseID, fail.LeaseAttempt, strings.Repeat("y", 32), fail.Signatures[0].KeyID, fail.Signatures[1].KeyID, fail.SignedAt, missing)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := AcceptHybridResultSubmission(failInput, legacy); err == nil {
		t.Fatal("legacy result downgraded a policy-bound job")
	}
	wrongProfile := *failInput.PolicyProfile
	wrongProfile.Issuer.ID = "other-org"
	failInput.PolicyProfile = &wrongProfile
	if _, err := AcceptHybridResultSubmission(failInput, fail); err == nil {
		t.Fatal("substituted tenant policy was accepted")
	}
	if pass.Envelope.PolicyDecision.ProfileDigest == fail.Envelope.PolicyDecision.ProfileDigest {
		t.Fatal("illustrative profiles unexpectedly have the same digest")
	}
}
