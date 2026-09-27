package worker

import (
	"context"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policy"
	"github.com/example/pqcscan/internal/policyprofile"
)

func TestRunnerSignsLeaseSelectedPolicyDecision(t *testing.T) {
	state := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	job := state.job
	job.SchemaVersion = execution.PolicyJobSchemaVersion
	rules, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	rulesDigest, err := cryptodb.EmbeddedDigestWithAlgorithm(contentdigest.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	job.Ruleset.Version, job.Ruleset.Digest = rules.Version, rulesDigest
	p := policyprofile.Profile{SchemaVersion: policyprofile.SchemaVersion, ID: "org.rsa", Version: "1", Name: "RSA minimum", Description: "Synthetic hosted worker policy", Issuer: policyprofile.Issuer{ID: job.OrganizationID, Name: "Organization", Type: policyprofile.AuthorityOrganization}, Mode: policyprofile.ModeEnforced, EffectiveAt: job.RequestedAt.Add(-time.Hour), Source: policyprofile.Source{Title: "Synthetic policy", URI: "urn:example:policy:rsa", PublishedAt: job.RequestedAt.Add(-2 * time.Hour)}, Compatibility: policyprofile.Compatibility{EngineVersions: []string{state.scanEngine.report.ToolVersion}, JobSchemaVersions: []string{job.SchemaVersion}, ReportSchemaVersions: []string{"1.5.0"}, RulesetDigests: []string{rulesDigest}}, Rules: []policyprofile.Rule{{ID: "rsa-minimum", Title: "RSA key-size minimum", Reference: "EXAMPLE-RSA", Selector: policyprofile.Selector{CryptoRules: []string{"rsa"}}, Requirement: policyprofile.Requirement{Kind: policyprofile.RequirementMinimumKeyBits, Minimum: 3072}, Violation: model.ComplianceDisallowed}}}
	registry, err := policyprofile.Digest(p)
	if err != nil {
		t.Fatal(err)
	}
	jobDigest, err := policyprofile.DigestWithAlgorithm(p, policyprofile.DigestSHA256)
	if err != nil {
		t.Fatal(err)
	}
	job.Policy = execution.PolicyRef{Name: p.ID, Version: p.Version, Digest: jobDigest}
	state.control.grant.Job = job
	state.job = job
	lease := state.control.grant.Lease
	state.control.policy = execution.LeasedPolicy{SchemaVersion: "1.0.0", RegistryDigest: registry, OrganizationID: job.OrganizationID, RunnerID: lease.RunnerID, JobID: job.JobID, LeaseID: lease.ID, LeaseAttempt: lease.Attempt, Policy: job.Policy, Profile: p, ResolvedAt: lease.AcquiredAt, ExpiresAt: lease.ExpiresAt}
	r := state.scanEngine.report
	r.SchemaVersion = "1.5.0"
	r.Findings[0].Parameters = &model.CryptographicParameters{KeySizeBits: 2048}
	r.Findings = policy.Annotate(r.Findings)
	r.Status = model.Red
	r.Summary = map[model.Status]int{model.Red: 1, model.Yellow: 0, model.Green: 0, model.Gray: 0}
	a := policy.Overall(r.Findings, r.Coverage, 0)
	r.Assessment = &a
	state.scanEngine.report = r
	result, err := state.runner.RunOnce(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if result.Status != execution.AcceptanceNew || state.control.policyReads != 1 || state.control.submitCalls != 1 || len(state.control.submissions) != 1 {
		t.Fatal("policy-bound result was not submitted exactly once")
	}
	submission := state.control.submissions[0]
	if submission.Envelope.SchemaVersion != execution.PolicyResultSchemaVersion || submission.Envelope.PolicyDecision == nil || submission.Envelope.PolicyDecision.Outcome != "FAIL" || submission.Envelope.Report.Assessment.Status != model.Red {
		t.Fatal("signed result did not retain separate policy and built-in decisions")
	}
	if err := execution.ValidateResultForJob(job, submission.Envelope); err != nil {
		t.Fatal(err)
	}
}

func TestRunnerDoesNotAcquireWhenSelectedPolicyIsUnavailable(t *testing.T) {
	state := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	state.control.grant.Job.SchemaVersion = execution.PolicyJobSchemaVersion
	rules, err := cryptodb.Load()
	if err != nil {
		t.Fatal(err)
	}
	digest, err := cryptodb.EmbeddedDigestWithAlgorithm(contentdigest.SHA256)
	if err != nil {
		t.Fatal(err)
	}
	state.control.grant.Job.Ruleset.Version, state.control.grant.Job.Ruleset.Digest = rules.Version, digest
	state.control.policyErr = execution.ErrPolicyRead
	_, _ = state.runner.RunOnce(context.Background())
	if state.control.policyReads != 1 || state.acquirer.calls != 0 || state.scanEngine.calls != 0 || state.outbox.puts != 0 || state.control.submitCalls != 0 {
		t.Fatal("target was accessed or result submitted without policy authority")
	}
}

func TestRunnerRejectsChangedRulesBeforePolicyReadOrTargetAccess(t *testing.T) {
	state := workerFixture(t, execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly})
	state.control.grant.Job.SchemaVersion = execution.PolicyJobSchemaVersion
	_, _ = state.runner.RunOnce(context.Background())
	if state.control.policyReads != 0 || state.acquirer.calls != 0 || state.scanEngine.calls != 0 || state.outbox.puts != 0 {
		t.Fatal("changed job rules were allowed to reach policy or target access")
	}
}
