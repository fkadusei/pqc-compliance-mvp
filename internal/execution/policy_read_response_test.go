package execution

import (
	"encoding/json"
	"os"
	"reflect"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/policyprofile"
)

func TestDocumentedPolicyReadSchemasMatchTopLevelContracts(t *testing.T) {
	for _, tc := range []struct {
		path  string
		value any
	}{
		{"../../docs/schema/policy-read-request.schema.json", PolicyReadRequest{}},
		{"../../docs/schema/leased-policy.schema.json", LeasedPolicy{}},
	} {
		body, err := os.ReadFile(tc.path)
		if err != nil {
			t.Fatal(err)
		}
		var schema struct {
			Required             []string                   `json:"required"`
			Properties           map[string]json.RawMessage `json:"properties"`
			AdditionalProperties bool                       `json:"additionalProperties"`
		}
		if err := json.Unmarshal(body, &schema); err != nil || schema.AdditionalProperties {
			t.Fatal("invalid or open documented policy read schema", tc.path, err)
		}
		wire, err := json.Marshal(tc.value)
		if err != nil {
			t.Fatal(err)
		}
		var fields map[string]json.RawMessage
		if err := json.Unmarshal(wire, &fields); err != nil {
			t.Fatal(err)
		}
		var documented []string
		for key := range schema.Properties {
			documented = append(documented, key)
		}
		var actual []string
		for key := range fields {
			actual = append(actual, key)
		}
		sort.Strings(documented)
		sort.Strings(actual)
		sort.Strings(schema.Required)
		if !reflect.DeepEqual(actual, documented) || !reflect.DeepEqual(actual, schema.Required) {
			t.Fatal("policy read schema fields drifted", tc.path, actual, documented, schema.Required)
		}
	}
}

func TestLeasedPolicyResponseCannotSubstituteAuthorityOrContent(t *testing.T) {
	b, err := os.ReadFile("../../testdata/policies/rsa-minimum-3072.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := policyprofile.Parse(b)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	p.EffectiveAt = now.Add(-time.Hour)
	expires := now.Add(time.Hour)
	p.ExpiresAt = &expires
	registry, _ := policyprofile.Digest(p)
	legacy, _ := policyprofile.DigestWithAlgorithm(p, policyprofile.DigestSHA256)
	job := ScanJob{JobID: "job-001", OrganizationID: p.Issuer.ID, Deadline: now.Add(time.Hour), Policy: PolicyRef{Name: p.ID, Version: p.Version, Digest: legacy}}
	lease := ResultLease{ID: "lease-001", JobID: job.JobID, OrganizationID: job.OrganizationID, RunnerID: "runner-001", Attempt: 1, Active: true, AcquiredAt: now.Add(-time.Second), ExpiresAt: now.Add(time.Minute)}
	value := LeasedPolicy{SchemaVersion: "1.0.0", OrganizationID: job.OrganizationID, RunnerID: lease.RunnerID, JobID: job.JobID, LeaseID: lease.ID, LeaseAttempt: 1, Policy: job.Policy, RegistryDigest: registry, Profile: p, ResolvedAt: now, ExpiresAt: lease.ExpiresAt}
	if err := ValidateLeasedPolicy(value, job, lease, now); err != nil {
		t.Fatal(err)
	}
	for _, change := range []func(*LeasedPolicy){
		func(p *LeasedPolicy) { p.OrganizationID = "other" }, func(p *LeasedPolicy) { p.RunnerID = "other" }, func(p *LeasedPolicy) { p.JobID = "other" }, func(p *LeasedPolicy) { p.LeaseID = "other" }, func(p *LeasedPolicy) { p.LeaseAttempt++ },
		func(p *LeasedPolicy) { p.ExpiresAt = now }, func(p *LeasedPolicy) { p.ExpiresAt = lease.ExpiresAt.Add(time.Second) }, func(p *LeasedPolicy) { p.ResolvedAt = now.Add(time.Hour) },
		func(p *LeasedPolicy) { p.Profile.Rules[0].Requirement.Minimum = 1 }, func(p *LeasedPolicy) { p.RegistryDigest = "sha3-384:" + strings.Repeat("0", 96) }, func(p *LeasedPolicy) { p.Policy.Digest = registry },
	} {
		b, _ := json.Marshal(value)
		var bad LeasedPolicy
		json.Unmarshal(b, &bad)
		change(&bad)
		if ValidateLeasedPolicy(bad, job, lease, now) == nil {
			t.Fatal("substituted policy accepted")
		}
	}
}
