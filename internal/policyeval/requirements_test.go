package policyeval

import (
	"context"
	"testing"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/policyprofile"
)

func TestOtherRequirements(t *testing.T) {
	r := fixture()
	r.Profile.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementDeny}
	bind(&r)
	out, err := Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Fail {
		t.Fatal(out, err)
	}
	r.Profile.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementKnownOperationContext}
	bind(&r)
	out, err = Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Pass {
		t.Fatal(out, err)
	}
	r.Profile.Rules[0].Selector.Operations = nil
	r.Profile.Rules[0].Selector.CryptoRules = []string{"tls-protocol"}
	r.Report.Findings[0].RuleID = "tls-protocol"
	r.Profile.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementAllowedTLSVersions, AllowedValues: []string{"TLS1.3"}}
	bind(&r)
	for _, c := range []struct {
		version string
		want    Outcome
	}{{"TLS 1.3", Pass}, {"TLS 1.2", Fail}, {"TLS 1.0", Fail}, {"", Unknown}, {"TLS 9.0", Unknown}} {
		r.Report.Findings[0].Parameters.ProtocolVersion = c.version
		out, err = Evaluate(context.Background(), r)
		if err != nil || out.Outcome != c.want {
			t.Fatalf("%s: %v %s", c.version, err, out.Outcome)
		}
	}
}

func TestPairBudgetAndEmptyInventory(t *testing.T) {
	r := fixture()
	r.Report.Findings = nil
	r.Report.Summary[model.Red] = 0
	r.Report.Status = model.Gray
	// Construct a valid empty report through the same immutable assessment rules.
	r.Report.Assessment.Status = model.Gray
	r.Report.Assessment.Reason = "Readiness is not established. Required quantum-security evidence is not available; review observations and coverage."
	out, err := Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Unknown {
		t.Fatal(out, err)
	}
	r = fixture()
	r.Report.Findings = make([]model.Finding, MaxPairs+1)
	if _, err := Evaluate(context.Background(), r); err == nil {
		t.Fatal("record bound bypassed")
	}
	r = fixture()
	base := r.Profile.Rules[0]
	r.Profile.Rules = make([]policyprofile.Rule, 101)
	for i := range r.Profile.Rules {
		r.Profile.Rules[i] = base
	}
	if _, err := Evaluate(context.Background(), r); err == nil {
		t.Fatal("rule bound bypassed")
	}
}

func TestUnknownContextCannotPassUnrelatedParameter(t *testing.T) {
	r := fixture()
	r.Profile.Rules[0].Requirement = policyprofile.Requirement{Kind: policyprofile.RequirementMinimumTagBits, Minimum: 96}
	bind(&r)
	r.Report.Findings[0].Parameters.AuthenticationTagBits = 128
	out, err := Evaluate(context.Background(), r)
	if err != nil || out.Outcome != Unknown {
		t.Fatal(out, err)
	}
}
