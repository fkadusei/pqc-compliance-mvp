package main

import (
	"bytes"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/controlplane"
	"github.com/example/pqcscan/internal/enrollment"
)

func TestCommandVersionAndClosedArguments(t *testing.T) {
	var output bytes.Buffer
	if err := run(t.Context(), []string{"version"}, &output, &bytes.Buffer{}); err != nil || strings.TrimSpace(output.String()) == "" {
		t.Fatalf("output=%q error=%v", output.String(), err)
	}
	for _, args := range [][]string{nil, {"run"}, {"run", "--plan", "a", "--output", "b", "--interval-seconds", "0"}, {"project-broker-trust"}, {"project-broker-trust", "--plan", "a", "--interval-seconds", "3601"}} {
		if err := run(context.Background(), args, &bytes.Buffer{}, &bytes.Buffer{}); err == nil {
			t.Fatalf("invalid args accepted: %v", args)
		}
	}
}

func TestBrokerTrustProjectionCommandSynchronizesAndStopsCleanly(t *testing.T) {
	directory := t.TempDir()
	now := time.Now().UTC().Truncate(time.Second)
	bundle := enrollment.BrokerTrustBundle{SchemaVersion: enrollment.TrustBundleSchemaVersion, Generation: 1,
		IssuedAt: now, ExpiresAt: now.Add(time.Hour), OrganizationID: "example-org", TrustDomain: "pqcscan.example",
		Identities: []controlplane.WorkloadIdentity{{SPIFFEID: "spiffe://pqcscan.example/organizations/example-org/runners/runner-001",
			CertificateSHA384Hex: strings.Repeat("a", 96)}}}
	bundleBody, _ := json.Marshal(bundle)
	bundlePath := filepath.Join(directory, "bundle.json")
	if err := os.WriteFile(bundlePath, append(bundleBody, '\n'), 0o640); err != nil {
		t.Fatal(err)
	}
	plan := enrollment.TrustProjectionPlan{SchemaVersion: enrollment.TrustProjectionPlanSchemaVersion,
		SourceBundleFile: bundlePath, EnrollmentOutputFile: filepath.Join(directory, "identities.json"),
		StateFile: filepath.Join(directory, "state.json"), ExpectedTrustDomain: "pqcscan.example",
		ExpectedOrganizationID: "example-org", MinimumGeneration: 1, MaxStalenessSeconds: 60}
	planBody, _ := json.Marshal(plan)
	planPath := filepath.Join(directory, "plan.json")
	if err := os.WriteFile(planPath, append(planBody, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	time.AfterFunc(100*time.Millisecond, cancel)
	var output bytes.Buffer
	if err := run(ctx, []string{"project-broker-trust", "--plan", planPath, "--interval-seconds", "1"}, &output, &bytes.Buffer{}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(output.String(), "broker trust synchronized") {
		t.Fatalf("output=%q", output.String())
	}
	if _, err := os.Lstat(plan.EnrollmentOutputFile); err != nil {
		t.Fatal("projected enrollment missing")
	}
}
