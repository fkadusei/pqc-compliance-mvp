package manifest

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
	"testing"
)

func reconcileFixture(t *testing.T, manifest, root, top string) NPMReconciliationClaim {
	t.Helper()
	lock := fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":%s,"node_modules/jose":%s,"node_modules/other/node_modules/jose":{"version":"5.9.0"}}}`, root, top)
	result, err := ReconcileNPM(t.Context(), []byte(manifest), []byte(lock))
	if err != nil || len(result.Claims) != 1 {
		t.Fatalf("reconcile failed: %v %+v", err, result)
	}
	if _, err := MarshalNPMReconciliation(result); err != nil {
		t.Fatalf("invalid output schema: %v", err)
	}
	return result.Claims[0]
}

func TestNPMReconciliationExactRootAndTopLevelOnly(t *testing.T) {
	manifest := `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`
	root := `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`
	claim := reconcileFixture(t, manifest, root, `{"version":"6.0.0","resolved":"https://CANARY.invalid/secret","integrity":"CANARY"}`)
	if claim.State != "MATCHED_ROOT_RECORD" || claim.Reason != "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH" || claim.TopLevelSlot != "node_modules/jose" || claim.TopLevelRecordedVersion != "6.0.0" || claim.AdditionalRecordedVersions != 1 {
		t.Fatalf("incorrect root provenance: %+v", claim)
	}
	result, _ := ReconcileNPM(t.Context(), []byte(manifest), []byte(fmt.Sprintf(`{"lockfileVersion":3,"packages":{"":%s,"node_modules/jose":{"version":"6.0.0","resolved":"https://CANARY.invalid/secret"}}}`, root)))
	output, err := MarshalNPMReconciliation(result)
	if err != nil || strings.Contains(string(output), "CANARY") || strings.Contains(string(output), "installed") {
		t.Fatal("untrusted metadata or installed-state claim leaked")
	}
}

func TestNPMReconciliationConflictAndUnknownBoundaries(t *testing.T) {
	cases := []struct {
		name, manifest, root, top, state, reason string
	}{
		{"root request", `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture","dependencies":{"jose":"5.9.0"}}`, `{"version":"6.0.0"}`, "CONFLICT", "ROOT_REQUEST_MISMATCH"},
		{"root scope", `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture","devDependencies":{"jose":"6.0.0"}}`, `{"version":"6.0.0"}`, "CONFLICT", "ROOT_SCOPE_MISMATCH"},
		{"root identity", `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"name":"different","dependencies":{"jose":"6.0.0"}}`, `{"version":"6.0.0"}`, "CONFLICT", "ROOT_IDENTITY_MISMATCH"},
		{"top level", `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"version":"5.9.0"}`, "CONFLICT", "TOP_LEVEL_VERSION_MISMATCH"},
		{"range", `{"name":"fixture","dependencies":{"jose":"^6.0.0"}}`, `{"name":"fixture","dependencies":{"jose":"^6.0.0"}}`, `{"version":"6.0.0"}`, "UNKNOWN", "REQUEST_RANGE_NOT_EVALUATED"},
		{"root missing request", `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture"}`, `{"version":"6.0.0"}`, "UNKNOWN", "ROOT_REQUEST_MISSING"},
		{"identity absent", `{"dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"version":"6.0.0"}`, "UNKNOWN", "ROOT_IDENTITY_MISSING"},
		{"manifest workspace", `{"name":"fixture","workspaces":["packages/*"],"dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"version":"6.0.0"}`, "UNKNOWN", "WORKSPACE_LAYOUT_UNSUPPORTED"},
		{"lock workspace", `{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"name":"fixture","workspaces":["packages/*"],"dependencies":{"jose":"6.0.0"}}`, `{"version":"6.0.0"}`, "UNKNOWN", "WORKSPACE_LAYOUT_UNSUPPORTED"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			claim := reconcileFixture(t, tc.manifest, tc.root, tc.top)
			if claim.State != tc.state || claim.Reason != tc.reason {
				t.Fatalf("got %+v", claim)
			}
			if tc.name == "range" && (claim.TopLevelRecordedVersion != "6.0.0" || claim.AdditionalRecordedVersions != 1) {
				t.Fatal("range preview lost recorded slot provenance")
			}
		})
	}
}

func TestNPMReconciliationNoNestedSelectionOrUnsafeInput(t *testing.T) {
	manifest := []byte(`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`)
	for _, lock := range []string{
		`{"lockfileVersion":3,"packages":{"":{"name":"fixture","dependencies":{"jose":"6.0.0"}},"node_modules/other/node_modules/jose":{"version":"6.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{}}`,
	} {
		result, err := ReconcileNPM(t.Context(), manifest, []byte(lock))
		if err != nil || result.Claims[0].State != "UNKNOWN" {
			t.Fatalf("nested-only/missing root promoted: %v %+v", err, result)
		}
		if strings.Contains(lock, "other/node_modules/jose") && result.Claims[0].AdditionalRecordedVersions != 1 {
			t.Fatal("nested-only provenance count was lost")
		}
	}
	for _, input := range []struct{ manifest, lock string }{
		{`{"name":"fixture","Name":"different","dependencies":{"jose":"6.0.0"}}`, `{"lockfileVersion":3,"packages":{}}`},
		{`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"lockfileVersion":3,"packages":{"":{"name":"fixture","Name":"different"}}}`},
		{`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`, `{"lockfileVersion":3,"Packages":{},"packages":{}}`},
	} {
		if _, err := ReconcileNPM(t.Context(), []byte(input.manifest), []byte(input.lock)); err != ErrNPMReconciliation {
			t.Fatal("case-confusing source metadata accepted")
		}
	}
	if _, err := ReconcileNPM(t.Context(), []byte(strings.Repeat(" ", int(MaxNPMInputBytes)+1)), []byte(`{}`)); err != ErrNPMReconciliation {
		t.Fatal("oversized input accepted")
	}
	for _, lock := range []string{
		`{"lockfileVersion":3,"packages":{"":{"name":"fixture"},"node_modules/jose":{"link":true,"version":"6.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{"":{"name":"fixture"},"node_modules/jose":{"version":"6.0.0","version":"5.0.0"}}}`,
		`{"lockfileVersion":3,"packages":{},"secret":"-----BEGIN PRIVATE KEY-----CANARY-----END PRIVATE KEY-----"}`,
	} {
		if _, err := ReconcileNPM(t.Context(), manifest, []byte(lock)); err != ErrNPMReconciliation || strings.Contains(err.Error(), "CANARY") {
			t.Fatalf("unsafe lock accepted or leaked: %v", err)
		}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := ReconcileNPM(ctx, manifest, []byte(`{}`)); err == nil {
		t.Fatal("cancellation ignored")
	}
}

func TestNPMReconciliationSchemaRejectsForgedClaims(t *testing.T) {
	valid := NPMReconciliation{SchemaVersion: NPMReconciliationSchemaVersion, Mode: "LOCAL_PAIR_PREVIEW", EvidenceTrust: "UNVERIFIED_LOCAL_FILES", ManifestSource: "package.json", LockSource: "package-lock.json", Claims: []NPMReconciliationClaim{{Name: "jose", Scope: "runtime", RequestedVersion: "6.0.0", State: "UNKNOWN", Reason: "TOP_LEVEL_SLOT_MISSING"}}}
	if _, err := MarshalNPMReconciliation(valid); err != nil {
		t.Fatal(err)
	}
	forged := valid
	forged.Claims = append([]NPMReconciliationClaim(nil), valid.Claims...)
	forged.Claims[0].State = "MATCHED_ROOT_RECORD"
	if _, err := MarshalNPMReconciliation(forged); err == nil {
		t.Fatal("forged match passed schema")
	}
	forged = valid
	forged.Mode = "PRODUCTION_ATTESTED"
	if _, err := MarshalNPMReconciliation(forged); err == nil {
		t.Fatal("forged trust label passed schema")
	}
	var schema map[string]any
	if err := json.Unmarshal(npmReconciliationSchema, &schema); err != nil {
		t.Fatal(err)
	}
}

func FuzzNPMReconciliation(f *testing.F) {
	f.Add([]byte(`{"name":"fixture","dependencies":{"jose":"6.0.0"}}`), []byte(`{"lockfileVersion":3,"packages":{"":{"name":"fixture","dependencies":{"jose":"6.0.0"}},"node_modules/jose":{"version":"6.0.0"}}}`))
	f.Add([]byte(`{"name":"fixture","dependencies":{"jose":"^6.0.0"}}`), []byte(`{"lockfileVersion":3,"packages":{}}`))
	f.Fuzz(func(t *testing.T, manifest, lock []byte) {
		result, err := ReconcileNPM(t.Context(), manifest, lock)
		if err == nil {
			if _, err := MarshalNPMReconciliation(result); err != nil {
				t.Fatalf("successful comparison violates output contract: %v", err)
			}
		}
	})
}
