package dashboard

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestPolicyProjectionSeparatesEvaluatedLegacyAndImported(t *testing.T) {
	observed := time.Date(2026, 9, 27, 2, 0, 0, 0, time.UTC)
	evaluated := observed.Add(-time.Minute).Format(time.RFC3339)
	digest := "sha3-384:" + strings.Repeat("a", 96)
	valid := map[string]any{
		"job_schema_version": "1.1.0", "result_schema_version": "1.1.0", "report_schema_version": "1.5.0", "envelope_schema_version": "1.1.0", "signature_profile": "ML-DSA-65+Ed25519-v1",
		"reference_id": "org.policy", "reference_version": "1", "registry_digest": digest, "report_generated_at": evaluated,
		"decision": map[string]any{"schema_version": "1.3.0", "mode": "HOSTED_SCAN", "evidence_trust": "LEASE_BOUND_NATIVE_SCAN", "selection_authority": "AUTHENTICATED_JOB_LEASE", "outcome": "FAIL", "profile_id": "org.policy", "profile_version": "1", "profile_digest": digest, "evaluator_version": "requirement-evaluator-v1", "evaluated_at": evaluated, "evidence_generated_at": evaluated, "coverage_complete": true, "summary": map[string]int{"PASS": 0, "FAIL": 1, "UNKNOWN": 0, "NOT_APPLICABLE": 0}, "decision_total": 1},
	}
	body, _ := json.Marshal(valid)
	got, err := ProjectNativePolicy(body, observed)
	if err != nil || got.State != PolicyEvaluated || got.Evaluation == nil || got.Evaluation.Outcome != "FAIL" || got.Evaluation.Counts.Fail != 1 || got.Evaluation.ProfileDigest != digest {
		t.Fatal("valid accepted decision was not minimized", err, got)
	}
	npm := map[string]any{}
	for key, value := range valid {
		npm[key] = value
	}
	npm["job_schema_version"], npm["report_schema_version"] = "1.2.0", "1.6.0"
	body, _ = json.Marshal(npm)
	got, err = ProjectNativePolicy(body, observed)
	if err != nil || got.State != PolicyEvaluated || got.Evaluation == nil || got.Evaluation.Outcome != "FAIL" {
		t.Fatal("new signed npm report broke minimized policy projection", err)
	}
	npm["report_schema_version"] = "1.5.0"
	body, _ = json.Marshal(npm)
	if _, err := ProjectNativePolicy(body, observed); err == nil {
		t.Fatal("npm job with downgraded report reached dashboard")
	}
	legacy := map[string]any{"job_schema_version": "1.0.0", "result_schema_version": "1.0.0", "report_schema_version": "1.4.0", "envelope_schema_version": "1.0.0", "signature_profile": "Ed25519-v1", "decision": nil}
	body, _ = json.Marshal(legacy)
	got, err = ProjectNativePolicy(body, observed)
	if err != nil || got.State != PolicyLegacyNotRecorded || got.Evaluation != nil {
		t.Fatal("historical reference-only scan was relabelled", err, got)
	}
	if imported := ImportedPolicy(); imported.State != PolicyImportNotApplicable || imported.Evaluation != nil {
		t.Fatal("imported evidence gained a native policy decision")
	}
	for _, change := range []func(map[string]any){
		func(m map[string]any) { m["decision"] = nil },
		func(m map[string]any) { m["result_schema_version"] = "1.0.0" },
		func(m map[string]any) { m["registry_digest"] = "sha3-384:" + strings.Repeat("b", 96) },
		func(m map[string]any) { m["reference_id"] = "other.policy" },
		func(m map[string]any) { m["decision"].(map[string]any)["outcome"] = "PASS" },
		func(m map[string]any) {
			m["decision"].(map[string]any)["summary"] = map[string]int{"PASS": 0, "FAIL": 0, "UNKNOWN": 0, "NOT_APPLICABLE": 0}
		},
		func(m map[string]any) { m["decision"].(map[string]any)["profile_id"] = "-----BEGIN PRIVATE KEY-----" },
		func(m map[string]any) {
			m["decision"].(map[string]any)["evaluated_at"] = observed.Add(time.Minute).Format(time.RFC3339)
		},
	} {
		body, _ := json.Marshal(valid)
		var changed map[string]any
		json.Unmarshal(body, &changed)
		change(changed)
		body, _ = json.Marshal(changed)
		if _, err := ProjectNativePolicy(body, observed); err == nil {
			t.Fatal("substituted or incomplete policy projection was accepted")
		}
	}
}
