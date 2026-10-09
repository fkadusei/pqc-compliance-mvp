package execution

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func duplicateSignedJSONField(t testing.TB, body []byte, field string) []byte {
	t.Helper()
	needle := []byte(field)
	duplicate := append(append([]byte(nil), needle...), needle...)
	changed := bytes.Replace(body, needle, duplicate, 1)
	if bytes.Equal(changed, body) {
		t.Fatalf("fixture lacks %s", field)
	}
	return changed
}

func TestSignedResultParsersRejectAmbiguousAndLeakingJSON(t *testing.T) {
	_, hybrid, _, _ := validHybridAcceptanceFixture(t)
	hybridBody, err := json.Marshal(hybrid)
	if err != nil {
		t.Fatal(err)
	}
	_, legacy, _ := validAcceptanceFixture(t)
	legacyBody, err := json.Marshal(legacy)
	if err != nil {
		t.Fatal(err)
	}
	envelopeBody, err := json.Marshal(hybrid.Envelope)
	if err != nil {
		t.Fatal(err)
	}
	for name, test := range map[string]struct {
		body  []byte
		parse func([]byte) error
	}{
		"hybrid":   {hybridBody, func(body []byte) error { _, err := ParseHybridResultSubmission(body); return err }},
		"legacy":   {legacyBody, func(body []byte) error { _, err := ParseResultSubmission(body); return err }},
		"envelope": {envelopeBody, func(body []byte) error { _, err := ParseResult(body); return err }},
	} {
		t.Run(name, func(t *testing.T) {
			body, parse := test.body, test.parse
			if err := parse(body); err != nil {
				t.Fatalf("valid signed fixture was rejected: %v", err)
			}
			for _, field := range []string{`"organization_id":"organization-001",`, `"job_id":"job-001",`} {
				if err := parse(duplicateSignedJSONField(t, body, field)); err == nil {
					t.Fatalf("duplicate signed field %s was accepted", field)
				}
			}
			if name != "envelope" {
				if err := parse(duplicateSignedJSONField(t, body, `"lease_id":"lease-001",`)); err == nil {
					t.Fatal("duplicate top-level lease identity was accepted")
				}
				escapedKey := bytes.Replace(body, []byte(`"lease_id":"lease-001",`), []byte(`"lease_id":"lease-001","l\u0065ase_id":"lease-001",`), 1)
				if bytes.Equal(escapedKey, body) || parse(escapedKey) == nil {
					t.Fatal("escaped duplicate lease identity was accepted")
				}
			}
			canary := bytes.Replace(body, []byte(`"job_id":`), []byte(`"unexpected":"PRIVATE KEY CANARY","job_id":`), 1)
			if bytes.Equal(canary, body) {
				t.Fatal("fixture did not admit canary mutation")
			}
			if err := parse(canary); err == nil || strings.Contains(err.Error(), "PRIVATE KEY CANARY") {
				t.Fatalf("unknown field was accepted or reflected: %v", err)
			}
			for label, malformed := range map[string][]byte{
				"invalid UTF-8":      append(append([]byte(nil), body...), 0xff),
				"over byte ceiling":  append(append([]byte(nil), body...), bytes.Repeat([]byte(" "), 16<<20)...),
				"over depth ceiling": append(append(bytes.Repeat([]byte{'['}, 81), []byte("null")...), bytes.Repeat([]byte{']'}, 81)...),
			} {
				if err := parse(malformed); err == nil || !strings.Contains(err.Error(), "ambiguous or unbounded") {
					t.Fatalf("%s was accepted or bypassed the bounded parser: %v", label, err)
				}
			}
		})
	}
}

func TestSignedResultJSONResourceCeilings(t *testing.T) {
	// These arrays are valid JSON under 16 MiB and depth 80. They exercise
	// the signed-result admission token limit directly, before schema or
	// typed decoding can interpret any candidate content.
	array := func(values int) []byte {
		body := make([]byte, 0, 2*values+1)
		body = append(body, '[')
		for i := 0; i < values; i++ {
			if i > 0 {
				body = append(body, ',')
			}
			body = append(body, '0')
		}
		return append(body, ']')
	}
	// The array itself consumes one token; each scalar consumes one more.
	if err := validateSignedResultJSON(array(999_999)); err != nil {
		t.Fatalf("JSON at the one-million-token ceiling was rejected: %v", err)
	}
	if err := validateSignedResultJSON(array(1_000_000)); err == nil || err.Error() != "signed result JSON is ambiguous or unbounded" {
		t.Fatalf("JSON beyond the token ceiling was admitted or reflected: %v", err)
	}
	for _, depth := range []int{80, 81} {
		body := append(bytes.Repeat([]byte{'['}, depth), []byte("null")...)
		body = append(body, bytes.Repeat([]byte{']'}, depth)...)
		err := validateSignedResultJSON(body)
		if depth == 80 && err != nil || depth == 81 && (err == nil || err.Error() != "signed result JSON is ambiguous or unbounded") {
			t.Fatalf("depth %d bypassed the signed-result admission limit: %v", depth, err)
		}
	}
	atByteCeiling := append([]byte("[]"), bytes.Repeat([]byte{' '}, (16<<20)-2)...)
	if err := validateSignedResultJSON(atByteCeiling); err != nil {
		t.Fatalf("JSON at the 16-MiB byte ceiling was rejected: %v", err)
	}
	if err := validateSignedResultJSON(append(atByteCeiling, ' ')); err == nil || err.Error() != "signed result JSON is ambiguous or unbounded" {
		t.Fatalf("JSON beyond the byte ceiling was admitted or reflected: %v", err)
	}
}

func TestHybridCurrentPathAdversarialBindings(t *testing.T) {
	base, submission, _, _ := validHybridAcceptanceFixture(t)
	if _, err := AcceptHybridResultSubmission(base, submission); err != nil {
		t.Fatalf("positive current-path control failed: %v", err)
	}
	for name, mutate := range map[string]func(*HybridAcceptanceInput, *HybridResultSubmission){
		"wrong tenant": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Job.OrganizationID = "other-organization"
		},
		"wrong asset": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) { in.Job.Asset.ID = "other-asset" },
		"wrong commit": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Job.Target.Repository.CommitSHA = strings.Repeat("a", 40)
		},
		"wrong runner":             func(in *HybridAcceptanceInput, _ *HybridResultSubmission) { in.Lease.RunnerID = "other-runner" },
		"superseded lease attempt": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) { in.Lease.Attempt++ },
		"expired lease": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.ReceivedAt = in.Lease.ExpiresAt.Add(time.Second)
		},
		"stale ML-DSA key": func(in *HybridAcceptanceInput, sub *HybridResultSubmission) {
			in.Keys[0].ValidUntil = sub.SignedAt.Add(-time.Second)
		},
		"revoked Ed25519 key": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Keys[1].RevokedAt = in.ReceivedAt.Add(-time.Second)
		},
		"post-sign report change": func(_ *HybridAcceptanceInput, sub *HybridResultSubmission) {
			sub.Envelope.Report.Conclusion = "changed after signing"
		},
		"unapproved suppression": func(_ *HybridAcceptanceInput, sub *HybridResultSubmission) {
			sub.Envelope.Report.Suppressions = []model.Suppression{{ID: "forged", RuleID: "rsa", Path: "main.go", Owner: "target", Justification: "target says so", Expires: "2030-01-01"}}
		},
		"rollback of report version": func(in *HybridAcceptanceInput, _ *HybridResultSubmission) {
			in.Compatibility.ReportSchemaVersions = []string{"1.5.0"}
		},
	} {
		t.Run(name, func(t *testing.T) {
			input, changed := base, deepCopyHybrid(t, submission)
			mutate(&input, &changed)
			if _, err := AcceptHybridResultSubmission(input, changed); err == nil {
				t.Fatal("adversarial signed result was accepted")
			}
		})
	}
}

func TestExactReceiptRetryCannotCrossTenantOrRevocationBoundary(t *testing.T) {
	input, submission, _, _ := validHybridAcceptanceFixture(t)
	first, err := AcceptHybridResultSubmission(input, submission)
	if err != nil || first.Status != AcceptanceNew {
		t.Fatalf("positive receipt control failed: %v", err)
	}
	retry := input
	retry.ExistingReceipt = &first.Receipt
	retry.JobState = JobCompleted
	retry.Lease.Active = false
	retry.ReceivedAt = retry.Lease.ExpiresAt.Add(time.Hour)
	if decision, err := AcceptHybridResultSubmission(retry, submission); err != nil || decision.Status != AcceptanceDuplicate {
		t.Fatalf("exact historical retry failed: %v", err)
	}
	for name, mutate := range map[string]func(*HybridAcceptanceInput){
		"other job tenant": func(in *HybridAcceptanceInput) { in.Job.OrganizationID = "other-organization" },
		"other receipt tenant": func(in *HybridAcceptanceInput) {
			copy := *in.ExistingReceipt
			copy.OrganizationID = "other-organization"
			in.ExistingReceipt = &copy
		},
		"other receipt lease": func(in *HybridAcceptanceInput) {
			copy := *in.ExistingReceipt
			copy.LeaseID = "other-lease"
			in.ExistingReceipt = &copy
		},
		"key revoked before original acceptance": func(in *HybridAcceptanceInput) {
			in.Keys[0].RevokedAt = first.Receipt.AcceptedAt.Add(-time.Second)
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := retry
			mutate(&changed)
			if _, err := AcceptHybridResultSubmission(changed, submission); err == nil {
				t.Fatal("exact retry crossed authoritative receipt or revocation boundary")
			}
		})
	}
}

func TestDormantReport17CapabilityCannotUseCurrentAcceptance(t *testing.T) {
	input, submission, _, _ := validHybridAcceptanceFixture(t)
	job := sourceContextJob()
	input.Job = job
	input.Lease.SourceContextCapability = job.SourceContextCapability
	input.Compatibility.ReportSchemaVersions = []string{"1.4.0", "1.7.0"}
	if _, err := AcceptHybridResultSubmission(input, submission); err == nil {
		t.Fatal("future job/lease capability accepted an old signed report")
	}
	input.Job = validJob()
	if _, err := AcceptHybridResultSubmission(input, submission); err == nil {
		t.Fatal("old job accepted a substituted report-1.7 lease capability")
	}
}
