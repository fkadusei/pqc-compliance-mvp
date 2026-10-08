package sourcecontext

import (
	"fmt"
	"reflect"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/model"
)

func candidateReport() model.Report {
	return model.Report{SchemaVersion: "1.7.0", ToolVersion: "0.100.0", GeneratedAt: time.Date(2026, 10, 7, 12, 0, 0, 0, time.UTC),
		Asset: model.Asset{ID: "sample", Name: "Sample", Type: "repository"},
		Findings: []model.Finding{
			{ID: "0000000000000001", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v6", Location: model.Location{File: "internal/a_test.go", Line: 10}},
			{ID: "0000000000000002", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v6", Location: model.Location{File: "internal/prod.go", Line: 20}},
			{ID: "0000000000000003", Scanner: "repository", EvidenceKind: "code", Detector: "javascript-tree-v1", Location: model.Location{File: "looks_test.go", Line: 30}},
			{ID: "0000000000000004", Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v6", Location: model.Location{File: "secret-token_test.go", Line: 40}},
		}}
}

func TestCandidateOnlyAdmitsExactGoTestSource(t *testing.T) {
	r := candidateReport()
	before := r.Findings
	context, err := BuildCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	if context.FindingCount != 4 || context.GoTestSourceCount != 1 || context.UnresolvedCount != 3 || context.Withheld != 0 ||
		len(context.Entries) != 1 || context.Entries[0].FindingID != "0000000000000001" ||
		context.BuildSelection != model.FindingSourceContextUnverified || context.Purpose != model.FindingSourceContextUnverified {
		t.Fatal("source context promoted an unresolved, unsafe or non-Go finding")
	}
	r.SourceContext = &context
	if err := ValidateCandidate(r); err != nil || len(r.Findings) != len(before) {
		t.Fatal("canonical source context failed or changed findings")
	}
	for _, mutate := range []func(*model.FindingSourceContext){
		func(c *model.FindingSourceContext) { c.BuildSelection = "SELECTED_PRODUCTION_BUILD" },
		func(c *model.FindingSourceContext) { c.Purpose = "PROTOCOL_REQUIRED" },
		func(c *model.FindingSourceContext) { c.GoTestSourceCount = 2 },
		func(c *model.FindingSourceContext) { c.UnresolvedCount = 2 },
		func(c *model.FindingSourceContext) { c.Withheld = 1 },
		func(c *model.FindingSourceContext) { c.Entries[0].FindingID = "0000000000000002" },
		func(c *model.FindingSourceContext) { c.Entries[0].SourceRole = "PRODUCTION" },
		func(c *model.FindingSourceContext) { c.Entries[0].Basis = "TARGET_ASSERTION" },
	} {
		changed := context
		changed.Entries = append([]model.FindingSourceContextEntry(nil), context.Entries...)
		mutate(&changed)
		r.SourceContext = &changed
		if ValidateCandidate(r) == nil {
			t.Fatal("forged source/build/purpose context was accepted")
		}
	}
}

func TestCandidateRejectsWrongReportAndDuplicateIdentity(t *testing.T) {
	for _, mutate := range []func(*model.Report){
		func(r *model.Report) { r.SchemaVersion = "1.5.0" },
		func(r *model.Report) { r.Asset.Type = "tls-endpoint" },
		func(r *model.Report) { r.GeneratedAt = time.Time{} },
		func(r *model.Report) {
			r.GeneratedAt = time.Date(2026, 10, 7, 8, 0, 0, 0, time.FixedZone("EDT", -4*60*60))
		},
		func(r *model.Report) { r.ToolVersion = "" },
		func(r *model.Report) { r.Findings[1].ID = r.Findings[0].ID },
		func(r *model.Report) { r.Findings[1].ID = "unsafe-id" },
		func(r *model.Report) { r.Findings[1].ID = "ABCDEF0000000002" },
		func(r *model.Report) { r.Findings = make([]model.Finding, model.FindingSourceContextMaxFindings+1) },
	} {
		r := candidateReport()
		mutate(&r)
		if _, err := BuildCandidate(r); err == nil {
			t.Fatal("invalid or ambiguous report produced a source context")
		}
	}
}

func TestCandidateEmptyEntriesUseCanonicalArray(t *testing.T) {
	r := candidateReport()
	r.Findings = []model.Finding{r.Findings[1]}
	context, err := BuildCandidate(r)
	if err != nil || context.Entries == nil || len(context.Entries) != 0 ||
		context.FindingCount != 1 || context.GoTestSourceCount != 0 ||
		context.UnresolvedCount != 1 || context.Withheld != 0 {
		t.Fatal("non-test findings did not produce the canonical empty entry array")
	}
	r.SourceContext = &context
	if err := ValidateCandidate(r); err != nil {
		t.Fatalf("canonical empty context failed validation: %v", err)
	}
}

func TestCandidateCapWithholdsRatherThanPromotes(t *testing.T) {
	r := candidateReport()
	r.Findings = make([]model.Finding, model.FindingSourceContextMaxEntries+1)
	for i := range r.Findings {
		r.Findings[i] = model.Finding{ID: fmt.Sprintf("%016x", len(r.Findings)-i), Scanner: "repository",
			EvidenceKind: "code", Detector: "go-ast-v6", Location: model.Location{File: "test/a_test.go", Line: 1}}
	}
	context, err := BuildCandidate(r)
	if err != nil || context.FindingCount != 513 || context.GoTestSourceCount != 512 ||
		context.UnresolvedCount != 1 || context.Withheld != 1 || len(context.Entries) != 512 ||
		context.Entries[0].FindingID != "0000000000000001" || context.Entries[511].FindingID != "0000000000000200" {
		t.Fatal("candidate did not select deterministic bounded IDs")
	}
	r.SourceContext = &context
	if ValidateCandidate(r) != nil {
		t.Fatal("bounded candidate failed validation")
	}
}

func TestCandidateIncludesSuppressedFindingsWithoutChangingContext(t *testing.T) {
	r := candidateReport()
	active, err := BuildCandidate(r)
	if err != nil {
		t.Fatal(err)
	}
	r.Findings[0].Suppressed = true // eligible Go test-file finding
	r.Findings[1].Suppressed = true // unresolved production-looking finding
	suppressed, err := BuildCandidate(r)
	if err != nil || !reflect.DeepEqual(active, suppressed) ||
		suppressed.FindingCount != 4 || suppressed.GoTestSourceCount != 1 ||
		suppressed.UnresolvedCount != 3 || suppressed.Entries[0].FindingID != r.Findings[0].ID {
		t.Fatal("suppression erased or reclassified report source evidence")
	}
	r.SourceContext = &suppressed
	if err := ValidateCandidate(r); err != nil {
		t.Fatalf("suppressed source evidence failed canonical validation: %v", err)
	}
}

func TestCandidateMaximumFindingsAndWithheldConservation(t *testing.T) {
	r := candidateReport()
	r.Findings = make([]model.Finding, model.FindingSourceContextMaxFindings)
	for i := range r.Findings {
		path := "pkg/main.go"
		if i < 1000 {
			path = "pkg/main_test.go"
		}
		r.Findings[i] = model.Finding{ID: fmt.Sprintf("%016x", len(r.Findings)-i),
			Scanner: "repository", EvidenceKind: "code", Detector: "go-ast-v6",
			Location: model.Location{File: path, Line: 1}}
	}
	context, err := BuildCandidate(r)
	if err != nil || context.FindingCount != 10000 || context.GoTestSourceCount != 512 ||
		context.UnresolvedCount != 9488 || context.Withheld != 488 || len(context.Entries) != 512 ||
		context.Entries[0].FindingID != "0000000000002329" ||
		context.Entries[511].FindingID != "0000000000002528" {
		t.Fatal("10,000-finding boundary lost deterministic first-512 or withheld counts")
	}
	r.SourceContext = &context
	if err := ValidateCandidate(r); err != nil {
		t.Fatalf("maximum-size candidate failed validation: %v", err)
	}
	r.Findings = append(r.Findings, model.Finding{ID: "ffffffffffffffff"})
	if _, err := BuildCandidate(r); err == nil {
		t.Fatal("10,001 findings were accepted")
	}
}
