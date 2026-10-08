// Package scanquality measures an embedded reviewed corpus through the real
// repository engine. It does not execute targets or calculate product posture.
package scanquality

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"reflect"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
	"github.com/example/pqcscan/internal/scanner/certificate"
	"github.com/example/pqcscan/internal/scanner/manifest"
	"github.com/example/pqcscan/internal/scanner/repository"
	"github.com/example/pqcscan/internal/supportmatrix"
	"github.com/example/pqcscan/internal/suppression"
)

//go:embed corpus.json
var corpusJSON []byte

//go:embed manifests.json
var manifestJSON []byte

// These licensed upstream examples are scanner inputs, never executable tests.
//
//go:embed public/go/md5.txt
var publicMD5 string

//go:embed public/go/sha1.txt
var publicSHA1 string

type Expected struct {
	RuleID     string                     `json:"rule_id"`
	Line       int                        `json:"line"`
	Parameters map[string]json.RawMessage `json:"parameters"`
}
type Case struct {
	Declarations []Declaration `json:"expected_declarations,omitempty"`
	SourceKind   string        `json:"source_kind,omitempty"`
	ID           string        `json:"id"`
	Profile      string        `json:"profile"`
	Filename     string        `json:"filename"`
	Source       string        `json:"source"`
	Expected     []Expected    `json:"expected"`
	Rationale    string        `json:"rationale"`
}
type Corpus struct {
	SchemaVersion string `json:"schema_version"`
	Version       string `json:"corpus_version"`
	Provenance    string `json:"provenance"`
	ReviewStatus  string `json:"review_status"`
	Scope         string `json:"scope"`
	Cases         []Case `json:"cases"`
}

type Counts struct {
	Cases            int `json:"cases"`
	Expected         int `json:"expected"`
	Observed         int `json:"observed"`
	TruePositives    int `json:"true_positives"`
	FalsePositives   int `json:"false_positives"`
	FalseNegatives   int `json:"false_negatives"`
	Duplicates       int `json:"duplicates"`
	ParameterChecks  int `json:"parameter_checks"`
	ParameterCorrect int `json:"parameter_correct"`
	CollectionErrors int `json:"collection_errors"`
	IncompleteCases  int `json:"incomplete_cases"`
}
type Metrics struct {
	Counts
	Precision         *float64 `json:"precision"`
	Recall            *float64 `json:"recall"`
	ParameterAccuracy *float64 `json:"parameter_accuracy"`
}
type Actual struct {
	RuleID   string `json:"rule_id"`
	Line     int    `json:"line"`
	Detector string `json:"detector"`
}
type CaseResult struct {
	Declarations *DeclarationMetrics `json:"declarations,omitempty"`
	SourceKind   string              `json:"source_kind"`
	ID           string              `json:"id"`
	Profile      string              `json:"profile"`
	Counts       Counts              `json:"counts"`
	Observations []Actual            `json:"observations"`
	Mismatches   []string            `json:"parameter_mismatches"`
}
type ProfileResult struct {
	Declarations *DeclarationMetrics `json:"declarations,omitempty"`
	Profile      string              `json:"profile"`
	Status       string              `json:"status"`
	Metrics      Metrics             `json:"metrics"`
}
type Report struct {
	SchemaVersion  string          `json:"schema_version"`
	CorpusVersion  string          `json:"corpus_version"`
	MatrixVersion  string          `json:"matrix_version"`
	RulesetVersion string          `json:"ruleset_version"`
	ToolVersion    string          `json:"tool_version"`
	GOOS           string          `json:"goos"`
	GOARCH         string          `json:"goarch"`
	GoVersion      string          `json:"go_version"`
	Mode           string          `json:"parser_build_mode"`
	Scope          string          `json:"scope"`
	ReviewStatus   string          `json:"review_status"`
	Profiles       []ProfileResult `json:"profiles"`
	Cases          []CaseResult    `json:"cases"`
}

func Load() (Corpus, error) {
	var corpus Corpus
	d := json.NewDecoder(bytes.NewReader(corpusJSON))
	d.DisallowUnknownFields()
	if err := d.Decode(&corpus); err != nil {
		return Corpus{}, err
	}
	if d.Decode(new(any)) != io.EOF {
		return Corpus{}, errors.New("quality corpus: trailing content")
	}
	for i := range corpus.Cases {
		corpus.Cases[i].SourceKind = "original-synthetic"
	}
	for _, fixture := range []struct{ id, rule, source string }{
		{"go-public-md5", "md5", publicMD5},
		{"go-public-sha1", "sha1", publicSHA1},
	} {
		corpus.Cases = append(corpus.Cases, Case{ID: fixture.id, Profile: "go-stdlib", Filename: "example_test.go", Source: fixture.source,
			SourceKind: "licensed-public-example", Expected: []Expected{{RuleID: fixture.rule, Line: 16}, {RuleID: fixture.rule, Line: 25}, {RuleID: fixture.rule, Line: 36}},
			Rationale: "Go 1.26.6 upstream example: hash constructors and one-shot hash call; comments and imports are not additional uses. Source provenance and BSD-3-Clause license retained under public/go."})
	}
	var manifests []Case
	md := json.NewDecoder(bytes.NewReader(manifestJSON))
	md.DisallowUnknownFields()
	if err := md.Decode(&manifests); err != nil {
		return Corpus{}, err
	}
	if md.Decode(new(any)) != io.EOF {
		return Corpus{}, errors.New("quality corpus: trailing manifest content")
	}
	corpus.Cases = append(corpus.Cases, manifests...)
	return corpus, validateCorpus(corpus)
}

func validateCorpus(c Corpus) error {
	invalid := errors.New("quality corpus: invalid contract")
	if c.SchemaVersion != "1.0.0" || c.Version != "1.3.3" || c.Provenance == "" || c.ReviewStatus == "" || c.Scope == "" || len(c.Cases) == 0 || len(c.Cases) > 256 {
		return invalid
	}
	m, err := supportmatrix.Current()
	if err != nil {
		return invalid
	}
	profiles := map[string]bool{}
	for _, p := range m.Profiles {
		profiles[p.ID] = true
	}
	seen := map[string]bool{}
	for _, tc := range c.Cases {
		if err := validateDeclarations(tc); err != nil {
			return invalid
		}
		if tc.SourceKind != "original-synthetic" && tc.SourceKind != "licensed-public-example" {
			return invalid
		}
		if tc.ID == "" || seen[tc.ID] || !profiles[tc.Profile] || tc.Rationale == "" || len(tc.Source) == 0 || len(tc.Source) > 65536 || tc.Expected == nil ||
			tc.Filename == "" || tc.Filename == "." || tc.Filename == ".." || strings.ContainsAny(tc.Filename, "/\\:\x00") {
			return invalid
		}
		seen[tc.ID] = true
		expectations := map[string]bool{}
		for _, want := range tc.Expected {
			key := fmt.Sprintf("%s:%d", want.RuleID, want.Line)
			if want.RuleID == "" || want.Line < 1 || want.Line > strings.Count(tc.Source, "\n")+1 || expectations[key] {
				return invalid
			}
			expectations[key] = true
			for name, value := range want.Parameters {
				switch name {
				case "key_size_bits":
					var n int
					if json.Unmarshal(value, &n) != nil || n < 1 || n > 65536 {
						return invalid
					}
				case "operation", "cipher_mode":
					var s string
					if json.Unmarshal(value, &s) != nil || len(s) < 1 || len(s) > 64 {
						return invalid
					}
				default:
					return invalid
				}
			}
		}
	}
	return nil
}

func Run(ctx context.Context, toolVersion string) (Report, error) {
	c, err := Load()
	if err != nil {
		return Report{}, err
	}
	m, err := supportmatrix.Current()
	if err != nil {
		return Report{}, err
	}
	db, err := cryptodb.Load()
	if err != nil {
		return Report{}, err
	}
	fixed := time.Date(2026, 9, 22, 0, 0, 0, 0, time.UTC)
	e, err := engine.New(toolVersion, engine.Dependencies{Now: func() time.Time { return fixed }, RepositoryScanners: []scanner.Scanner{
		repository.Scanner{DB: db}, manifest.Scanner{}, certificate.Scanner{}}, LoadSuppressions: suppression.NoTargetSuppressions})
	if err != nil {
		return Report{}, err
	}
	report := Report{SchemaVersion: "1.2.0", CorpusVersion: c.Version, MatrixVersion: m.MatrixVersion, RulesetVersion: db.Version, ToolVersion: toolVersion,
		GOOS: runtime.GOOS, GOARCH: runtime.GOARCH, GoVersion: runtime.Version(), Mode: parserBuildMode, Scope: c.Scope, ReviewStatus: c.ReviewStatus,
		Profiles: []ProfileResult{}, Cases: []CaseResult{}}
	sums := map[string]Counts{}
	declarations := map[string]*DeclarationMetrics{}
	for _, tc := range c.Cases {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		result, err := runCase(ctx, e, tc)
		if err != nil {
			return Report{}, err
		}
		report.Cases = append(report.Cases, result)
		sums[tc.Profile] = add(sums[tc.Profile], result.Counts)
		if result.Declarations != nil {
			if declarations[tc.Profile] == nil {
				declarations[tc.Profile] = &DeclarationMetrics{}
			}
			declarations[tc.Profile].add(*result.Declarations)
		}
	}
	for _, p := range m.Profiles {
		count := sums[p.ID]
		status := "sample-only"
		if count.Cases == 0 {
			status = "not-exercised"
		}
		report.Profiles = append(report.Profiles, ProfileResult{Profile: p.ID, Status: status, Metrics: metrics(count), Declarations: declarations[p.ID]})
	}
	return report, nil
}

func runCase(ctx context.Context, e *engine.Engine, tc Case) (CaseResult, error) {
	root, err := os.MkdirTemp("", "pqcscan-quality-")
	if err != nil {
		return CaseResult{}, errors.New("quality runner: temporary workspace unavailable")
	}
	defer os.RemoveAll(root) // Only the exclusively created fixture directory.
	if err := os.WriteFile(filepath.Join(root, tc.Filename), []byte(tc.Source), 0600); err != nil {
		return CaseResult{}, errors.New("quality runner: fixture unavailable")
	}
	scan, err := e.ScanRepository(ctx, engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: tc.ID, Name: tc.ID, Type: "repository"}})
	if err != nil {
		return CaseResult{}, errors.New("quality runner: scan failed")
	}
	result := score(tc, scan.Findings)
	if tc.Declarations != nil {
		result.Declarations = scoreDeclarations(tc, scan.CBOM)
	}
	result.Counts.CollectionErrors = len(scan.Errors)
	if !scan.Coverage.Complete() {
		result.Counts.IncompleteCases = 1
	}
	return result, nil
}

func score(tc Case, findings []model.Finding) CaseResult {
	out := CaseResult{ID: tc.ID, Profile: tc.Profile, SourceKind: tc.SourceKind, Counts: Counts{Cases: 1, Expected: len(tc.Expected), Observed: len(findings)}, Observations: []Actual{}, Mismatches: []string{}}
	used := make([]bool, len(findings))
	seen := map[string]bool{}
	for _, f := range findings {
		out.Observations = append(out.Observations, Actual{f.RuleID, f.Location.Line, f.Detector})
		key := fmt.Sprintf("%s:%d", f.RuleID, f.Location.Line)
		if seen[key] {
			out.Counts.Duplicates++
		}
		seen[key] = true
	}
	for _, want := range tc.Expected {
		var match *model.Finding
		for i := range findings {
			f := &findings[i]
			if !used[i] && f.RuleID == want.RuleID && f.Location.Line == want.Line && filepath.ToSlash(f.Location.File) == tc.Filename {
				used[i] = true
				match = f
				break
			}
		}
		if match == nil {
			out.Counts.FalseNegatives++
		} else {
			out.Counts.TruePositives++
		}
		actual := map[string]json.RawMessage{}
		if match != nil && match.Parameters != nil {
			body, _ := json.Marshal(match.Parameters)
			_ = json.Unmarshal(body, &actual)
		}
		for key, value := range want.Parameters {
			out.Counts.ParameterChecks++
			var a, b any
			if json.Unmarshal(value, &a) == nil && json.Unmarshal(actual[key], &b) == nil && reflect.DeepEqual(a, b) {
				out.Counts.ParameterCorrect++
			} else {
				out.Mismatches = append(out.Mismatches, fmt.Sprintf("%s:%d:%s", want.RuleID, want.Line, key))
			}
		}
	}
	out.Counts.FalsePositives = len(findings) - out.Counts.TruePositives
	sort.Strings(out.Mismatches)
	sort.Slice(out.Observations, func(i, j int) bool {
		a, b := out.Observations[i], out.Observations[j]
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Detector < b.Detector
	})
	return out
}

func add(a, b Counts) Counts {
	return Counts{a.Cases + b.Cases, a.Expected + b.Expected, a.Observed + b.Observed, a.TruePositives + b.TruePositives, a.FalsePositives + b.FalsePositives,
		a.FalseNegatives + b.FalseNegatives, a.Duplicates + b.Duplicates, a.ParameterChecks + b.ParameterChecks, a.ParameterCorrect + b.ParameterCorrect,
		a.CollectionErrors + b.CollectionErrors, a.IncompleteCases + b.IncompleteCases}
}
func ratio(n, d int) *float64 {
	if d == 0 {
		return nil
	}
	v := float64(n) / float64(d)
	return &v
}
func metrics(c Counts) Metrics {
	return Metrics{c, ratio(c.TruePositives, c.Observed), ratio(c.TruePositives, c.Expected), ratio(c.ParameterCorrect, c.ParameterChecks)}
}
