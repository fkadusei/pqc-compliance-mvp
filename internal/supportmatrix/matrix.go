// Package supportmatrix publishes reviewed capability descriptions. It is not
// a policy input, detector selector, or assertion of runtime scan coverage.
package supportmatrix

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"strings"
)

//go:embed matrix.json
var document []byte

type Evidence struct {
	Path   string `json:"path"`
	Symbol string `json:"symbol"`
}

type Profile struct {
	ID              string     `json:"id"`
	Language        string     `json:"language"`
	Extensions      []string   `json:"extensions"`
	Library         string     `json:"library"`
	LibraryVersions string     `json:"library_versions"`
	APIFamilies     []string   `json:"api_families"`
	Parser          string     `json:"parser"`
	Fallback        string     `json:"fallback"`
	Status          string     `json:"status"`
	Quality         string     `json:"quality"`
	Operations      []string   `json:"operations"`
	Parameters      []string   `json:"parameters"`
	Limitations     []string   `json:"limitations"`
	SourceFiles     []string   `json:"source_files"`
	TestEvidence    []Evidence `json:"test_evidence"`
}

type Matrix struct {
	SchemaVersion     string    `json:"schema_version"`
	MatrixVersion     string    `json:"matrix_version"`
	RulesetVersion    string    `json:"ruleset_version"`
	Scope             string    `json:"scope"`
	QualityStatus     string    `json:"quality_status"`
	GlobalLimitations []string  `json:"global_limitations"`
	PlannedLanguages  []string  `json:"planned_languages"`
	Profiles          []Profile `json:"profiles"`
}

// Current returns a fresh decoded copy; callers cannot mutate the embedded
// catalog or another caller's slices. No external content is loaded.
func Current() (Matrix, error) {
	var matrix Matrix
	decoder := json.NewDecoder(bytes.NewReader(document))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&matrix); err != nil {
		return Matrix{}, err
	}
	if decoder.Decode(new(any)) != io.EOF {
		return Matrix{}, errors.New("support matrix: trailing content")
	}
	if err := Validate(matrix); err != nil {
		return Matrix{}, err
	}
	return matrix, nil
}

func Validate(matrix Matrix) error {
	invalid := errors.New("support matrix: invalid or overstated capability")
	if matrix.SchemaVersion != "1.0.0" || matrix.MatrixVersion != "1.27.0" || matrix.RulesetVersion == "" ||
		matrix.Scope == "" || matrix.QualityStatus != "unmeasured" || len(matrix.GlobalLimitations) == 0 || len(matrix.Profiles) == 0 {
		return invalid
	}
	seen := map[string]bool{}
	for _, p := range matrix.Profiles {
		if p.ID == "" || seen[p.ID] || p.Language == "" || p.Library == "" || p.LibraryVersions == "" ||
			p.Parser == "" || p.Fallback == "" || p.Quality != "unmeasured" || len(p.APIFamilies) == 0 ||
			len(p.Operations) == 0 || len(p.Parameters) == 0 || len(p.Limitations) == 0 || len(p.SourceFiles) == 0 || len(p.TestEvidence) == 0 {
			return invalid
		}
		seen[p.ID] = true
		switch p.Status {
		case "bounded-patterns", "lexical-only", "identifier-only", "declaration-only":
		default:
			return invalid
		}
		for _, source := range p.SourceFiles {
			if !safePath(source) {
				return invalid
			}
		}
		for _, evidence := range p.TestEvidence {
			if !safePath(evidence.Path) || !strings.HasPrefix(evidence.Symbol, "Test") {
				return invalid
			}
		}
	}
	return nil
}

func safePath(value string) bool {
	return value != "" && path.Clean(value) == value && !path.IsAbs(value) &&
		!strings.Contains(value, "\\") && !strings.HasPrefix(value, "../") && value != ".."
}

func Write(writer io.Writer, format string) error {
	matrix, err := Current()
	if err != nil {
		return err
	}
	switch format {
	case "json":
		encoder := json.NewEncoder(writer)
		encoder.SetIndent("", "  ")
		return encoder.Encode(matrix)
	case "markdown":
		_, err := io.WriteString(writer, Markdown(matrix))
		return err
	default:
		return errors.New("support matrix: format must be json or markdown")
	}
}

// Markdown is generated from the same catalog as the CLI JSON output.
func Markdown(matrix Matrix) string {
	var out strings.Builder
	fmt.Fprintf(&out, "# Scanner support matrix\n\nGenerated from `internal/supportmatrix/matrix.json`; do not edit this view independently.\n\nSchema: %s. Matrix: %s. CryptoDB: %s. Quality: **%s**.\n\n%s\n\n", matrix.SchemaVersion, matrix.MatrixVersion, matrix.RulesetVersion, matrix.QualityStatus, matrix.Scope)
	for _, limitation := range matrix.GlobalLimitations {
		fmt.Fprintf(&out, "- %s\n", limitation)
	}
	for _, p := range matrix.Profiles {
		extensions := strings.Join(p.Extensions, ", ")
		if extensions == "" {
			extensions = "See API families; no standalone extension mapping"
		}
		fmt.Fprintf(&out, "\n## %s — %s\n\n- ID: `%s`\n- Status: **%s**; quality: **%s**\n- Extensions: %s\n- Library/API release range: %s\n- Parser: %s\n- Fallback: %s\n- API families: %s\n- Operations: %s\n- Parameters: %s\n\nLimitations:\n\n", p.Language, p.Library, p.ID, p.Status, p.Quality, extensions, p.LibraryVersions, p.Parser, p.Fallback, strings.Join(p.APIFamilies, "; "), strings.Join(p.Operations, "; "), strings.Join(p.Parameters, "; "))
		for _, limitation := range p.Limitations {
			fmt.Fprintf(&out, "- %s\n", limitation)
		}
		out.WriteString("\nImplementation:\n\n")
		for _, source := range p.SourceFiles {
			fmt.Fprintf(&out, "- [%s](../%s)\n", source, source)
		}
		out.WriteString("\nExisting test references (not accuracy measurements):\n\n")
		for _, e := range p.TestEvidence {
			fmt.Fprintf(&out, "- [%s](../%s): `%s`\n", e.Path, e.Path, e.Symbol)
		}
	}
	fmt.Fprintf(&out, "\n## Planned source-language adapters\n\n%s. Rust, Ruby and shell semantic expansion remains planned despite lexical recognition above.\n\nSee [coverage plan](SCANNER_COVERAGE_PLAN.md) for asset/mainframe scope and [status](STATUS.md) for qualification.\n", strings.Join(matrix.PlannedLanguages, ", "))
	return out.String()
}
