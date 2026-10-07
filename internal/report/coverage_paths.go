package report

import (
	_ "embed"
	"encoding/json"
	"errors"
	"io"

	"github.com/example/pqcscan/internal/model"
	"github.com/google/jsonschema-go/jsonschema"
)

var errLocalCoveragePaths = errors.New("local coverage path detail is invalid")

//go:embed coverage-paths.schema.json
var localCoveragePathsSchema []byte

// LocalCoveragePaths writes a local, opt-in companion artifact. It is not part
// of a versioned/signed Report envelope and must never be inferred from a
// deserialized report or uploaded as equivalent evidence.
func LocalCoveragePaths(path string, detail *model.LocalCoveragePaths) error {
	if err := validateLocalCoveragePaths(detail); err != nil {
		return err
	}
	copy := *detail
	if copy.Entries == nil {
		copy.Entries = []model.LocalCoveragePath{}
	}
	body, err := json.MarshalIndent(copy, "", "  ")
	if err != nil {
		return errLocalCoveragePaths
	}
	if err := ValidateLocalCoveragePathsJSON(body); err != nil {
		return err
	}
	return writeAtomic(path, func(writer io.Writer) error {
		_, err := writer.Write(append(body, '\n'))
		return err
	})
}

// ValidateLocalCoveragePathsJSON checks the standalone local artifact. Its
// version does not extend any Report schema or signed-result compatibility.
func ValidateLocalCoveragePathsJSON(body []byte) error {
	var schema jsonschema.Schema
	if json.Unmarshal(localCoveragePathsSchema, &schema) != nil {
		return errLocalCoveragePaths
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return errLocalCoveragePaths
	}
	var value any
	if json.Unmarshal(body, &value) != nil || resolved.Validate(value) != nil {
		return errLocalCoveragePaths
	}
	var detail model.LocalCoveragePaths
	if json.Unmarshal(body, &detail) != nil {
		return errLocalCoveragePaths
	}
	return validateLocalCoveragePaths(&detail)
}

func validateLocalCoveragePaths(detail *model.LocalCoveragePaths) error {
	if detail == nil || detail.SchemaVersion != model.LocalCoveragePathsSchemaVersion || detail.Scope != model.LocalCoveragePathsScope ||
		detail.TotalSkipped < 0 || detail.TotalIgnored < 0 || detail.TotalIgnored > detail.TotalSkipped || detail.Withheld < 0 ||
		len(detail.Entries) > model.LocalCoverageMaxEntries || detail.TotalSkipped < len(detail.Entries) ||
		detail.Withheld != detail.TotalSkipped-len(detail.Entries) {
		return errLocalCoveragePaths
	}
	ignored, other := 0, 0
	for i, entry := range detail.Entries {
		if !model.ValidLocalCoveragePath(entry.Path) || i > 0 && entry.Path <= detail.Entries[i-1].Path {
			return errLocalCoveragePaths
		}
		switch entry.Kind {
		case model.LocalCoverageIgnored:
			ignored++
		case model.LocalCoverageManifestCandidate, model.LocalCoverageCertificate:
			other++
		default:
			return errLocalCoveragePaths
		}
	}
	if ignored > detail.TotalIgnored || detail.TotalIgnored > ignored+detail.Withheld || other > detail.TotalSkipped-detail.TotalIgnored {
		return errLocalCoveragePaths
	}
	return nil
}
