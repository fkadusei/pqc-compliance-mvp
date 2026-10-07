package report

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"errors"
	"io"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/model"
	"github.com/google/jsonschema-go/jsonschema"
)

var errLocalSourceRoles = errors.New("local source-role preview is invalid")

const localSourceRolesMaxJSONBytes = 256 * 1024

//go:embed source-roles.schema.json
var localSourceRolesSchema []byte

// LocalSourceRoles writes a private, standalone local preview. It is not a
// signed Report field, security verdict, runtime-build proof or policy input.
func LocalSourceRoles(path string, detail *model.LocalSourceRoles) error {
	if err := validateLocalSourceRoles(detail); err != nil {
		return err
	}
	copy := *detail
	if copy.Entries == nil {
		copy.Entries = []model.LocalSourceRoleEntry{}
	}
	body, err := json.MarshalIndent(copy, "", "  ")
	if err != nil || ValidateLocalSourceRolesJSON(body) != nil {
		return errLocalSourceRoles
	}
	return writeAtomic(path, func(writer io.Writer) error {
		_, err := writer.Write(append(body, '\n'))
		return err
	})
}

func ValidateLocalSourceRolesJSON(body []byte) error {
	if len(body) == 0 || len(body) > localSourceRolesMaxJSONBytes || !utf8.Valid(body) || uniqueLocalSourceRolesJSON(body) != nil {
		return errLocalSourceRoles
	}
	var schema jsonschema.Schema
	if json.Unmarshal(localSourceRolesSchema, &schema) != nil {
		return errLocalSourceRoles
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return errLocalSourceRoles
	}
	var value any
	if json.Unmarshal(body, &value) != nil || resolved.Validate(value) != nil {
		return errLocalSourceRoles
	}
	var detail model.LocalSourceRoles
	if json.Unmarshal(body, &detail) != nil {
		return errLocalSourceRoles
	}
	return validateLocalSourceRoles(&detail)
}

// The sidecar has a closed schema, but encoding/json otherwise accepts a
// duplicate key by keeping its last value. Reject ambiguity before either
// schema validation or typed decoding. This is bounded independently of the
// fixed sidecar shape so malformed local files cannot exhaust the parser.
func uniqueLocalSourceRolesJSON(body []byte) error {
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	budget := 12000
	if localSourceRolesValue(decoder, 0, &budget) != nil {
		return errLocalSourceRoles
	}
	if _, err := decoder.Token(); err != io.EOF {
		return errLocalSourceRoles
	}
	return nil
}

func localSourceRolesValue(decoder *json.Decoder, depth int, budget *int) error {
	*budget--
	if depth > 8 || *budget < 0 {
		return errLocalSourceRoles
	}
	token, err := decoder.Token()
	if err != nil {
		return errLocalSourceRoles
	}
	switch token {
	case json.Delim('{'):
		seen := map[string]bool{}
		for decoder.More() {
			*budget--
			if *budget < 0 {
				return errLocalSourceRoles
			}
			keyToken, err := decoder.Token()
			key, ok := keyToken.(string)
			if err != nil || !ok || seen[key] {
				return errLocalSourceRoles
			}
			seen[key] = true
			if localSourceRolesValue(decoder, depth+1, budget) != nil {
				return errLocalSourceRoles
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim('}') {
			return errLocalSourceRoles
		}
	case json.Delim('['):
		for decoder.More() {
			if localSourceRolesValue(decoder, depth+1, budget) != nil {
				return errLocalSourceRoles
			}
		}
		end, err := decoder.Token()
		if err != nil || end != json.Delim(']') {
			return errLocalSourceRoles
		}
	case json.Delim('}'), json.Delim(']'):
		return errLocalSourceRoles
	}
	return nil
}

func validateLocalSourceRoles(detail *model.LocalSourceRoles) error {
	if detail == nil || detail.SchemaVersion != model.LocalSourceRolesSchemaVersion || detail.Scope != model.LocalSourceRolesScope ||
		detail.ReportSchemaVersion != "1.5.0" && detail.ReportSchemaVersion != "1.6.0" || !safeLocalToolVersion(detail.ToolVersion) ||
		detail.ReportGeneratedAt.IsZero() || detail.ReportGeneratedAt.Location() != time.UTC ||
		detail.FindingCount < 0 || detail.FindingCount > model.LocalSourceRolesMaxFindings ||
		detail.GoTestSourceCount < 0 || detail.UnresolvedCount < 0 || detail.GoTestSourceCount > detail.FindingCount ||
		detail.UnresolvedCount != detail.FindingCount-detail.GoTestSourceCount ||
		detail.Withheld < 0 || len(detail.Entries) > model.LocalSourceRolesMaxEntries || len(detail.Entries) > detail.FindingCount ||
		detail.Withheld != detail.FindingCount-len(detail.Entries) {
		return errLocalSourceRoles
	}
	shownTests, shownUnknown := 0, 0
	ids := map[string]bool{}
	for i, entry := range detail.Entries {
		if !model.ValidLocalFindingID(entry.FindingID) || ids[entry.FindingID] || !model.ValidLocalCoveragePath(entry.File) || entry.Line < 1 {
			return errLocalSourceRoles
		}
		ids[entry.FindingID] = true
		if i > 0 {
			previous := detail.Entries[i-1]
			if entry.File < previous.File || entry.File == previous.File && (entry.Line < previous.Line ||
				entry.Line == previous.Line && entry.FindingID <= previous.FindingID) {
				return errLocalSourceRoles
			}
		}
		switch {
		case entry.Role == model.LocalRoleGoTestSource && entry.Basis == model.LocalRoleBasisGoTestSuffix && strings.HasSuffix(entry.File, "_test.go"):
			shownTests++
		case entry.Role == model.LocalRoleUnresolved && entry.Basis == model.LocalRoleBasisUnresolved:
			shownUnknown++
		default:
			return errLocalSourceRoles
		}
	}
	if shownTests > detail.GoTestSourceCount || detail.GoTestSourceCount > shownTests+detail.Withheld ||
		shownUnknown > detail.UnresolvedCount || detail.UnresolvedCount > shownUnknown+detail.Withheld {
		return errLocalSourceRoles
	}
	return nil
}

func safeLocalToolVersion(value string) bool {
	if len(value) == 0 || len(value) > 64 {
		return false
	}
	for _, b := range []byte(value) {
		if b >= 'a' && b <= 'z' || b >= 'A' && b <= 'Z' || b >= '0' && b <= '9' || b == '.' || b == '_' || b == '-' || b == '+' {
			continue
		}
		return false
	}
	return true
}
