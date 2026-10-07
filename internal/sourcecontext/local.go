package sourcecontext

import (
	"errors"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/model"
)

var errLocalSourceRoles = errors.New("local source-role preview is unavailable")

// AnnotateLocal creates a local-only, non-authoritative view over a freshly
// scanned repository report. It reads no target file, executes no target code,
// never changes a finding's algorithm/status/assessment, and does not prove
// runtime execution or a selected build. A Go AST finding in *_test.go has a
// precise Go-tool filename basis; every other role stays unresolved.
func AnnotateLocal(r *model.Report) (*model.LocalSourceRoles, error) {
	if r == nil || r.Asset.Type != "repository" || r.SchemaVersion != "1.5.0" && r.SchemaVersion != "1.6.0" ||
		r.ToolVersion == "" || r.GeneratedAt.IsZero() || r.GeneratedAt.Location() != time.UTC || len(r.Findings) > model.LocalSourceRolesMaxFindings ||
		r.LocalSourceRoles != nil {
		return nil, errLocalSourceRoles
	}
	detail := &model.LocalSourceRoles{SchemaVersion: model.LocalSourceRolesSchemaVersion, Scope: model.LocalSourceRolesScope,
		ReportSchemaVersion: r.SchemaVersion, ToolVersion: r.ToolVersion, ReportGeneratedAt: r.GeneratedAt,
		FindingCount: len(r.Findings), Entries: []model.LocalSourceRoleEntry{}}
	for i := range r.Findings {
		f := &r.Findings[i]
		role, basis := classify(*f)
		if role == model.LocalRoleGoTestSource {
			detail.GoTestSourceCount++
		} else {
			detail.UnresolvedCount++
		}
		if len(detail.Entries) >= model.LocalSourceRolesMaxEntries || !model.ValidLocalCoveragePath(f.Location.File) ||
			f.Location.Line < 1 || !model.ValidLocalFindingID(f.ID) {
			detail.Withheld++
			continue
		}
		f.LocalSourceRole = &model.LocalSourceRoleEvidence{Role: role, Basis: basis}
		detail.Entries = append(detail.Entries, model.LocalSourceRoleEntry{
			FindingID: f.ID, File: f.Location.File, Line: f.Location.Line, Role: role, Basis: basis,
		})
	}
	sort.Slice(detail.Entries, func(i, j int) bool {
		a, b := detail.Entries[i], detail.Entries[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.FindingID < b.FindingID
	})
	r.LocalSourceRoles = detail
	return detail, nil
}

func classify(f model.Finding) (string, string) {
	version, err := strconv.Atoi(strings.TrimPrefix(f.Detector, "go-ast-v"))
	if f.Scanner == "repository" && f.EvidenceKind == "code" && strings.HasPrefix(f.Detector, "go-ast-v") && err == nil && version > 0 &&
		model.ValidLocalCoveragePath(f.Location.File) && strings.HasSuffix(f.Location.File, "_test.go") {
		return model.LocalRoleGoTestSource, model.LocalRoleBasisGoTestSuffix
	}
	return model.LocalRoleUnresolved, model.LocalRoleBasisUnresolved
}
