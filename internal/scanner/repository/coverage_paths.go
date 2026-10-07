package repository

import (
	"path/filepath"

	"github.com/example/pqcscan/internal/model"
)

// recordLocalCoveragePath runs only for an explicit local CLI request. Counts
// remain authoritative even when an unsafe or over-budget name is withheld.
// It never reads target contents or serializes an absolute path.
func recordLocalCoveragePath(detail *model.LocalCoveragePaths, root, path, kind string) {
	if detail == nil {
		return
	}
	rel, err := filepath.Rel(root, path)
	rel = filepath.ToSlash(rel)
	if err != nil || !model.ValidLocalCoveragePath(rel) || len(detail.Entries) >= model.LocalCoverageMaxEntries {
		detail.Withheld++
		return
	}
	detail.Entries = append(detail.Entries, model.LocalCoveragePath{Path: rel, Kind: kind})
}
