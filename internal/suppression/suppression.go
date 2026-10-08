package suppression

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/model"
)

const Filename = ".pqcscan-suppressions.json"

// NoTargetSuppressions is the production/default scan policy. A file inside
// the repository being scanned is target content, not an authenticated
// exception decision, and must not change posture or action counts.
func NoTargetSuppressions(string, time.Time) ([]model.Suppression, error) {
	return nil, nil
}

type document struct {
	Version      int                 `json:"version"`
	Suppressions []model.Suppression `json:"suppressions"`
}

// Load parses the historical repository document for explicit offline review
// and migration tests. It is not an authority source for default CLI, worker,
// or hosted scanning; any future approved exception path needs independent
// authentication, immutable binding, audit, and a separate rollout review.
func Load(root string, now time.Time) ([]model.Suppression, error) {
	path := filepath.Join(root, Filename)
	body, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", Filename, err)
	}
	var doc document
	decoder := json.NewDecoder(strings.NewReader(string(body)))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode %s: %w", Filename, err)
	}
	if doc.Version != 1 {
		return nil, fmt.Errorf("%s: unsupported version %d", Filename, doc.Version)
	}
	seen := map[string]bool{}
	today := now.UTC().Truncate(24 * time.Hour)
	for i := range doc.Suppressions {
		s := &doc.Suppressions[i]
		if s.ID == "" || s.RuleID == "" || s.Path == "" || s.Owner == "" || s.Justification == "" || s.Expires == "" {
			return nil, fmt.Errorf("%s: suppression %d requires id, rule_id, path, owner, justification, and expires", Filename, i+1)
		}
		if seen[s.ID] {
			return nil, fmt.Errorf("%s: duplicate suppression id %q", Filename, s.ID)
		}
		seen[s.ID] = true
		clean := filepath.ToSlash(filepath.Clean(s.Path))
		if filepath.IsAbs(s.Path) || clean == ".." || strings.HasPrefix(clean, "../") {
			return nil, fmt.Errorf("%s: suppression %q path must remain inside the repository", Filename, s.ID)
		}
		s.Path = clean
		expires, err := time.Parse("2006-01-02", s.Expires)
		if err != nil {
			return nil, fmt.Errorf("%s: suppression %q has invalid expiry: %w", Filename, s.ID, err)
		}
		if expires.Before(today) {
			return nil, fmt.Errorf("%s: suppression %q expired on %s", Filename, s.ID, s.Expires)
		}
	}
	return doc.Suppressions, nil
}

func Apply(findings []model.Finding, suppressions []model.Suppression) ([]model.Finding, []model.Suppression) {
	for i := range findings {
		if findings[i].Category == "sensitive-key-material" {
			continue
		}
		for j := range suppressions {
			s := &suppressions[j]
			if s.RuleID != findings[i].RuleID || s.Path != findings[i].Location.File || (s.Line > 0 && s.Line != findings[i].Location.Line) {
				continue
			}
			findings[i].Suppressed = true
			findings[i].SuppressionID = s.ID
			s.Used = true
			break
		}
	}
	return findings, suppressions
}
