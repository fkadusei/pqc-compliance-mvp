package comparison

import (
	"errors"
	"fmt"
	"reflect"
	"sort"
	"time"

	"github.com/example/pqcscan/internal/model"
)

type FieldChange struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type FindingChange struct {
	Before model.Finding `json:"before"`
	After  model.Finding `json:"after"`
}

type Result struct {
	BaselineScanID          string          `json:"baseline_scan_id"`
	CurrentScanID           string          `json:"current_scan_id"`
	BaselineTime            time.Time       `json:"baseline_generated_at"`
	CurrentTime             time.Time       `json:"current_generated_at"`
	AssetID                 string          `json:"asset_id"`
	BaselineStatus          model.Status    `json:"baseline_status"`
	CurrentStatus           model.Status    `json:"current_status"`
	StatusChanged           bool            `json:"status_changed"`
	BaselineClassicalStatus model.Status    `json:"baseline_classical_status,omitempty"`
	CurrentClassicalStatus  model.Status    `json:"current_classical_status,omitempty"`
	ClassicalStatusChanged  bool            `json:"classical_status_changed"`
	BaselineStandardsStatus model.Status    `json:"baseline_standards_status,omitempty"`
	CurrentStandardsStatus  model.Status    `json:"current_standards_status,omitempty"`
	StandardsStatusChanged  bool            `json:"standards_status_changed"`
	MetadataChanges         []FieldChange   `json:"metadata_changes"`
	Added                   []model.Finding `json:"added_findings"`
	Resolved                []model.Finding `json:"resolved_findings"`
	Changed                 []FindingChange `json:"changed_findings"`
	UnchangedCount          int             `json:"unchanged_finding_count"`
	HasChanges              bool            `json:"has_changes"`
}

func Reports(baselineID string, baseline model.Report, currentID string, current model.Report) (Result, error) {
	if baselineID == "" || currentID == "" {
		return Result{}, errors.New("baseline and current scan IDs are required")
	}
	if baseline.Asset.ID == "" || baseline.Asset.ID != current.Asset.ID {
		return Result{}, errors.New("scans must belong to the same asset")
	}
	if baseline.Asset.Type != current.Asset.Type || baseline.Target != current.Target {
		return Result{}, errors.New("scans must have the same asset type and target")
	}
	if current.GeneratedAt.Before(baseline.GeneratedAt) {
		return Result{}, errors.New("current scan must not be older than baseline scan")
	}
	result := Result{
		BaselineScanID: baselineID, CurrentScanID: currentID, AssetID: baseline.Asset.ID,
		BaselineTime: baseline.GeneratedAt, CurrentTime: current.GeneratedAt,
		BaselineStatus: baseline.Status, CurrentStatus: current.Status, StatusChanged: baseline.Status != current.Status,
		MetadataChanges: metadataChanges(baseline.Asset, current.Asset),
		Added:           make([]model.Finding, 0), Resolved: make([]model.Finding, 0), Changed: make([]FindingChange, 0),
	}
	if baseline.Classical != nil {
		result.BaselineClassicalStatus = baseline.Classical.Status
	}
	if current.Classical != nil {
		result.CurrentClassicalStatus = current.Classical.Status
	}
	result.ClassicalStatusChanged = result.BaselineClassicalStatus != result.CurrentClassicalStatus
	if baseline.Standards != nil {
		result.BaselineStandardsStatus = baseline.Standards.Status
	}
	if current.Standards != nil {
		result.CurrentStandardsStatus = current.Standards.Status
	}
	result.StandardsStatusChanged = result.BaselineStandardsStatus != result.CurrentStandardsStatus
	before, err := indexFindings(baseline.Findings)
	if err != nil {
		return Result{}, fmt.Errorf("baseline: %w", err)
	}
	after, err := indexFindings(current.Findings)
	if err != nil {
		return Result{}, fmt.Errorf("current: %w", err)
	}
	for id, finding := range before {
		currentFinding, exists := after[id]
		if !exists {
			result.Resolved = append(result.Resolved, finding)
			continue
		}
		if reflect.DeepEqual(finding, currentFinding) {
			result.UnchangedCount++
		} else {
			result.Changed = append(result.Changed, FindingChange{Before: finding, After: currentFinding})
		}
	}
	for id, finding := range after {
		if _, exists := before[id]; !exists {
			result.Added = append(result.Added, finding)
		}
	}
	sortFindings(result.Added)
	sortFindings(result.Resolved)
	sort.Slice(result.Changed, func(i, j int) bool { return result.Changed[i].After.ID < result.Changed[j].After.ID })
	result.HasChanges = result.StatusChanged || result.ClassicalStatusChanged || result.StandardsStatusChanged || len(result.MetadataChanges) > 0 || len(result.Added) > 0 || len(result.Resolved) > 0 || len(result.Changed) > 0
	return result, nil
}

func indexFindings(findings []model.Finding) (map[string]model.Finding, error) {
	indexed := make(map[string]model.Finding, len(findings))
	for _, finding := range findings {
		if finding.ID == "" {
			return nil, errors.New("finding ID is required")
		}
		if _, exists := indexed[finding.ID]; exists {
			return nil, fmt.Errorf("duplicate finding ID %q", finding.ID)
		}
		indexed[finding.ID] = finding
	}
	return indexed, nil
}

func sortFindings(findings []model.Finding) {
	sort.Slice(findings, func(i, j int) bool { return findings[i].ID < findings[j].ID })
}

func metadataChanges(before, after model.Asset) []FieldChange {
	changes := make([]FieldChange, 0)
	add := func(field, old, next string) {
		if old != next {
			changes = append(changes, FieldChange{Field: field, Before: old, After: next})
		}
	}
	add("name", before.Name, after.Name)
	add("type", before.Type, after.Type)
	add("platform", before.Platform, after.Platform)
	beforeOwner, afterOwner := model.Owner{}, model.Owner{}
	if before.Owner != nil {
		beforeOwner = *before.Owner
	}
	if after.Owner != nil {
		afterOwner = *after.Owner
	}
	add("owner.name", beforeOwner.Name, afterOwner.Name)
	add("owner.email", beforeOwner.Email, afterOwner.Email)
	add("owner.team", beforeOwner.Team, afterOwner.Team)
	return changes
}
