package dashboard

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCursorRoundTripAndClosedParsing(t *testing.T) {
	cursor := Cursor{SchemaVersion: SchemaVersion, Resource: CursorResourceAssets, SnapshotAt: time.Date(2026, 8, 25, 20, 0, 0, 0, time.UTC),
		Filters: AssetFilters{Platform: "github", PQCStatus: "RED"}, AfterName: "payments", AfterID: "asset-001"}
	encoded, err := EncodeCursor(cursor)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCursor(encoded)
	if err != nil || decoded != cursor {
		t.Fatalf("decoded=%+v error=%v", decoded, err)
	}
	trailing := base64.RawURLEncoding.EncodeToString([]byte(`{"schema_version":"1.0.0","resource":"assets","snapshot_at":"2026-08-25T20:00:00Z","after_name":"payments","after_id":"asset-001"} 1`))
	for _, invalid := range []string{"", " ", "not-base64", strings.Repeat("a", 2049), "eyJ1bmtub3duIjp0cnVlfQ", trailing} {
		if _, err := DecodeCursor(invalid); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("cursor %q error=%v", invalid, err)
		}
	}
}

func TestCursorRequiresCanonicalBounds(t *testing.T) {
	valid := Cursor{SchemaVersion: SchemaVersion, Resource: CursorResourceAssets, SnapshotAt: time.Now().UTC(), AfterName: "asset", AfterID: "asset-001"}
	for name, mutate := range map[string]func(*Cursor){
		"schema":   func(c *Cursor) { c.SchemaVersion = "2.0.0" },
		"resource": func(c *Cursor) { c.Resource = CursorResourceAudit },
		"time":     func(c *Cursor) { c.SnapshotAt = time.Time{} },
		"name":     func(c *Cursor) { c.AfterName = " asset" },
		"id":       func(c *Cursor) { c.AfterID = "" },
		"bad id":   func(c *Cursor) { c.AfterID = "asset/id" },
	} {
		t.Run(name, func(t *testing.T) {
			candidate := valid
			mutate(&candidate)
			if !errors.Is(ValidateCursor(candidate), ErrInvalidQuery) {
				t.Fatal("invalid cursor accepted")
			}
		})
	}
}

func TestCursorCannotCrossResourcesOrFilters(t *testing.T) {
	now := time.Date(2026, 8, 26, 12, 0, 0, 0, time.UTC)
	valid := []Cursor{
		{SchemaVersion: SchemaVersion, Resource: CursorResourceFindings, SnapshotAt: now, AssetID: "asset-1", SourceKind: "NATIVE_SIGNED_SCAN", EvidenceID: "job:1", AfterIndex: 50},
		{SchemaVersion: SchemaVersion, Resource: CursorResourceHistory, SnapshotAt: now, AssetID: "asset-1", AfterObservedAt: now.Add(-time.Minute), AfterKind: "EXTERNAL_EVIDENCE_IMPORT", AfterID: "import:1"},
		{SchemaVersion: SchemaVersion, Resource: CursorResourceRelationships, SnapshotAt: now, AssetID: "asset-1", AfterType: "calls", AfterID: "rel:1"},
		{SchemaVersion: SchemaVersion, Resource: CursorResourceAudit, SnapshotAt: now, AfterSequence: 42},
	}
	for _, cursor := range valid {
		if _, err := EncodeCursor(cursor); err != nil {
			t.Fatalf("valid cursor %+v: %v", cursor, err)
		}
	}
	bad := valid[0]
	bad.Filters.Platform = "github"
	if !errors.Is(ValidateCursor(bad), ErrInvalidQuery) {
		t.Fatal("artifact cursor accepted inventory filters")
	}
}

func TestAssetFiltersAreClosedAndBounded(t *testing.T) {
	for _, valid := range []AssetFilters{{}, {Type: "repository", Platform: "github", OwnerTeam: "security", SourceKind: "NATIVE_SIGNED_SCAN", PQCStatus: "RED", ClassicalStatus: "YELLOW", StandardsStatus: "GRAY"}} {
		if err := ValidateAssetFilters(valid); err != nil {
			t.Fatalf("valid filters rejected: %+v: %v", valid, err)
		}
	}
	for _, invalid := range []AssetFilters{{Type: "database"}, {Platform: " bad"}, {OwnerTeam: strings.Repeat("a", 257)}, {SourceKind: "native"}, {PQCStatus: "PASS"}, {Platform: "bad\nvalue"}} {
		if !errors.Is(ValidateAssetFilters(invalid), ErrInvalidQuery) {
			t.Fatalf("invalid filters accepted: %+v", invalid)
		}
	}
}
