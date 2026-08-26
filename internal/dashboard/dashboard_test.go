package dashboard

import (
	"encoding/base64"
	"errors"
	"strings"
	"testing"
	"time"
)

func TestCursorRoundTripAndClosedParsing(t *testing.T) {
	cursor := Cursor{SchemaVersion: SchemaVersion, SnapshotAt: time.Date(2026, 8, 25, 20, 0, 0, 0, time.UTC), AfterName: "payments", AfterID: "asset-001"}
	encoded, err := EncodeCursor(cursor)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeCursor(encoded)
	if err != nil || decoded != cursor {
		t.Fatalf("decoded=%+v error=%v", decoded, err)
	}
	trailing := base64.RawURLEncoding.EncodeToString([]byte(`{"schema_version":"1.0.0","snapshot_at":"2026-08-25T20:00:00Z","after_name":"payments","after_id":"asset-001"} 1`))
	for _, invalid := range []string{"", " ", "not-base64", strings.Repeat("a", 2049), "eyJ1bmtub3duIjp0cnVlfQ", trailing} {
		if _, err := DecodeCursor(invalid); !errors.Is(err, ErrInvalidQuery) {
			t.Fatalf("cursor %q error=%v", invalid, err)
		}
	}
}

func TestCursorRequiresCanonicalBounds(t *testing.T) {
	valid := Cursor{SchemaVersion: SchemaVersion, SnapshotAt: time.Now().UTC(), AfterName: "asset", AfterID: "asset-001"}
	for name, mutate := range map[string]func(*Cursor){
		"schema": func(c *Cursor) { c.SchemaVersion = "2.0.0" },
		"time":   func(c *Cursor) { c.SnapshotAt = time.Time{} },
		"name":   func(c *Cursor) { c.AfterName = " asset" },
		"id":     func(c *Cursor) { c.AfterID = "" },
		"bad id": func(c *Cursor) { c.AfterID = "asset/id" },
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
