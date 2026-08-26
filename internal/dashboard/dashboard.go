package dashboard

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	SchemaVersion      = "1.0.0"
	DefaultLimit       = 50
	MaximumLimit       = 100
	MaximumSnapshotAge = 15 * time.Minute
)

var (
	ErrInvalidQuery  = errors.New("dashboard: invalid query")
	ErrSnapshotStale = errors.New("dashboard: snapshot is stale")
)

var assetIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

type OwnerSummary struct {
	Name string `json:"name"`
	Team string `json:"team,omitempty"`
}

type AssetSummary struct {
	ID        string       `json:"id"`
	Name      string       `json:"name"`
	Type      string       `json:"type"`
	Platform  string       `json:"platform"`
	Owner     OwnerSummary `json:"owner"`
	UpdatedAt time.Time    `json:"updated_at"`
}

type AssetPage struct {
	SchemaVersion string         `json:"schema_version"`
	SnapshotAt    time.Time      `json:"snapshot_at"`
	Items         []AssetSummary `json:"items"`
	NextCursor    string         `json:"next_cursor,omitempty"`
}

type AssetQuery struct {
	Limit  int
	Cursor string
}

type Cursor struct {
	SchemaVersion string    `json:"schema_version"`
	SnapshotAt    time.Time `json:"snapshot_at"`
	AfterName     string    `json:"after_name"`
	AfterID       string    `json:"after_id"`
}

func EncodeCursor(cursor Cursor) (string, error) {
	if err := ValidateCursor(cursor); err != nil {
		return "", err
	}
	body, err := json.Marshal(cursor)
	if err != nil {
		return "", ErrInvalidQuery
	}
	return base64.RawURLEncoding.EncodeToString(body), nil
}

func DecodeCursor(value string) (Cursor, error) {
	if len(value) < 1 || len(value) > 2048 || strings.TrimSpace(value) != value {
		return Cursor{}, ErrInvalidQuery
	}
	body, err := base64.RawURLEncoding.DecodeString(value)
	if err != nil || len(body) > 1024 {
		return Cursor{}, ErrInvalidQuery
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var cursor Cursor
	if err := decoder.Decode(&cursor); err != nil {
		return Cursor{}, ErrInvalidQuery
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || ValidateCursor(cursor) != nil {
		return Cursor{}, ErrInvalidQuery
	}
	return cursor, nil
}

func ValidateCursor(cursor Cursor) error {
	if cursor.SchemaVersion != SchemaVersion || cursor.SnapshotAt.IsZero() || cursor.SnapshotAt.Location() != time.UTC ||
		len(cursor.AfterName) < 1 || len(cursor.AfterName) > 256 || !utf8.ValidString(cursor.AfterName) ||
		strings.TrimSpace(cursor.AfterName) != cursor.AfterName || strings.ContainsAny(cursor.AfterName, "\x00\r\n") ||
		!assetIDPattern.MatchString(cursor.AfterID) {
		return ErrInvalidQuery
	}
	return nil
}
