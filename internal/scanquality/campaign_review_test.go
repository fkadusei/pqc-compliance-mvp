package scanquality

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/report"
)

// This worksheet is made from pinned input bytes, before any scan runs. It
// deliberately contains no scanner observation or proposed correctness answer.
// A non-author reviewer must inspect the source and record decisions elsewhere.
type blindReviewPacket struct {
	SchemaVersion string               `json:"schema_version"`
	Purpose       string               `json:"purpose"`
	ReviewStatus  string               `json:"review_status"`
	Repositories  []blindReviewProject `json:"repositories"`
}

type blindReviewProject struct {
	ID             string            `json:"id"`
	Language       string            `json:"language"`
	Lane           string            `json:"lane"`
	Commit         string            `json:"commit"`
	SnapshotSHA256 string            `json:"snapshot_sha256"`
	Scope          string            `json:"scope"`
	Files          []blindReviewFile `json:"files"`
	SelectedSites  []blindReviewSite `json:"selected_sites"`
}

type blindReviewFile struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Bytes  int    `json:"bytes"`
}

type blindReviewSite struct {
	File string `json:"file"`
	Line int    `json:"line"`
}

func makeBlindReviewPacket(t *testing.T) blindReviewPacket {
	t.Helper()
	body, err := os.ReadFile(filepath.Join(campaignRoot, "catalog.json"))
	if err != nil {
		t.Fatal("campaign catalog unavailable")
	}
	var catalog struct {
		SchemaVersion string         `json:"schema_version"`
		Purpose       string         `json:"purpose"`
		Repositories  []campaignSpec `json:"repositories"`
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&catalog) != nil || d.Decode(new(any)) != io.EOF || catalog.SchemaVersion != "1.0.0" || catalog.Purpose != "public discovery; no full accuracy oracle" || len(catalog.Repositories) != 8 {
		t.Fatal("invalid campaign catalog")
	}
	packet := blindReviewPacket{
		SchemaVersion: "1.0.0",
		Purpose:       "Source-first, observation-blind non-author review; no accuracy or posture approval",
		ReviewStatus:  "pending-non-author-review",
		Repositories:  make([]blindReviewProject, 0, len(catalog.Repositories)),
	}
	fileCount, siteCount := 0, 0
	wantIDs := []string{"itsdangerous", "jwt-go", "spring-crypto", "jsonwebtoken", "jose", "curl-crypto", "poco-crypto", "aspnet-identity"}
	for i, spec := range catalog.Repositories {
		if spec.ID != wantIDs[i] || spec.Scope != "selected production source; not whole repository" || (spec.Lane != "discovery" && spec.Lane != "holdout") {
			t.Fatal("review project scope substitution")
		}
		snapshot := readCampaignSnapshot(t, spec)
		project := blindReviewProject{ID: spec.ID, Language: spec.Language, Lane: spec.Lane, Commit: spec.Commit,
			SnapshotSHA256: spec.SnapshotSHA256, Scope: spec.Scope, Files: []blindReviewFile{}, SelectedSites: []blindReviewSite{}}
		for _, path := range spec.Files {
			if path == spec.License {
				continue
			}
			hash := sha256.Sum256(snapshot[path]) // Test-only source identity, never a product posture digest.
			project.Files = append(project.Files, blindReviewFile{Path: path, SHA256: hex.EncodeToString(hash[:]), Bytes: len(snapshot[path])})
			fileCount++
		}
		for _, probe := range campaignProbes {
			if probe.ID != spec.ID {
				continue
			}
			lines := strings.Split(string(snapshot[probe.File]), "\n")
			if probe.Line < 1 || probe.Line > len(lines) || !strings.Contains(lines[probe.Line-1], probe.Anchor) {
				t.Fatal("pre-scan review site drift")
			}
			project.SelectedSites = append(project.SelectedSites, blindReviewSite{File: probe.File, Line: probe.Line})
			siteCount++
		}
		packet.Repositories = append(packet.Repositories, project)
	}
	if fileCount != 221 || siteCount != 16 {
		t.Fatalf("review scope changed: %d source files, %d selected sites", fileCount, siteCount)
	}
	return packet
}

func TestScannerBlindReviewPacket(t *testing.T) {
	packet := makeBlindReviewPacket(t)
	body, err := json.MarshalIndent(packet, "", "  ")
	if err != nil || bytes.Contains(body, []byte("observed_rules")) || bytes.Contains(body, []byte("true_positives")) || bytes.Contains(body, []byte("reviewer_approved")) {
		t.Fatal("blind packet contains observation or approval authority")
	}
	parent := os.Getenv("PQCSCAN_REVIEW_PACKET_OUTPUT")
	if parent == "" {
		return
	}
	if report.EnsureDir(parent) != nil {
		t.Fatal("review output unavailable")
	}
	dir, err := os.MkdirTemp(parent, "source-first-")
	if err != nil {
		t.Fatal("review output unavailable")
	}
	file, err := os.OpenFile(filepath.Join(dir, "blind-source-manifest.json"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("review packet unavailable")
	}
	_, err = file.Write(append(body, '\n'))
	closeErr := file.Close()
	if err != nil || closeErr != nil {
		t.Fatal("review packet write failed")
	}
	t.Logf("Blind source manifest: %s/blind-source-manifest.json", dir)
}
