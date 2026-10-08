package scanquality

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/example/pqcscan/internal/report"
)

// The C5 packet is source-only. It carries no proposed site, answer key,
// scanner finding or production-action classification. The recipient must
// disclose prior exposure to the earlier restic review before adjudication.
type resticC5Packet struct {
	SchemaVersion                   string             `json:"schema_version"`
	ReviewType                      string             `json:"review_type"`
	Repository                      string             `json:"repository"`
	Commit                          string             `json:"commit"`
	SnapshotSHA256                  string             `json:"snapshot_sha256"`
	Scope                           string             `json:"scope"`
	SourceRoot                      string             `json:"source_root"`
	LicensePath                     string             `json:"license_path"`
	PriorExposureDisclosureRequired bool               `json:"prior_exposure_disclosure_required"`
	Files                           []resticSourceFile `json:"files"`
	ReviewQuestions                 []string           `json:"review_questions"`
}

func makeResticC5Packet(t *testing.T) resticC5Packet {
	t.Helper()
	_, catalog := inspectResticSource(t) // Verifies every bounded source byte and original license first.
	return resticC5Packet{
		SchemaVersion:                   "1.0.0",
		ReviewType:                      "source-only independent C5 context adjudication; no answer key or scanner observation",
		Repository:                      catalog.Repository,
		Commit:                          catalog.Commit,
		SnapshotSHA256:                  catalog.SnapshotSHA256,
		Scope:                           catalog.Scope,
		SourceRoot:                      "testdata/public_repositories/restic-v0.19.0-source/repo",
		LicensePath:                     "LICENSE",
		PriorExposureDisclosureRequired: true,
		Files:                           append([]resticSourceFile(nil), catalog.Files...),
		ReviewQuestions: []string{
			"Identify direct cryptographic operations and non-operation lookalikes by file and line from source only.",
			"For each site, distinguish source role from selected build and runtime execution; state the exact source basis and unknowns.",
			"For each asserted purpose, cite source evidence; leave deployment purpose unverified when source cannot prove it.",
			"Inspect build tags, test and debug paths, platform variants, release automation and delegated external crypto separately.",
			"Record prior exposure to restic answer keys or scanner reports before freezing the source-only worksheet.",
		},
	}
}

func TestResticC5SourceOnlyPacket(t *testing.T) {
	packet := makeResticC5Packet(t)
	if packet.SchemaVersion != "1.0.0" || packet.Commit != resticCommit ||
		packet.SnapshotSHA256 != resticSnapshotHash || len(packet.Files) != 544 ||
		packet.SourceRoot != "testdata/public_repositories/restic-v0.19.0-source/repo" ||
		packet.LicensePath != "LICENSE" || !packet.PriorExposureDisclosureRequired ||
		len(packet.ReviewQuestions) != 5 {
		t.Fatal("C5 packet source identity or review boundary changed")
	}
	body, err := json.MarshalIndent(packet, "", "  ")
	if err != nil || len(body) > 160*1024 {
		t.Fatal("C5 packet is unavailable or unbounded")
	}
	for _, forbidden := range [][]byte{
		[]byte(`"sites":`), []byte(`"findings":`), []byte(`"observed":`),
		[]byte(`"expected":`), []byte(`"source_role":`),
		[]byte(`"build_selection":`), []byte(`"production_action":`),
		[]byte("PRIVATE KEY"),
	} {
		if bytes.Contains(body, forbidden) {
			t.Fatal("C5 source-only packet contains answer or private-material authority")
		}
	}
	parent := os.Getenv("PQCSCAN_C5_PACKET_OUTPUT")
	if parent == "" {
		return
	}
	if report.EnsureDir(parent) != nil {
		t.Fatal("C5 output directory unavailable")
	}
	dir, err := os.MkdirTemp(parent, "restic-source-only-")
	if err != nil {
		t.Fatal("C5 private output directory unavailable")
	}
	path := filepath.Join(dir, "source-only-context-packet.json")
	file, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		t.Fatal("C5 packet output unavailable")
	}
	_, writeErr := file.Write(append(body, '\n'))
	closeErr := file.Close()
	if writeErr != nil || closeErr != nil {
		t.Fatal("C5 packet output failed")
	}
	fileInfo, fileErr := os.Stat(path)
	dirInfo, dirErr := os.Stat(dir)
	if fileErr != nil || dirErr != nil || fileInfo.Mode().Perm() != 0600 || dirInfo.Mode().Perm() != 0700 {
		t.Fatal("C5 packet output permissions changed")
	}
	t.Logf("C5 source-only packet: %s", path)
}
