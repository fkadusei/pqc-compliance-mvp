package scanquality

import (
	"bytes"
	"encoding/json"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

const dotnetOTPRepoRoot = "../../testdata/public_repositories/kspearrin-otp-net-v1.2.0/repo"
const dotnetOTPSnapshotSHA256 = "586f8ee1562c80f07ab2fc59df5581c1cf9f50cf43c704cb5ad53f9ff3335328"

type dotnetOTPDesired struct {
	Fixture      string `json:"fixture"`
	ReviewStatus string `json:"review_status"`
	Scope        string `json:"scope"`
	Sites        []struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		API    string `json:"api"`
		Family string `json:"family"`
		Role   string `json:"role"`
		Digest string `json:"digest"`
		Anchor string `json:"anchor"`
	} `json:"sites"`
	Links []struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		API    string `json:"api"`
		Role   string `json:"role"`
		Anchor string `json:"anchor"`
	} `json:"links"`
	Parameters []struct {
		File    string `json:"file"`
		Line    int    `json:"line"`
		Name    string `json:"name"`
		Literal int    `json:"literal"`
		Anchor  string `json:"anchor"`
	} `json:"parameters"`
	Negatives []struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		Role   string `json:"role"`
		Anchor string `json:"anchor"`
	} `json:"negatives"`
	KnownCryptoDeclarations int `json:"known_crypto_library_declarations"`
}

// Snapshot and authored source anchors are verified before observing scanner
// output. Nothing imports/restores/builds/executes upstream C# or signing data.
func TestDotNetPublicSnapshotAndDesiredAnchors(t *testing.T) {
	paths, digest := inspectPublicSnapshot(t, dotnetOTPRepoRoot)
	if len(paths) != 16 || digest != dotnetOTPSnapshotSHA256 {
		t.Fatalf("snapshot identity changed: files=%d canonical_sha256=%s", len(paths), digest)
	}
	license, err := os.ReadFile(filepath.Join(dotnetOTPRepoRoot, "LICENSE.txt"))
	if err != nil || !bytes.Contains(license, []byte("Copyright (c) 2017 Kyle Spearrin")) || !bytes.Contains(license, []byte("Permission is hereby granted, free of charge")) {
		t.Fatal("upstream MIT license missing")
	}
	base32, err := os.ReadFile(filepath.Join(dotnetOTPRepoRoot, "src/Otp.NET/Base32Encoding.cs"))
	if err != nil || !bytes.Contains(base32, []byte(`Credits to "Shane"`)) || !bytes.Contains(base32, []byte("stackoverflow.com/a/7135008/1090359")) {
		t.Fatal("original Base32 attribution missing")
	}
	notice, err := os.ReadFile(filepath.Join(dotnetOTPRepoRoot, "..", "NOTICE.BASE32.md"))
	if err != nil || !bytes.Contains(notice, []byte("Attribution-ShareAlike 3.0")) || !bytes.Contains(notice, []byte("creativecommons.org/licenses/by-sa/3.0/legalcode.en")) {
		t.Fatal("supplemental Base32 licensing notice missing")
	}
	credit, err := os.ReadFile(filepath.Join(dotnetOTPRepoRoot, "src/Otp.NET/InMemoryKey.cs"))
	if err != nil || !bytes.Contains(credit, []byte("Copyright (C) 2012 Devin Martin")) {
		t.Fatal("per-file copyright removed")
	}
	for _, path := range paths {
		ext := strings.ToLower(filepath.Ext(path))
		switch ext {
		case ".cs", ".csproj", ".sln", ".md", ".txt", "":
		default:
			if path != ".gitignore" {
				t.Fatal("unexpected/binary or key-container snapshot path")
			}
		}
	}
	if _, err := os.Stat(filepath.Join(dotnetOTPRepoRoot, "src/Otp.NET/vs-signing-key.pfx")); !os.IsNotExist(err) {
		t.Fatal("referenced signing material entered snapshot")
	}
	want := loadDotNetOTPDesired(t)
	if want.Fixture != "kspearrin-otp-net-v1.2.0" || want.ReviewStatus != "author-reviewed; independent review pending" || len(want.Sites) != 9 || len(want.Links) != 2 || len(want.Parameters) != 3 || len(want.Negatives) != 2 || want.KnownCryptoDeclarations != 0 {
		t.Fatal("authored denominator changed")
	}
	counts := map[string]int{}
	seen := map[string]bool{}
	for _, site := range want.Sites {
		checkDotNetOTPAnchor(t, site.File, site.Line, site.Anchor)
		if !strings.Contains(site.Anchor, site.API+"(") {
			t.Fatal("API anchor mismatch")
		}
		key := site.File + ":" + site.Anchor
		if seen[key] {
			t.Fatal("duplicate observation")
		}
		seen[key] = true
		counts[site.Family]++
	}
	if counts["MAC"] != 4 || counts["hash"] != 3 || counts["cryptographic-rng"] != 2 {
		t.Fatal("source families conflated")
	}
	for _, link := range want.Links {
		checkDotNetOTPAnchor(t, link.File, link.Line, link.Anchor)
	}
	for i, p := range want.Parameters {
		checkDotNetOTPAnchor(t, p.File, p.Line, p.Anchor)
		if p.Name != "mode-selected-requested-byte-length" || p.Literal != []int{32, 64, 20}[i] {
			t.Fatal("requested byte lengths became key-size/strength proof")
		}
	}
	for _, n := range want.Negatives {
		checkDotNetOTPAnchor(t, n.File, n.Line, n.Anchor)
	}
}

func TestPinnedWholeDotNetOTPRepository(t *testing.T) {
	want := loadDotNetOTPDesired(t)
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	req := engine.RepositoryRequest{Target: dotnetOTPRepoRoot, Asset: model.Asset{ID: want.Fixture, Name: want.Fixture, Type: "repository"}}
	r, err := e.ScanRepository(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}
	// Observed checkpoints are not the desired API denominator or approval.
	if len(r.Findings) != 4 || len(r.CBOM) != 1 || r.CBOM[0].Type != "source-file" || r.CBOM[0].Path != "src/Otp.NET/InMemoryKey.cs" || !reflect.DeepEqual(r.CBOM[0].Algorithms, []string{"HMAC"}) {
		t.Fatalf("observed .NET inventory changed: findings=%d CBOM=%v; review source/oracle before re-baselining", len(r.Findings), r.CBOM)
	}
	seen := map[int]bool{}
	mode := "csharp-tree-sitter-v3"
	confidence := "HIGH"
	if parserBuildMode == "non-cgo-fallback" {
		mode = "csharp-lexical-v3"
		confidence = "MEDIUM"
	}
	for _, f := range r.Findings {
		var digest string
		for _, site := range want.Sites {
			if site.Role == "library-factory" || site.Role == "library-default-factory" {
				if site.File == f.Location.File && site.Line == f.Location.Line && site.Family == "MAC" {
					digest = site.Digest
				}
			}
		}
		operation, opConfidence, use, observedConfidence := model.OperationUnknown, "LOW", "factory-observation", confidence
		if f.Location.Line == 107 {
			operation, opConfidence, use, observedConfidence = model.OperationMessageAuthentication, "HIGH", "message-authentication", "MEDIUM"
		} else if digest == "" {
			t.Fatal("unexpected construction location")
		}
		if seen[f.Location.Line] || f.RuleID != "hmac" || f.Detector != mode || f.Confidence != observedConfidence || f.Use != use || f.Status != model.Gray || f.Parameters == nil || f.Parameters.Digest != digest || f.Parameters.KeySizeBits != 0 || f.Parameters.EstimatedSecurityStrengthBits != 0 || f.Parameters.AuthenticationTagBits != 0 || f.Parameters.Operation != operation || f.Parameters.OperationConfidence != opConfidence {
			t.Fatalf("unreviewed .NET factory/parameter checkpoint: %+v", f)
		}
		seen[f.Location.Line] = true
		status := model.Gray
		if digest == "SHA-1" {
			status = model.Yellow
		}
		if f.Classical == nil || f.Classical.Status != status || len(f.Standards) != 1 || f.Standards[0].Status != model.ComplianceReviewRequired {
			t.Fatal("factory became security approval")
		}
	}
	if r.Coverage.FilesDiscovered != 16 || r.Coverage.FilesScanned != 12 || r.Coverage.FilesSkipped != 3 || r.Coverage.FilesIgnored != 2 || r.Coverage.FilesUnsupported != 1 || r.Coverage.FilesFailed != 0 || r.Coverage.ManifestsDiscovered != 1 || r.Coverage.ManifestsAnalyzed != 1 || !reflect.DeepEqual(r.Coverage.UnsupportedExtensions, []string{".sln"}) || r.Coverage.Complete() || len(r.Errors) != 0 || r.Status != model.Gray || r.Classical.Status != model.Yellow || r.Standards.Status != model.Gray {
		t.Fatalf("coverage/posture checkpoint changed: %+v", r.Coverage)
	}
	second, err := e.ScanRepository(t.Context(), req)
	if err != nil || !reflect.DeepEqual(r.Findings, second.Findings) || !reflect.DeepEqual(r.CBOM, second.CBOM) || !reflect.DeepEqual(r.Coverage, second.Coverage) {
		t.Fatal("snapshot result not repeatable")
	}
	out := t.TempDir()
	jp, hp := filepath.Join(out, "report.json"), filepath.Join(out, "report.html")
	if err := report.JSON(jp, r); err != nil {
		t.Fatal(err)
	}
	if err := report.HTML(hp, r); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{jp, hp} {
		body, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if bytes.Contains(body, []byte("vs-signing-key.pfx")) || bytes.Contains(body, []byte("KeyData")) || bytes.Contains(body, []byte("PRIVATE KEY")) {
			t.Fatal("signing/memory/private-source details leaked into report")
		}
	}
	t.Logf("%s: desired direct APIs=9, observed HMAC constructors=3 (UNKNOWN/LOW operation) plus one typed computation; unrepresented hash/RNG=5; key/tag/strength, wrappers and byte requests remain unknown; PQC/standards GRAY, classical YELLOW", parserBuildMode)
}

func loadDotNetOTPDesired(t *testing.T) dotnetOTPDesired {
	t.Helper()
	body, err := os.ReadFile("testdata/dotnet_otp_desired.json")
	if err != nil {
		t.Fatal(err)
	}
	var want dotnetOTPDesired
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if err := d.Decode(&want); err != nil {
		t.Fatal(err)
	}
	if d.Decode(&struct{}{}) != io.EOF {
		t.Fatal("trailing oracle data")
	}
	return want
}
func checkDotNetOTPAnchor(t *testing.T, file string, line int, anchor string) {
	t.Helper()
	if !fs.ValidPath(file) || line < 1 || anchor == "" {
		t.Fatal("unsafe desired location")
	}
	body, err := os.ReadFile(filepath.Join(dotnetOTPRepoRoot, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(body), "\n")
	if line > len(lines) || strings.TrimSpace(lines[line-1]) != anchor {
		t.Fatalf("authored source anchor changed: %s:%d", file, line)
	}
}
