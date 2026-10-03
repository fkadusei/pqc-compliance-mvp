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
)

const (
	javaOTPRepoRoot       = "../../testdata/public_repositories/jchambers-java-otp-1.0.0/repo"
	javaOTPSnapshotSHA256 = "314c1427b08276fa19d8afb6ca8964806e3bbe4724e35135274ede061498f5ca"
)

type javaOTPDesired struct {
	Fixture      string `json:"fixture"`
	ReviewStatus string `json:"review_status"`
	Scope        string `json:"scope"`
	Sites        []struct {
		File   string `json:"file"`
		Line   int    `json:"line"`
		API    string `json:"api"`
		Family string `json:"family"`
		Role   string `json:"role"`
		Anchor string `json:"anchor"`
	} `json:"sites"`
	Parameters []struct {
		File    string `json:"file"`
		Line    int    `json:"line"`
		Name    string `json:"name"`
		Literal int    `json:"literal"`
		Anchor  string `json:"anchor"`
	} `json:"parameters"`
	KnownCryptoDeclarations int `json:"known_crypto_library_declarations"`
}

// This oracle measures six desired unresolved JCA factory observations. It
// deliberately does not map a generic Mac factory to a presumed HMAC algorithm.
// No upstream class, build, benchmark, wrapper or workflow is executed.
func TestPinnedWholeJavaOTPRepository(t *testing.T) {
	paths, snapshot := inspectPublicSnapshot(t, javaOTPRepoRoot)
	if len(paths) != 21 || snapshot != javaOTPSnapshotSHA256 {
		t.Fatalf("Java snapshot changed: files=%d canonical_sha256=%s", len(paths), snapshot)
	}
	license, err := os.ReadFile(filepath.Join(javaOTPRepoRoot, "LICENSE"))
	if err != nil || !bytes.Contains(license, []byte("Copyright (c) 2016 Jon Chambers")) || !bytes.Contains(license, []byte("Permission is hereby granted, free of charge")) {
		t.Fatal("MIT license missing or changed")
	}
	apache, err := os.ReadFile(filepath.Join(javaOTPRepoRoot, "..", "LICENSE.APACHE-2.0"))
	if err != nil || !bytes.Contains(apache, []byte("Version 2.0, January 2004")) || !bytes.Contains(apache, []byte("END OF TERMS AND CONDITIONS")) {
		t.Fatal("supplemental wrapper license missing")
	}
	notice, err := os.ReadFile(filepath.Join(javaOTPRepoRoot, "..", "NOTICE.MAVEN-WRAPPER"))
	if err != nil || !bytes.Contains(notice, []byte("Copyright 2013-2022 The Apache Software Foundation")) || !bytes.Contains(notice, []byte("Hans Dockter and Adam Murdoch")) {
		t.Fatal("wrapper attribution missing")
	}
	body, err := os.ReadFile("testdata/java_otp_desired.json")
	if err != nil {
		t.Fatal(err)
	}
	var desired javaOTPDesired
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&desired); err != nil {
		t.Fatal(err)
	}
	if decoder.Decode(&struct{}{}) != io.EOF {
		t.Fatal("trailing Java oracle content")
	}
	if desired.Fixture != "jchambers-java-otp-1.0.0" || desired.ReviewStatus != "author-reviewed; independent review pending" || len(desired.Sites) != 6 || len(desired.Parameters) != 2 || desired.KnownCryptoDeclarations != 0 {
		t.Fatal("authored Java desired denominator changed")
	}
	counts := map[string]int{}
	roles := map[string]int{}
	seen := map[model.Location]bool{}
	for _, site := range desired.Sites {
		checkJavaOTPAnchor(t, site.File, site.Line, site.Anchor)
		location := model.Location{File: site.File, Line: site.Line}
		if seen[location] || !strings.Contains(site.Anchor, site.API+"(") {
			t.Fatal("duplicate or unsupported JCA desired site")
		}
		seen[location] = true
		counts[site.Family]++
		roles[site.Role]++
		if site.Family == "MAC" && site.API != "Mac.getInstance" || site.Family == "symmetric-key-generator" && site.API != "KeyGenerator.getInstance" {
			t.Fatal("JCA family/API attribution changed")
		}
	}
	if counts["MAC"] != 4 || counts["symmetric-key-generator"] != 2 || len(roles) != 6 {
		t.Fatal("JCA source families/roles were conflated")
	}
	for _, parameter := range desired.Parameters {
		checkJavaOTPAnchor(t, parameter.File, parameter.Line, parameter.Anchor)
	}
	if desired.Parameters[0].Name != "source-configured-key-size-bits" || desired.Parameters[0].Literal != 512 || desired.Parameters[1].Name != "computed-key-size-unresolved" || desired.Parameters[1].Literal != 0 {
		t.Fatal("configured and computed key size were conflated")
	}
	e, err := engine.NewDefault("0.100.0")
	if err != nil {
		t.Fatal(err)
	}
	request := engine.RepositoryRequest{Target: javaOTPRepoRoot, Asset: model.Asset{ID: desired.Fixture, Name: desired.Fixture, Type: "repository"}}
	r, err := e.ScanRepository(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	// This observed checkpoint is separate from the authored desired API sites.
	// Six exact sites are neutral inventory, not algorithm or runtime-use proof.
	if len(r.Findings) != len(desired.Sites) || len(r.CBOM) != 4 {
		t.Fatalf("%s Java observed checkpoint changed: desired_factories=%d findings=%d declarations=%d; inspect source roles and semantics before re-baselining", parserBuildMode, len(desired.Sites), len(r.Findings), len(r.CBOM))
	}
	for _, f := range r.Findings {
		expectedParameters := model.CryptographicParameters{Operation: model.OperationUnknown, OperationConfidence: "LOW"}
		if f.Location.File == desired.Parameters[0].File && f.Location.Line == desired.Parameters[0].Line-1 {
			expectedParameters.KeySizeBits = desired.Parameters[0].Literal
		}
		rule := "java-mac-factory"
		for _, site := range desired.Sites {
			if site.File == f.Location.File && site.Line == f.Location.Line && site.Family == "symmetric-key-generator" {
				rule = "java-key-generator-factory"
			}
		}
		if !seen[f.Location] || f.RuleID != rule || f.Status != model.Gray || f.Parameters == nil || *f.Parameters != expectedParameters || f.Classical == nil || f.Classical.Status != model.Gray || f.Classical.Operation != model.OperationUnknown || f.Use != "factory-observation" {
			t.Fatalf("invented or misplaced Java factory semantics: %+v", f)
		}
		delete(seen, f.Location)
	}
	if len(seen) != 0 {
		t.Fatal("authored factory site missed")
	}
	for _, c := range r.CBOM {
		if c.Type != "source-file" {
			t.Fatal("factory observation invented a library declaration")
		}
	}
	if r.Coverage.FilesDiscovered != 21 || r.Coverage.FilesScanned != 14 || r.Coverage.FilesSkipped != 4 || r.Coverage.FilesIgnored != 3 || r.Coverage.FilesUnsupported != 3 || r.Coverage.FilesFailed != 0 || r.Coverage.ManifestsDiscovered != 1 || r.Coverage.ManifestsAnalyzed != 1 || !reflect.DeepEqual(r.Coverage.UnsupportedExtensions, []string{".cmd", ".html", "[none]"}) || r.Coverage.Complete() || len(r.Errors) != 0 || r.Status != model.Gray || r.Classical == nil || r.Classical.Status != model.Gray || r.Standards == nil || r.Standards.Status != model.Gray {
		t.Fatalf("unexpected Java coverage/posture: %+v", r.Coverage)
	}
	second, err := e.ScanRepository(t.Context(), request)
	if err != nil || !reflect.DeepEqual(r.Findings, second.Findings) || !reflect.DeepEqual(r.CBOM, second.CBOM) || !reflect.DeepEqual(r.Coverage, second.Coverage) || r.Status != second.Status {
		t.Fatal("Java snapshot scan is not repeatable")
	}
	t.Logf("%s: desired JCA factories=6 (MAC=4, key-generator=2), observed=6, extra=0; explicit requested 512-bit configuration captured, computed size unknown; all posture dimensions GRAY", parserBuildMode)
}

func checkJavaOTPAnchor(t *testing.T, file string, line int, anchor string) {
	t.Helper()
	if !fs.ValidPath(file) || filepath.Ext(file) != ".java" || line < 1 || anchor == "" {
		t.Fatal("unsafe Java desired source identity")
	}
	body, err := os.ReadFile(filepath.Join(javaOTPRepoRoot, filepath.FromSlash(file)))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(body), "\n")
	if line > len(lines) || strings.TrimSpace(lines[line-1]) != anchor {
		t.Fatal("authored Java source anchor changed")
	}
}
