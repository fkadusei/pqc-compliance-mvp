package scanquality

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"html/template"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"sort"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/app"
	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/engine"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/report"
)

const campaignRoot = "../../testdata/scanner_campaign"

type campaignSpec struct {
	ID             string   `json:"id"`
	Language       string   `json:"language"`
	Repository     string   `json:"repository"`
	Commit         string   `json:"commit"`
	License        string   `json:"license"`
	Scope          string   `json:"scope"`
	Lane           string   `json:"lane"`
	Files          []string `json:"files"`
	Bytes          int      `json:"bytes"`
	SnapshotSHA256 string   `json:"snapshot_sha256"`
}

// These anchors are authored before the first scan. A finding at a selected
// call location is NOT proof that its algorithm, operation or parameters are
// correct. Full per-repository false-positive/recall oracles remain open.
type campaignProbe struct {
	ID, File string
	Line     int
	Anchor   string
}

var campaignProbes = []campaignProbe{
	{"itsdangerous", "src/itsdangerous/signer.py", 45, "return hashlib.sha1(string)"},
	{"itsdangerous", "src/itsdangerous/signer.py", 63, "mac = hmac.new(key, msg=value, digestmod=self.digest_method)"},
	{"jwt-go", "hmac.go", 73, "hasher := hmac.New(m.Hash.New, keyBytes)"},
	{"jwt-go", "rsa.go", 88, "rsa.SignPKCS1v15("},
	{"spring-crypto", "crypto/src/main/java/org/springframework/security/crypto/password/Pbkdf2PasswordEncoder.java", 228, "SecretKeyFactory.getInstance(this.algorithm)"},
	{"spring-crypto", "crypto/src/main/java/org/springframework/security/crypto/password/LdapShaPasswordEncoder.java", 113, "MessageDigest.getInstance(\"SHA\")"},
	{"jsonwebtoken", "sign.js", 246, "jws.sign("},
	{"jsonwebtoken", "verify.js", 165, "jws.verify("},
	{"jose", "src/lib/content_encryption.ts", 73, "crypto.subtle.sign('HMAC'"},
	{"jose", "src/lib/key_management.ts", 446, "crypto.subtle.encrypt('RSA-OAEP'"},
	{"curl-crypto", "lib/md5.c", 87, "EVP_md5()"},
	{"curl-crypto", "lib/vtls/openssl.c", 2301, "OCSP_cert_to_id(EVP_sha1()"},
	{"poco-crypto", "Crypto/src/CipherKeyImpl.cpp", 197, "EVP_md5()"},
	{"poco-crypto", "Crypto/src/RSAKeyImpl.cpp", 311, "_pRSA = RSA_new()"},
	{"aspnet-identity", "src/Identity/Extensions.Core/src/PasswordHasher.cs", 123, "KeyDerivation.Pbkdf2("},
	{"aspnet-identity", "src/Identity/Extensions.Core/src/Base32.cs", 29, "RandomNumberGenerator.Fill(bytes)"},
}

type campaignProbeResult struct {
	File  string   `json:"file"`
	Line  int      `json:"line"`
	Rules []string `json:"observed_rules"`
}
type campaignRow struct {
	ID          string                `json:"id"`
	Language    string                `json:"language"`
	Lane        string                `json:"lane"`
	Scope       string                `json:"scope"`
	SourceFiles int                   `json:"source_files"`
	SourceBytes int                   `json:"source_bytes"`
	Findings    int                   `json:"findings"`
	Algorithms  []string              `json:"algorithms"`
	Coverage    model.Coverage        `json:"coverage"`
	Errors      int                   `json:"collection_errors"`
	Probes      []campaignProbeResult `json:"selected_call_locations"`
}

func TestScannerBroadCampaign(t *testing.T) {
	var catalog struct {
		SchemaVersion string         `json:"schema_version"`
		Purpose       string         `json:"purpose"`
		Repositories  []campaignSpec `json:"repositories"`
	}
	body, err := os.ReadFile(filepath.Join(campaignRoot, "catalog.json"))
	if err != nil {
		t.Fatal("campaign catalog unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&catalog) != nil || d.Decode(new(any)) != io.EOF || catalog.SchemaVersion != "1.0.0" || catalog.Purpose != "public discovery; no full accuracy oracle" || len(catalog.Repositories) != 8 {
		t.Fatal("invalid campaign catalog")
	}
	wantIDs := []string{"itsdangerous", "jwt-go", "spring-crypto", "jsonwebtoken", "jose", "curl-crypto", "poco-crypto", "aspnet-identity"}
	e, err := engine.NewDefault(app.Version)
	if err != nil {
		t.Fatal("engine unavailable")
	}
	var output string
	if parent := os.Getenv("PQCSCAN_CAMPAIGN_OUTPUT"); parent != "" {
		// Only the explicitly invoked reporting target sets this. Unique leaves
		// preserve prior reports; ordinary unit tests write no persistent output.
		if report.EnsureDir(parent) != nil {
			t.Fatal("campaign output unavailable")
		}
		output, err = os.MkdirTemp(parent, parserBuildMode+"-")
		if err != nil {
			t.Fatal("campaign output unavailable")
		}
	}
	rows := make([]campaignRow, 0, 8)
	for i, spec := range catalog.Repositories {
		if spec.ID != wantIDs[i] || spec.Scope != "selected production source; not whole repository" || (spec.Lane != "discovery" && spec.Lane != "holdout") {
			t.Fatal("campaign scope substitution")
		}
		t.Run(spec.ID, func(t *testing.T) {
			snapshot := readCampaignSnapshot(t, spec)
			for _, probe := range campaignProbes {
				if probe.ID != spec.ID {
					continue
				}
				lines := bytes.Split(snapshot[probe.File], []byte("\n"))
				if probe.Line < 1 || len(lines) < probe.Line || !bytes.Contains(lines[probe.Line-1], []byte(probe.Anchor)) {
					t.Fatal("pre-scan source probe changed")
				}
			}
			root := t.TempDir()
			for name, data := range snapshot {
				destination := filepath.Join(root, filepath.FromSlash(name))
				if os.MkdirAll(filepath.Dir(destination), 0700) != nil || os.WriteFile(destination, data, 0600) != nil {
					t.Fatal("staging failed")
				}
			}
			// Explicitly tell the existing engine this source selection does not
			// establish full-repository coverage. This is harness metadata, not an
			// upstream file or a new policy. It must keep coverage incomplete.
			if os.WriteFile(filepath.Join(root, "SELECTION_ONLY.campaign-scope"), []byte("Unassessed upstream files; selected-source campaign only.\n"), 0600) != nil {
				t.Fatal("scope marker failed")
			}
			ctx, cancel := context.WithTimeout(t.Context(), 30*time.Second)
			defer cancel()
			req := engine.RepositoryRequest{Target: root, Asset: model.Asset{ID: spec.ID, Name: spec.ID + " (selected test source)", Type: "repository"}}
			r, err := e.ScanRepository(ctx, req)
			if err != nil {
				t.Fatal("campaign scan failed")
			}
			assertCampaignConservation(t, spec.ID, r.Findings)
			r2, err := e.ScanRepository(ctx, req)
			if err != nil {
				t.Fatal("repeat campaign scan failed")
			}
			if !reflect.DeepEqual(r.Findings, r2.Findings) || !reflect.DeepEqual(r.Coverage, r2.Coverage) || r.Status != r2.Status {
				t.Fatal("non-repeatable observations")
			}
			if r.Coverage.Complete() || r.Coverage.FilesUnsupported < 1 || r.Status == model.Green {
				t.Fatal("selected scope acquired full-repository assurance")
			}
			row := campaignRow{ID: spec.ID, Language: spec.Language, Lane: spec.Lane, Scope: spec.Scope, SourceFiles: len(spec.Files) - 1, SourceBytes: spec.Bytes, Findings: len(r.Findings), Coverage: r.Coverage, Errors: len(r.Errors)}
			algorithms := map[string]bool{}
			for _, f := range r.Findings {
				algorithms[f.Algorithm] = true
			}
			for a := range algorithms {
				row.Algorithms = append(row.Algorithms, a)
			}
			sort.Strings(row.Algorithms)
			for _, p := range campaignProbes {
				if p.ID != spec.ID {
					continue
				}
				pr := campaignProbeResult{File: p.File, Line: p.Line, Rules: []string{}}
				for _, f := range r.Findings {
					if f.Location.File == p.File && f.Location.Line == p.Line {
						pr.Rules = append(pr.Rules, f.RuleID)
					}
				}
				sort.Strings(pr.Rules)
				row.Probes = append(row.Probes, pr)
			}
			rows = append(rows, row)
			t.Logf("%s: source=%d findings=%d failed=%d errors=%d", spec.Language, row.SourceFiles, row.Findings, row.Coverage.FilesFailed, row.Errors)
			if output != "" {
				dir := filepath.Join(output, spec.ID)
				if report.EnsureDir(dir) != nil || report.JSON(filepath.Join(dir, "report.json"), r) != nil || report.HTML(filepath.Join(dir, "report.html"), r) != nil {
					t.Fatal("campaign report failed")
				}
			}
		})
	}
	if len(rows) != 8 {
		t.Fatal("campaign did not complete every language")
	}
	summary := struct {
		Mode      string        `json:"parser_mode"`
		Tool      string        `json:"tool_version"`
		Meaning   string        `json:"meaning"`
		Precision *float64      `json:"precision"`
		Recall    *float64      `json:"recall"`
		Rows      []campaignRow `json:"repositories"`
	}{parserBuildMode, app.Version, "Discovery observations only. Source-location probes are not algorithm/operation correctness or full accuracy oracles. Holdout means reserved from detector tuning, not statistically representative.", nil, nil, rows}
	encoded, err := json.MarshalIndent(summary, "", "  ")
	if err != nil {
		t.Fatal("summary failed")
	}
	if output != "" {
		if os.WriteFile(filepath.Join(output, "summary.json"), append(encoded, '\n'), 0600) != nil {
			t.Fatal("summary write failed")
		}
		page := template.Must(template.New("campaign").Parse(`<!doctype html><html lang="en"><meta charset="utf-8"><title>Scanner breadth campaign</title><style>body{font:16px system-ui;max-width:1200px;margin:3rem auto;padding:1rem;color:#16233d;background:#f4f7fc}table{border-collapse:collapse;width:100%;background:white}th,td{padding:12px;border:1px solid #cbd5e1;text-align:left}h1{color:#183b72}aside{border-left:5px solid #d97706;padding:16px;background:#fff7ed}</style><h1>Eight-language public-source campaign</h1><p>Parser: {{.Mode}} · Tool: {{.Tool}}</p><aside>{{.Meaning}} No precision, recall or production approval is asserted. Every scan includes an explicit unassessed-scope marker. Counts are not posture or accuracy scores.</aside><table><thead><tr><th>Language / project</th><th>Lane</th><th>Source files</th><th>Findings</th><th>Failed files</th><th>Observed algorithms</th><th>Report</th></tr></thead><tbody>{{range .Rows}}<tr><td>{{.Language}} / {{.ID}}</td><td>{{.Lane}}</td><td>{{.SourceFiles}}</td><td>{{.Findings}}</td><td>{{.Coverage.FilesFailed}}</td><td>{{range .Algorithms}}{{.}}<br>{{end}}</td><td><a href="{{.ID}}/report.html">Selected-source report</a></td></tr>{{end}}</tbody></table><h2>Selected API call locations</h2><p>A finding at a location is not proof of correct algorithm, operation or parameters. These sixteen probes are not a full accuracy oracle.</p><table><thead><tr><th>Project</th><th>Source location</th><th>Observed rules</th></tr></thead><tbody>{{range .Rows}}{{$project := .ID}}{{range .Probes}}<tr><td>{{$project}}</td><td>{{.File}}:{{.Line}}</td><td>{{if .Rules}}{{range .Rules}}{{.}} {{end}}{{else}}No finding at this selected API location{{end}}</td></tr>{{end}}{{end}}</tbody></table></html>`))
		file, err := os.OpenFile(filepath.Join(output, "index.html"), os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		if err != nil {
			t.Fatal("HTML summary unavailable")
		}
		err = page.Execute(file, summary)
		closeErr := file.Close()
		if err != nil || closeErr != nil {
			t.Fatal("HTML summary failed")
		}
		t.Logf("Campaign report: %s/index.html", output)
	}
}

func assertCampaignConservation(t *testing.T, id string, findings []model.Finding) {
	t.Helper()
	var baseline struct {
		SchemaVersion  string `json:"schema_version"`
		RulesetVersion string `json:"ruleset_version"`
		Meaning        string `json:"meaning"`
		Modes          map[string]map[string][]struct {
			Rule string `json:"rule_id"`
			File string `json:"file"`
			Line int    `json:"line"`
		} `json:"modes"`
	}
	body, err := os.ReadFile("testdata/campaign_inventory_before_c8a.json")
	if err != nil {
		t.Fatal("conservation baseline unavailable")
	}
	d := json.NewDecoder(bytes.NewReader(body))
	d.DisallowUnknownFields()
	if d.Decode(&baseline) != nil || d.Decode(new(any)) != io.EOF || baseline.SchemaVersion != "1.0.0" || baseline.RulesetVersion != "1.9.0" {
		t.Fatal("conservation baseline invalid")
	}
	want, exists := baseline.Modes[parserBuildMode][id]
	if !exists {
		t.Fatal("conservation profile omitted")
	}
	for _, old := range want {
		// C9C adjudicates these exact pinned rows as declarations, not operations.
		// Keep the original checkpoint; source drift or a renewed false finding fails.
		if id == "jsonwebtoken" && adjudicatedJWTDeclaration(t, old.Rule, old.File, old.Line) {
			for _, current := range findings {
				if current.Location.File == old.File && current.Location.Line == old.Line {
					t.Fatal("adjudicated JWT declaration became operation evidence")
				}
			}
			continue
		}
		if id == "poco-crypto" && adjudicatedOpenSSLDescription(old.Rule, old.File, old.Line) {
			for _, current := range findings {
				if current.Location.File == old.File && current.Location.Line == old.Line {
					t.Fatal("adjudicated OpenSSL exception text became an operation")
				}
			}
			continue
		}
		preserved := false
		for _, current := range findings {
			if current.Location.File != old.File || current.Location.Line != old.Line {
				continue
			}
			if current.RuleID == old.Rule {
				preserved = true
			}
			if id == "poco-crypto" && old.Rule == "rsa" && old.File == "Crypto/src/RSAKeyImpl.cpp" && current.RuleID == cryptodb.OpenSSLRSASourceRule {
				expected := map[int]string{76: "context-construction", 84: "key-configuration-request", 319: "key-generation-request"}[old.Line]
				p := cryptodb.OpenSSLRSASourceParameters(current.SemanticFacts)
				if expected != "" && p.Valid && p.Role == expected && current.Use == expected && current.QuantumRisk == (expected == "key-generation-request") && current.Parameters != nil && current.Parameters.KeySizeBits == 0 && current.Parameters.EstimatedSecurityStrengthBits == 0 && current.Parameters.OperationConfidence != "HIGH" {
					preserved = true // A source-backed role replaces an overstated generic RSA use.
				}
			}
			// C8C3 reclassifies the unchanged owned HMACSHA1.TryHashData source site
			// as a dedicated static MAC, preserving its legacy digest/review status.
			if id == "aspnet-identity" && old.Rule == "hmac" && old.File == "src/Identity/Extensions.Core/src/Rfc6238AuthenticationService.cs" && old.Line == 52 && current.RuleID == "csharp-static-mac" {
				if current.Parameters == nil || current.Parameters.Digest != "SHA-1" || current.Parameters.Operation != model.OperationMessageAuthentication || current.Classical.Status != model.Yellow || current.Parameters.KeySizeBits != 0 || current.Parameters.AuthenticationTagBits != 0 || current.Parameters.EstimatedSecurityStrengthBits != 0 {
					t.Fatal("static-MAC replacement changed evidence authority")
				}
				preserved = true
			}
			// A previously over-attributed MAC is retained as a closed unresolved
			// candidate, never silently dropped or still presented as verified use.
			if id == "aspnet-identity" && old.Rule == "hmac" && current.RuleID == "csharp-unresolved-hmac-call" {
				if current.Confidence != "LOW" || current.Parameters == nil || current.Parameters.Operation != model.OperationUnknown || current.Parameters.Digest != "" || current.Parameters.KeySizeBits != 0 || current.Parameters.AuthenticationTagBits != 0 || current.Parameters.EstimatedSecurityStrengthBits != 0 {
					t.Fatal("unresolved replacement gained authority")
				}
				preserved = true
			}
		}
		if !preserved {
			t.Errorf("prior observation lost: project=%s rule=%s file=%s line=%d; adjudicate explicitly rather than dropping baseline", id, old.Rule, old.File, old.Line)
		}
	}
}

func adjudicatedOpenSSLDescription(rule, file string, line int) bool {
	if rule != "rsa" {
		return false
	}
	switch file {
	case "Crypto/src/EVPPKey.cpp":
		return line == 217 || line == 218
	case "Crypto/src/RSADigestEngine.cpp":
		return line == 83 || line == 138
	case "Crypto/src/RSAKeyImpl.cpp":
		return line == 87
	}
	return false
}

func adjudicatedJWTDeclaration(t *testing.T, rule, file string, line int) bool {
	t.Helper()
	type row struct {
		rule, file string
		line       int
		source     string
	}
	rows := []row{
		{"rsa", "lib/validateAsymmetricKey.js", 6, "'rsa': ['RS256', 'PS256', 'RS384', 'PS384', 'RS512', 'PS512'],"},
		{"ecc", "lib/validateAsymmetricKey.js", 11, "ES256: 'prime256v1',"},
		{"rsa", "sign.js", 14, "const SUPPORTED_ALGS = ['RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'HS256', 'HS384', 'HS512', 'none'];"},
		{"rsa", "verify.js", 11, "const PUB_KEY_ALGS = ['RS256', 'RS384', 'RS512'];"},
		{"rsa", "verify.js", 13, "const RSA_KEY_ALGS = ['RS256', 'RS384', 'RS512'];"},
	}
	for _, r := range rows {
		if rule == r.rule && file == r.file && line == r.line {
			b, err := os.ReadFile(filepath.Join(campaignRoot, "jsonwebtoken", "repo", r.file))
			lines := strings.Split(string(b), "\n")
			if err != nil || len(lines) < line || strings.TrimSpace(lines[line-1]) != r.source {
				t.Fatal("JWT declaration adjudication source drift")
			}
			return true
		}
	}
	return false
}

func readCampaignSnapshot(t *testing.T, spec campaignSpec) map[string][]byte {
	t.Helper()
	if !regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(spec.Commit) || !regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(spec.SnapshotSHA256) || len(spec.Files) > 129 || !sort.StringsAreSorted(spec.Files) {
		t.Fatal("invalid source identity")
	}
	root := filepath.Join(campaignRoot, spec.ID, "repo")
	var actual []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.Type()&os.ModeSymlink != 0 {
			return fs.ErrInvalid
		}
		if entry.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		actual = append(actual, filepath.ToSlash(rel))
		return nil
	})
	sort.Strings(actual)
	if err != nil || !reflect.DeepEqual(actual, spec.Files) {
		t.Fatal("source scope drift or symlink")
	}
	files := map[string][]byte{}
	total := 0
	digest := sha256.New() // test-only fixture identity
	private := regexp.MustCompile(`(?i)-----BEGIN [^-\r\n]*PRIVATE KEY-----`)
	for _, name := range spec.Files {
		if !fs.ValidPath(name) || strings.Contains(name, "\\") {
			t.Fatal("unsafe source path")
		}
		path := filepath.Join(root, filepath.FromSlash(name))
		info, err := os.Lstat(path)
		if err != nil || !info.Mode().IsRegular() || info.Size() > 512*1024 {
			t.Fatal("unsafe source file")
		}
		body, err := os.ReadFile(path)
		if err != nil || bytes.IndexByte(body, 0) >= 0 || private.Match(body) {
			t.Fatal("source failed admission")
		}
		total += len(body)
		if total > 8*1024*1024 {
			t.Fatal("snapshot budget exceeded")
		}
		files[name] = body
		digest.Write([]byte(name))
		digest.Write([]byte{0})
		digest.Write(body)
		digest.Write([]byte{0})
	}
	if total != spec.Bytes || hex.EncodeToString(digest.Sum(nil)) != spec.SnapshotSHA256 || len(files[spec.License]) < 100 {
		t.Fatal("snapshot or license drift")
	}
	return files
}
