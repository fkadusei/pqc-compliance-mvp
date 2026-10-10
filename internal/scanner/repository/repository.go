package repository

import (
	"bufio"
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/example/pqcscan/internal/cryptodb"
	"github.com/example/pqcscan/internal/detector"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

type Scanner struct{ DB cryptodb.Database }

func (s Scanner) Name() string { return "repository" }
func (s Scanner) Supports(t scanner.Target) bool {
	i, err := os.Stat(t.Path)
	return err == nil && i.IsDir()
}

var extensions = map[string]bool{".go": true, ".py": true, ".java": true, ".c": true, ".cc": true, ".cpp": true, ".h": true, ".hpp": true, ".cs": true, ".js": true, ".jsx": true, ".ts": true, ".tsx": true, ".rb": true, ".rs": true, ".conf": true, ".cnf": true, ".yaml": true, ".yml": true, ".json": true, ".toml": true, ".ini": true, ".properties": true, ".xml": true, ".txt": true, ".mod": true, ".sum": true, ".csproj": true, ".sh": true}
var keyExtensions = map[string]bool{".pem": true, ".key": true}
var keyContainerExtensions = map[string]bool{".p12": true, ".pfx": true, ".pkcs12": true, ".jks": true, ".keystore": true}
var ignoredExtensions = map[string]bool{".md": true, ".gitignore": true, ".pyc": true, ".sample": true, ".crt": true, ".cer": true, ".der": true}
var ignoredFiles = map[string]bool{"LICENSE": true, "Makefile": true, ".pqcscan-suppressions.json": true}
var skipped = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, "__pycache__": true, ".venv": true, "venv": true}

const maxFileBytes int64 = 2 * 1024 * 1024
const maxScanBytes int64 = 50 * 1024 * 1024

func (s Scanner) Scan(ctx context.Context, target scanner.Target) scanner.Result {
	var out scanner.Result
	if target.CaptureCoveragePaths {
		out.LocalCoveragePaths = &model.LocalCoveragePaths{
			SchemaVersion: model.LocalCoveragePathsSchemaVersion,
			Scope:         model.LocalCoveragePathsScope,
			Entries:       []model.LocalCoveragePath{},
		}
	}
	if err := ctx.Err(); err != nil {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: err.Error()})
		out.Coverage.FilesFailed++
		return out
	}
	canonicalRoot, err := filepath.EvalSymlinks(target.Path)
	if err != nil {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: "resolve root: " + err.Error()})
		out.Coverage.FilesFailed++
		return out
	}
	canonicalRoot, err = filepath.Abs(canonicalRoot)
	if err != nil {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: "absolute root: " + err.Error()})
		out.Coverage.FilesFailed++
		return out
	}
	unsupportedExtensions := map[string]bool{}
	var scannedBytes int64
	jsSources := map[string][]byte{}
	jsPaths := map[string]string{}
	var jsBytes int64
	err = filepath.WalkDir(target.Path, func(path string, d fs.DirEntry, err error) error {
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if err != nil {
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: err.Error()})
			return nil
		}
		if d.IsDir() && skipped[d.Name()] && path != target.Path {
			return filepath.SkipDir
		}
		if d.IsDir() {
			return nil
		}
		out.Coverage.FilesDiscovered++
		if isDependencyManifest(d.Name()) {
			out.Coverage.FilesSkipped++
			recordLocalCoveragePath(out.LocalCoveragePaths, target.Path, path, model.LocalCoverageManifestCandidate)
			return nil
		}
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "resolve path: " + resolveErr.Error()})
			return nil
		}
		resolved, resolveErr = filepath.Abs(resolved)
		if resolveErr != nil {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "absolute path: " + resolveErr.Error()})
			return nil
		}
		if !withinRoot(canonicalRoot, resolved) {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "resolved path escapes authorized repository root"})
			return nil
		}
		ext := strings.ToLower(filepath.Ext(path))
		if ignoredExtensions[ext] || ignoredFiles[d.Name()] {
			out.Coverage.FilesSkipped++
			kind := model.LocalCoverageIgnored
			if !certificateExtensions[ext] {
				out.Coverage.FilesIgnored++
			} else {
				kind = model.LocalCoverageCertificate
			}
			recordLocalCoveragePath(out.LocalCoveragePaths, target.Path, path, kind)
			return nil
		}
		if !extensions[ext] && !keyExtensions[ext] && !keyContainerExtensions[ext] {
			out.Coverage.FilesUnsupported++
			if ext == "" {
				ext = "[none]"
			}
			unsupportedExtensions[ext] = true
			return nil
		}
		info, infoErr := os.Stat(resolved)
		if infoErr != nil {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "stat resolved path: " + infoErr.Error()})
			return nil
		}
		if info.Size() > maxFileBytes {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: fmt.Sprintf("file exceeds %d-byte scan limit", maxFileBytes)})
			return nil
		}
		if scannedBytes+info.Size() > maxScanBytes {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: fmt.Sprintf("target exceeds %d-byte scan limit", maxScanBytes)})
			return nil
		}
		if keyContainerExtensions[ext] {
			if ctxErr := ctx.Err(); ctxErr != nil {
				return ctxErr
			}
			scannedBytes += info.Size()
			out.Coverage.FilesScanned++
			out.Findings = append(out.Findings, s.keyContainerFinding(target.Path, path))
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		javascript := ext == ".js" || ext == ".jsx"
		if javascript && (len(jsSources) >= detector.MaxJavaScriptModuleFiles || jsBytes+info.Size() > detector.MaxJavaScriptModuleBytes) {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "JavaScript module inspection budget exceeded"})
			return nil
		}
		f, err := os.Open(resolved)
		if err != nil {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: err.Error()})
			return nil
		}
		openedInfo, openedErr := f.Stat()
		if openedErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
			f.Close()
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "file changed between validation and open"})
			return nil
		}
		var findings []model.Finding
		var scanErr error
		var jsLines []string
		if javascript {
			if d.Type()&os.ModeSymlink != 0 {
				scanErr = errors.New("JavaScript module symlink is outside semantic inspection")
			} else {
				findings, jsLines, scanErr = s.readSource(ctx, target.Path, path, f, false)
			}
		} else {
			findings, scanErr = s.scanFile(ctx, target.Path, path, f, keyExtensions[ext])
		}
		if javascript && scanErr == nil {
			after, statErr := f.Stat()
			if statErr != nil || !os.SameFile(openedInfo, after) || after.Size() != openedInfo.Size() || !after.ModTime().Equal(openedInfo.ModTime()) {
				scanErr = errors.New("JavaScript source changed during inspection")
			}
		}
		closeErr := f.Close()
		if scanErr != nil {
			if errors.Is(scanErr, errReceiverAnalysis) {
				out.Findings = append(out.Findings, findings...)
			}
			if errors.Is(scanErr, context.Canceled) || errors.Is(scanErr, context.DeadlineExceeded) {
				return scanErr
			}
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: scanErr.Error()})
			return nil
		}
		if closeErr != nil {
			out.Coverage.FilesFailed++
			out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "close: " + closeErr.Error()})
			return nil
		}
		if ctxErr := ctx.Err(); ctxErr != nil {
			return ctxErr
		}
		if javascript && jsLines != nil {
			rel, relErr := filepath.Rel(target.Path, path)
			if relErr != nil {
				return relErr
			}
			name := filepath.ToSlash(rel)
			jsSources[name] = []byte(strings.Join(jsLines, "\n"))
			jsPaths[name] = path
			jsBytes += info.Size()
		}
		scannedBytes += info.Size()
		out.Coverage.FilesScanned++
		out.Findings = append(out.Findings, findings...)
		return nil
	})
	if err == nil {
		err = ctx.Err()
	}
	if err == nil && len(jsSources) > 0 {
		modules, moduleErr := detector.NewJavaScriptModules(ctx, jsSources)
		if moduleErr != nil {
			if ctx.Err() != nil {
				err = ctx.Err()
			} else {
				out.Coverage.FilesScanned -= len(jsSources)
				out.Coverage.FilesFailed += len(jsSources)
				out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: "JavaScript module context could not be safely inspected"})
			}
		} else {
			invalid := map[string]bool{}
			for _, name := range modules.InvalidFiles() {
				invalid[name] = true
				out.Coverage.FilesScanned--
				out.Coverage.FilesFailed++
				out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: jsPaths[name], Message: "JavaScript module syntax is outside bounded inspection"})
			}
			var names []string
			for name := range jsSources {
				names = append(names, name)
			}
			sort.Strings(names)
			for _, name := range names {
				if invalid[name] {
					continue
				}
				findings, scanErr := s.scanLines(ctx, target.Path, jsPaths[name], strings.Split(string(jsSources[name]), "\n"), modules.Analyzer(name))
				if scanErr != nil {
					err = scanErr
					break
				}
				out.Findings = append(out.Findings, findings...)
			}
		}
	}
	if err == nil {
		err = ctx.Err()
	}
	if err != nil {
		out.Errors = append(out.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: err.Error()})
		out.Coverage.FilesFailed++
		if ctx.Err() != nil {
			out.Findings = nil
			out.Components = nil
		}
	}
	out.Findings = deduplicateFindings(out.Findings)
	for ext := range unsupportedExtensions {
		out.Coverage.UnsupportedExtensions = append(out.Coverage.UnsupportedExtensions, ext)
	}
	sort.Strings(out.Coverage.UnsupportedExtensions)
	sort.Slice(out.Findings, func(i, j int) bool {
		a, b := out.Findings[i], out.Findings[j]
		if a.Location.File == b.Location.File {
			return a.Location.Line < b.Location.Line
		}
		return a.Location.File < b.Location.File
	})
	byFile := map[string]map[string]bool{}
	for _, f := range out.Findings {
		if byFile[f.Location.File] == nil {
			byFile[f.Location.File] = map[string]bool{}
		}
		byFile[f.Location.File][f.Algorithm] = true
	}
	for p, algs := range byFile {
		var a []string
		for v := range algs {
			a = append(a, v)
		}
		sort.Strings(a)
		out.Components = append(out.Components, model.Component{Name: filepath.Base(p), Type: "source-file", Path: p, Algorithms: a})
	}
	sort.Slice(out.Components, func(i, j int) bool { return out.Components[i].Path < out.Components[j].Path })
	if out.LocalCoveragePaths != nil {
		out.LocalCoveragePaths.TotalSkipped = out.Coverage.FilesSkipped
		out.LocalCoveragePaths.TotalIgnored = out.Coverage.FilesIgnored
		sort.Slice(out.LocalCoveragePaths.Entries, func(i, j int) bool {
			return out.LocalCoveragePaths.Entries[i].Path < out.LocalCoveragePaths.Entries[j].Path
		})
	}
	return out
}

var certificateExtensions = map[string]bool{".crt": true, ".cer": true, ".der": true}

func isDependencyManifest(name string) bool {
	lower := strings.ToLower(name)
	return lower == "package-lock.json" || lower == "go.mod" || lower == "package.json" || lower == "pyproject.toml" || lower == "pom.xml" || lower == "build.gradle" || lower == "build.gradle.kts" || lower == "cargo.toml" || strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".csproj")
}

func (s Scanner) keyContainerFinding(root, path string) model.Finding {
	rel, _ := filepath.Rel(root, path)
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%s", rel, "private-key-container-marker")))
	return model.Finding{
		ID:           fmt.Sprintf("%x", sum[:8]),
		RuleID:       "private-key-container-marker",
		RuleVersion:  s.DB.Version,
		Scanner:      s.Name(),
		Category:     "sensitive-key-material",
		Algorithm:    "Cryptographic key container (content not inspected)",
		Use:          "private-key-storage",
		Status:       model.Gray,
		Confidence:   "MEDIUM",
		Detector:     "key-container-extension-v1",
		EvidenceKind: "marker",
		Location:     model.Location{File: filepath.ToSlash(rel)},
		Evidence:     "Cryptographic key container detected by file type. Its content was deliberately not opened, decrypted, or collected.",
		Remediation:  "Obtain authorized metadata from the owning keystore, KMS, HSM, or certificate-management system. If the container holds repository-managed private keys, remove them and rotate affected credentials.",
	}
}

func deduplicateFindings(findings []model.Finding) []model.Finding {
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.Location.File != b.Location.File {
			return a.Location.File < b.Location.File
		}
		if a.RuleID != b.RuleID {
			return a.RuleID < b.RuleID
		}
		return a.Location.Line < b.Location.Line
	})

	var out []model.Finding
	for _, finding := range findings {
		if cryptodb.IsGoResticSourceRule(finding.RuleID) {
			out = append(out, finding)
			continue
		}
		if finding.RuleID == cryptodb.OpenSSLRSASourceRule || finding.RuleID == cryptodb.JavaScriptJWTRule || finding.RuleID == cryptodb.JavaScriptWebCryptoRule || finding.RuleID == "java-hash-factory" || finding.RuleID == "java-secret-key-factory" || finding.RuleID == "go-rsa-signature" || finding.RuleID == cryptodb.GoRandomReadRule || finding.RuleID == cryptodb.GoConstantTimeCompareRule || finding.RuleID == cryptodb.GoCTRSourceRule || finding.RuleID == "csharp-static-mac" || finding.RuleID == "csharp-static-hash" {
			out = append(out, finding)
			continue
		}
		if cryptodb.CSharpConstructionParameters(finding.SemanticFacts).Valid {
			out = append(out, finding)
			continue
		}
		if finding.RuleID == "csharp-pbkdf2" {
			out = append(out, finding) // Ordinal-bearing per-call identity; never line-merge parameters.
			continue
		}
		merged := false
		for i := len(out) - 1; i >= 0; i-- {
			candidate := &out[i]
			if candidate.Location.File != finding.Location.File || candidate.RuleID != finding.RuleID || candidate.Use != finding.Use {
				continue
			}
			if sameObservation(*candidate, finding) || observationBelongsToSemanticCall(*candidate, finding) {
				mergeFinding(candidate, finding)
				merged = true
				break
			}
		}
		if !merged {
			out = append(out, finding)
		}
	}
	for i := range out {
		sort.Slice(out[i].Locations, func(a, b int) bool {
			if out[i].Locations[a].File == out[i].Locations[b].File {
				return out[i].Locations[a].Line < out[i].Locations[b].Line
			}
			return out[i].Locations[a].File < out[i].Locations[b].File
		})
		if len(out[i].Locations) < 2 {
			out[i].Locations = nil
		}
	}
	return out
}

func sameObservation(a, b model.Finding) bool {
	return a.Location == b.Location && normalizedEvidence(a.Evidence) == normalizedEvidence(b.Evidence)
}

func observationBelongsToSemanticCall(a, b model.Finding) bool {
	semantic, observation := a, b
	if len(semantic.SemanticFacts) == 0 && len(observation.SemanticFacts) > 0 {
		semantic, observation = observation, semantic
	}
	if len(semantic.SemanticFacts) == 0 || len(observation.SemanticFacts) > 0 || observation.Location.Line < semantic.Location.Line {
		return false
	}
	evidence := normalizedEvidence(observation.Evidence)
	if evidence == "" {
		return false
	}
	for _, fact := range semantic.SemanticFacts {
		if strings.Contains(normalizedEvidence(fact), evidence) {
			return true
		}
	}
	return false
}

func normalizedEvidence(value string) string {
	return strings.ToLower(strings.Join(strings.Fields(strings.TrimSpace(value)), " "))
}

func mergeFinding(target *model.Finding, observation model.Finding) {
	locations := append([]model.Location{target.Location}, target.Locations...)
	locations = append(locations, observation.Location)
	locations = append(locations, observation.Locations...)
	locations = uniqueLocations(locations)
	if len(target.SemanticFacts) == 0 && len(observation.SemanticFacts) > 0 {
		observation.Locations = locations
		*target = observation
		return
	}
	target.Locations = locations
	target.SemanticFacts = appendUniqueStrings(target.SemanticFacts, observation.SemanticFacts...)
}

func uniqueLocations(locations []model.Location) []model.Location {
	var out []model.Location
	seen := map[model.Location]bool{}
	for _, location := range locations {
		if !seen[location] {
			out = append(out, location)
			seen[location] = true
		}
	}
	return out
}

func appendUniqueStrings(existing []string, values ...string) []string {
	seen := map[string]bool{}
	for _, value := range existing {
		seen[value] = true
	}
	for _, value := range values {
		if value != "" && !seen[value] {
			existing = append(existing, value)
			seen[value] = true
		}
	}
	return existing
}

func (s Scanner) scanFile(ctx context.Context, root, path string, r io.Reader, keyFile bool) ([]model.Finding, error) {
	findings, lines, err := s.readSource(ctx, root, path, r, keyFile)
	if err != nil || lines == nil {
		return findings, err
	}
	return s.scanLines(ctx, root, path, lines, detector.ForSource(path, []byte(strings.Join(lines, "\n"))))
}

func (s Scanner) readSource(ctx context.Context, root, path string, r io.Reader, keyFile bool) ([]model.Finding, []string, error) {
	var findings []model.Finding
	scan := bufio.NewScanner(r)
	scan.Buffer(make([]byte, 64*1024), 1024*1024)
	line := 0
	var lines []string
	if !keyFile {
		lines = []string{}
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	for scan.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, nil, err
		}
		line++
		text := scan.Text()
		if strings.ContainsRune(text, '\x00') {
			return findings, nil, errors.New("binary content detected")
		}
		upper := strings.ToUpper(text)
		if strings.Contains(upper, "BEGIN ") && strings.Contains(upper, "PRIVATE KEY") {
			return append(findings, s.keyMarkerFinding(root, path, line, upper)), nil, nil
		}
		if keyFile {
			continue
		}
		lines = append(lines, text)
	}
	if scan.Err() != nil {
		return findings, nil, fmt.Errorf("read file: %w", scan.Err())
	}
	if err := ctx.Err(); err != nil {
		return nil, nil, err
	}
	return findings, lines, nil
}

func (s Scanner) scanLines(ctx context.Context, root, path string, lines []string, analyzer detector.Analyzer) ([]model.Finding, error) {
	incomplete := false
	if bounded, ok := analyzer.(detector.AnalysisBudget); ok && bounded.BudgetExceeded() {
		incomplete = true
	}
	var findings []model.Finding
	ext := strings.ToLower(filepath.Ext(path))
	if (ext == ".java" || ext == ".cs") && detector.UnverifiedPatternFallback(analyzer) {
		return nil, errors.New("source syntax could not be safely inspected")
	}
	for i, text := range lines {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		line := i + 1
		analyzed := analyzer.Analyze(line, text)
		if analyzed.Searchable == "" {
			continue
		}
		matchText := analyzed.Searchable
		if len(analyzed.Facts) > 0 {
			matchText += " " + strings.Join(analyzed.Facts, " ")
		}
		for _, rule := range s.DB.Rules {
			if cryptodb.IsGoResticSourceRule(rule.ID) {
				versioned, ok := analyzer.(detector.RuleDetector)
				if !ok || ext != ".go" || versioned.DetectorForRule(line, rule.ID) != "go-ast-v7" {
					continue
				}
			}
			if rule.ID == "go-rsa-signature" && (ext != ".go" || analyzed.Detector != "go-ast-v4") {
				continue
			}
			if (rule.ID == "csharp-static-mac" || rule.ID == "csharp-static-hash") && (ext != ".cs" || analyzed.Detector != "csharp-tree-sitter-v9" && analyzed.Detector != "csharp-lexical-v9") {
				continue
			}
			if ext == ".cs" && (analyzed.Detector == "csharp-tree-sitter-v9" || analyzed.Detector == "csharp-lexical-v9") {
				if filter, ok := analyzer.(detector.ConstructionFilter); ok {
					for ordinal, fact := range filter.ConstructionFacts(line, rule.ID) {
						cfg := cryptodb.CSharpConstructionParameters([]string{fact})
						if !cfg.Valid || cfg.Rule != rule.ID || !rule.Matches(fact) {
							continue
						}
						rel, _ := filepath.Rel(root, path)
						use, confidence, status, risk := "factory-observation", "MEDIUM", rule.Status, rule.QuantumRisk
						if cfg.Rule == "rsa" && cfg.KeyBits > 0 {
							use = "key-generation-request"
						}
						if cfg.Invalid {
							use = "invalid-factory-observation"
						}
						if !cfg.Owned {
							use, confidence, status, risk = "unresolved-operation-observation", "LOW", model.Gray, false
						}
						sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:construction:%d", rel, line, rule.ID, ordinal)))
						findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: rule.Algorithm, Use: use, QuantumRisk: risk, Status: status, Confidence: confidence, Detector: analyzed.Detector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: remediation(rule)})
					}
				}
			}
			if rule.ID == "csharp-pbkdf2" && (ext != ".cs" || analyzed.Detector != "csharp-tree-sitter-v9" && analyzed.Detector != "csharp-lexical-v9") {
				continue
			}
			if (rule.ID == "csharp-hash-factory" || rule.ID == "csharp-crypto-rng") && (ext != ".cs" || analyzed.Detector != "csharp-tree-sitter-v9" && analyzed.Detector != "csharp-lexical-v9") {
				continue
			}
			if rule.ID == "csharp-unresolved-hmac-call" && (ext != ".cs" || analyzed.Detector != "csharp-tree-sitter-v9" && analyzed.Detector != "csharp-lexical-v9") {
				continue
			}
			ruleDetector := analyzed.Detector
			if versioned, ok := analyzer.(detector.RuleDetector); ok && (rule.ID == cryptodb.OpenSSLRSASourceRule || rule.ID == cryptodb.JavaScriptJWTRule || rule.ID == cryptodb.JavaScriptWebCryptoRule || rule.ID == "java-hash-factory" || rule.ID == "java-secret-key-factory" || rule.ID == cryptodb.GoRandomReadRule || rule.ID == cryptodb.GoConstantTimeCompareRule || rule.ID == cryptodb.GoCTRSourceRule) {
				ruleDetector = versioned.DetectorForRule(line, rule.ID)
			}
			if (rule.ID == cryptodb.GoRandomReadRule || rule.ID == cryptodb.GoConstantTimeCompareRule) && (ext != ".go" || ruleDetector != "go-ast-v5") {
				continue
			}
			if rule.ID == cryptodb.GoCTRSourceRule && (ext != ".go" || ruleDetector != "go-ast-v6") {
				continue
			}
			if (rule.ID == "java-mac-factory" || rule.ID == "java-key-generator-factory") &&
				(ext != ".java" || analyzed.Detector != "java-tree-sitter-v4" && analyzed.Detector != "java-lexical-v4") {
				continue // Existing Java factory rules retain their v4 collector identity.
			}
			if (rule.ID == "java-hash-factory" || rule.ID == "java-secret-key-factory") &&
				(ext != ".java" || ruleDetector != "java-tree-sitter-v5" && ruleDetector != "java-lexical-v5") {
				continue // These markers require the exact reviewed Java admission path.
			}
			ruleLine, ruleText := analyzed, matchText
			if rule.ID == cryptodb.JavaScriptJWTRule && (ext != ".js" && ext != ".jsx" || ruleDetector != "javascript-tree-sitter-v4" && ruleDetector != "javascript-lexical-v4") {
				continue
			}
			if rule.ID == cryptodb.JavaScriptWebCryptoRule && (ext != ".js" && ext != ".jsx" && ext != ".ts" && ext != ".tsx" || ruleDetector != "javascript-tree-sitter-v5" && ruleDetector != "javascript-lexical-v5" && ruleDetector != "typescript-tree-sitter-v2" && ruleDetector != "typescript-lexical-v2") {
				continue
			}
			if rule.ID == cryptodb.OpenSSLRSASourceRule && (ext != ".c" && ext != ".h" && ext != ".cc" && ext != ".cpp" && ext != ".hpp" || ruleDetector != "c-tree-sitter-v2" && ruleDetector != "cpp-tree-sitter-v2" && ruleDetector != "c-family-lexical-v2") {
				continue
			}
			ruleLine.Detector = ruleDetector
			if rule.ID == "csharp-unresolved-hmac-call" {
				ruleLine.Confidence = "LOW"
			}
			if filter, ok := analyzer.(detector.RuleFilter); ok {
				if !filter.AllowsRule(line, rule.ID) {
					continue
				}
				if facts, restricted := filter.RuleFacts(line, rule.ID); restricted {
					ruleLine.Facts = facts
					ruleLine.Searchable = strings.Join(facts, " ")
					ruleText = ruleLine.Searchable
				}
			}
			if !rule.Matches(ruleText) {
				continue
			}
			if rule.ID == cryptodb.OpenSSLRSASourceRule {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.OpenSSLRSASourceParameters([]string{fact})
					if !p.Valid {
						continue
					}
					confidence := "LOW"
					if p.Role == "key-generation-request" {
						confidence = "MEDIUM"
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: p.Label, Use: p.Role, QuantumRisk: p.QuantumRisk, Status: model.Gray, Confidence: confidence, Detector: ruleDetector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: "Confirm the selected build path, actual generated key and its size; construction/configuration alone does not establish key generation or runtime protection."})
				}
				continue
			}
			if rule.ID == cryptodb.JavaScriptJWTRule {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.JWTSourceParameters([]string{fact})
					if !p.Valid {
						continue
					}
					use, confidence := p.Role+"-source-observation", "MEDIUM"
					switch p.Role {
					case "signing-factory":
						use, confidence = "signing-factory-observation", "LOW"
					case "verification-factory":
						use, confidence = "verification-factory-observation", "LOW"
					case "unresolved":
						use, confidence = "unresolved-operation-observation", "LOW"
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: p.Label, Use: use, QuantumRisk: p.QuantumRisk, Status: model.Gray, Confidence: confidence, Detector: ruleDetector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: "Resolve actual algorithm, key and verification context; source requests do not prove runtime protection or validate a token."})
				}
				continue
			}
			if rule.ID == cryptodb.JavaScriptWebCryptoRule {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.WebCryptoSourceParameters([]string{fact})
					if !p.Valid {
						continue
					}
					use, confidence := p.Role, "MEDIUM"
					if p.Role == "key-generation-request" || p.Role == "key-import-request" || p.Role == "unresolved" {
						confidence = "LOW"
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: p.Label, Use: use, QuantumRisk: p.QuantumRisk, Status: model.Gray, Confidence: confidence, Detector: ruleDetector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: "Resolve actual key algorithm, parameters, use and runtime behavior; source requests do not establish key strength or protection."})
				}
				continue
			}
			if rule.ID == "java-hash-factory" || rule.ID == "java-secret-key-factory" {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.JavaJCAFactoryParameters([]string{fact})
					if !p.Valid || (p.Type == "MessageDigest") != (rule.ID == "java-hash-factory") {
						continue
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: p.Label, Use: "factory-observation", Status: model.Gray, Confidence: "MEDIUM", Detector: ruleLine.Detector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: "Resolve the selected provider, actual operation and parameters; a factory request is not runtime or key-strength proof."})
				}
				continue
			}
			if rule.ID == "go-rsa-signature" {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.GoRSASignatureParameters([]string{fact})
					if !p.Valid {
						continue
					}
					use, confidence := p.Role+"-source-observation", "HIGH"
					if p.Role == "unresolved" {
						use, confidence = "unresolved-operation-observation", "LOW"
					} else if p.Raw {
						use = "raw-" + use
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: "RSA", Use: use, QuantumRisk: true, Status: model.Red, Confidence: confidence, Detector: ruleLine.Detector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: "Resolve actual key strength, declared signature parameters and runtime context; plan PQC migration for quantum-vulnerable RSA."})
				}
				continue
			}
			if cryptodb.IsGoResticSourceRule(rule.ID) {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.GoResticSourceParameters(rule.ID, fact)
					if !p.Valid || !rule.Matches(fact) {
						continue
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version,
						Scanner: s.Name(), Category: rule.Category, Algorithm: p.Algorithm, Use: p.Role, Status: model.Gray,
						Confidence: "HIGH", Detector: "go-ast-v7", EvidenceKind: "code", SemanticFacts: []string{fact}, Evidence: fact,
						Location:    model.Location{File: filepath.ToSlash(rel), Line: line},
						Remediation: "Review actual implementation, build, purpose and runtime parameters; an API source observation is not cryptographic protection or action authority."})
				}
				continue
			}
			if rule.ID == cryptodb.GoRandomReadRule || rule.ID == cryptodb.GoConstantTimeCompareRule || rule.ID == cryptodb.GoCTRSourceRule {
				rel, _ := filepath.Rel(root, path)
				for ordinal, fact := range ruleLine.Facts {
					p := cryptodb.GoSourceCallParameters(rule.ID, fact)
					if !p.Valid || !rule.Matches(fact) {
						continue
					}
					remedy := "Confirm the output purpose, runtime entropy source and actual use; a source read does not prove key or nonce quality."
					if rule.ID == cryptodb.GoConstantTimeCompareRule {
						remedy = "Confirm equal-length handling, surrounding verification logic and runtime use; this API call alone does not prove secure authentication."
					}
					if rule.ID == cryptodb.GoCTRSourceRule {
						remedy = "Confirm the actual block algorithm, key, IV uniqueness, authentication and runtime direction; a CTR source call alone does not prove safe encryption."
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: p.Algorithm, Use: p.Role, QuantumRisk: false, Status: model.Gray, Confidence: "HIGH", Detector: ruleDetector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: remedy})
				}
				continue
			}
			if rule.ID == "aes-block" && strings.Contains(strings.ToLower(ruleText), "aes.create(") && ext != ".cs" {
				continue
			}
			if rule.ID == "hmac" && (strings.Contains(ruleText, "parameter-provenance=bounded-csharp-hmac-receiver-v1") || strings.Contains(ruleText, "parameter-provenance=bounded-csharp-hmac-v1")) &&
				(ext != ".cs" || analyzed.Detector != "csharp-tree-sitter-v9" && analyzed.Detector != "csharp-lexical-v9") {
				continue // This normalized receiver call requires exact C8A admission.
			}
			rel, _ := filepath.Rel(root, path)
			if rule.ID == "csharp-static-mac" || rule.ID == "csharp-static-hash" {
				for ordinal, fact := range ruleLine.Facts {
					cfg := cryptodb.CSharpStaticParameters([]string{fact})
					if !cfg.Valid || cfg.Rule != rule.ID {
						continue
					}
					use, confidence, algorithm := rule.Use, "MEDIUM", rule.Algorithm
					if !cfg.Source {
						use, confidence = "unresolved-operation-observation", "LOW"
					}
					if rule.ID == "csharp-static-hash" && cfg.Digest != "" {
						algorithm = cfg.Digest
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: algorithm, Use: use, QuantumRisk: false, Status: model.Gray, Confidence: confidence, Detector: analyzed.Detector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: remediation(rule)})
				}
				continue
			}
			if rule.ID == "csharp-pbkdf2" {
				for ordinal, fact := range ruleLine.Facts {
					_, _, invalid, valid := cryptodb.CSharpPBKDF2Parameters([]string{fact})
					if !valid {
						continue
					}
					algorithm := "PBKDF2"
					if invalid {
						algorithm = "PBKDF2 (invalid iteration literal)"
					}
					use, confidence := rule.Use, "MEDIUM"
					if strings.Contains(fact, "; role=unresolved-call;") {
						use, confidence = "unresolved-operation-observation", "LOW"
					}
					sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s:%d", rel, line, rule.ID, ordinal)))
					findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: algorithm, Use: use, QuantumRisk: rule.QuantumRisk, Status: rule.Status, Confidence: confidence, Detector: ruleLine.Detector, EvidenceKind: "code", SemanticFacts: []string{fact}, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: fact, Remediation: remediation(rule)})
				}
				continue
			}
			algorithm := rule.Algorithm
			use := rule.Use
			if rule.ID == "csharp-hash-factory" {
				if digest := cryptodb.CSharpHashFactoryDigest(ruleLine.Facts); digest != "" {
					algorithm = digest + " (hash factory)"
				}
				if len(ruleLine.Facts) > 1 {
					for _, fact := range ruleLine.Facts {
						digest := cryptodb.CSharpHashFactoryDigest([]string{fact})
						if digest == "MD5" || digest == "SHA-1" {
							algorithm = "Co-located weak hash factory selections"
							break
						}
					}
				}
			}
			if rule.ID == "csharp-crypto-rng" {
				if strings.Contains(ruleText, "factory-observation") {
					use = "factory-observation"
				}
				if strings.Contains(ruleText, "receiver-unresolved") {
					use = "unresolved-operation-observation"
					ruleLine.Confidence = "LOW"
				}
			}
			if rule.ID == "hmac" && (ext == ".java" || ext == ".cs") && strings.Contains(ruleLine.Searchable, "; factory-observation") {
				use = "factory-observation"
				if ext == ".cs" && (analyzed.Detector == "csharp-tree-sitter-v9" || analyzed.Detector == "csharp-lexical-v9") && len(ruleLine.Facts) > 1 {
					legacy := false
					for _, fact := range ruleLine.Facts {
						if fact == "HMACMD5(); factory-observation; parameter-provenance=bounded-csharp-hmac-v1" {
							algorithm = "Co-located weak MAC factory selections"
							break
						}
						legacy = legacy || fact == "HMACSHA1(); factory-observation"
					}
					if legacy && algorithm != "Co-located weak MAC factory selections" {
						algorithm = "Co-located legacy MAC factory selections"
					}
				}
			}
			if ext == ".cs" && (rule.ID == "hmac" || rule.ID == "csharp-crypto-rng") && (analyzed.Detector == "csharp-tree-sitter-v9" || analyzed.Detector == "csharp-lexical-v9") && use != "factory-observation" && use != "unresolved-operation-observation" {
				if strings.Contains(ruleText, "; receiver-basis=field") {
					use = "field-source-observation"
					ruleLine.Confidence = "MEDIUM"
				}
				if strings.Contains(ruleText, "; receiver-access=conditional") {
					use = "conditional-source-observation"
					ruleLine.Confidence = "MEDIUM"
				}
			}
			if rule.ID == "java-key-generator-factory" {
				if len(ruleLine.Facts) > 1 {
					algorithm = "Multiple key factory configurations"
				}
				selector, _ := cryptodb.JavaFactoryConfiguration(ruleLine.Facts)
				if label := cryptodb.JavaFactoryAlgorithmLabel(selector); label != "" {
					algorithm = label
				}
			}
			sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", rel, line, rule.ID)))
			evidence := strings.TrimSpace(ruleLine.Searchable)
			if len(evidence) > 160 {
				evidence = evidence[:160] + "…"
			}
			findings = append(findings, model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: rule.ID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: rule.Category, Algorithm: algorithm, Use: use, QuantumRisk: rule.QuantumRisk, Status: rule.Status, Confidence: ruleLine.Confidence, Detector: ruleLine.Detector, EvidenceKind: ruleLine.Kind, SemanticFacts: ruleLine.Facts, Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: evidence, Remediation: remediation(rule)})
		}
	}
	if incomplete {
		return findings, errReceiverAnalysis
	}
	return findings, nil
}

var errReceiverAnalysis = errors.New("bounded source receiver analysis could not complete within its supported format or budget; retained observations are partial")

func withinRoot(root, path string) bool {
	rel, err := filepath.Rel(root, path)
	return err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (s Scanner) keyMarkerFinding(root, path string, line int, marker string) model.Finding {
	rel, _ := filepath.Rel(root, path)
	ruleID, algorithm, status, risk := "private-key-marker", "Unknown private key", model.Gray, false
	if strings.Contains(marker, "RSA PRIVATE KEY") {
		ruleID, algorithm, status, risk = "rsa-private-key-marker", "RSA private key", model.Red, true
	}
	sum := sha256.Sum256([]byte(fmt.Sprintf("%s:%d:%s", rel, line, ruleID)))
	return model.Finding{ID: fmt.Sprintf("%x", sum[:8]), RuleID: ruleID, RuleVersion: s.DB.Version, Scanner: s.Name(), Category: "sensitive-key-material", Algorithm: algorithm, Use: "private-key-storage", QuantumRisk: risk, Status: status, Confidence: "HIGH", Detector: "private-key-header-v1", EvidenceKind: "marker", Location: model.Location{File: filepath.ToSlash(rel), Line: line}, Evidence: "Private-key header marker detected; key body was not collected.", Remediation: "Remove private keys from repositories and rotate any non-synthetic exposed key."}
}
func remediation(r cryptodb.Rule) string {
	switch r.ID {
	case "java-mac-factory", "java-key-generator-factory":
		return "Resolve the factory's algorithm, configuration and real operation context; availability or construction alone does not prove safe cryptographic use."
	case "aes-block", "gcm-block":
		return "Resolve the block algorithm, mode, key parameters and authenticated-encryption usage before assessing safety; constructor presence alone is insufficient."
	case "md5", "des", "triple-des", "rc4", "aes-ecb", "legacy-tls":
		return "Replace this disallowed construction with an approved algorithm or protocol profile and validate interoperability before removal."
	case "sha1":
		return "Identify the operation context and migrate new cryptographic protection away from SHA-1; isolate any explicitly allowed legacy verification."
	case "aes-cbc":
		return "Verify an approved integrity construction, unpredictable IV generation, and key handling; prefer an approved authenticated-encryption mode where possible."
	case "pbkdf2", "csharp-pbkdf2":
		return "Record the password purpose, salt source, PRF, and iteration count; enforce an organization-calibrated work factor and migrate weak configurations."
	case "insecure-rng":
		return "Replace the general-purpose PRNG with the platform cryptographic random generator and rotate any affected keys, tokens, nonces, or salts."
	case "static-nonce":
		return "Generate nonces and IVs according to the selected mode's uniqueness or unpredictability requirements; rotate affected keys if reuse may have occurred."
	case "hmac":
		return "Confirm the approved hash, key strength, tag length, protocol binding, and constant-time verification behavior."
	case "dsa", "diffie-hellman":
		return "Record parameter sizes and operation context, remediate any sub-112-bit strength, and plan PQC migration for quantum-vulnerable use."
	}
	if r.QuantumRisk {
		return "Inventory the use, confirm protocol context, and plan migration to an approved PQC or hybrid construction."
	}
	return "Retain in the CBOM and validate key size, mode, and implementation policy."
}
