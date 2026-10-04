package manifest

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/scanner"
)

const maxManifestBytes int64 = 2 * 1024 * 1024

var skippedDirectories = map[string]bool{".git": true, "node_modules": true, "vendor": true, "dist": true, "build": true, "__pycache__": true, ".venv": true, "venv": true}

type Scanner struct{}

func (Scanner) Name() string { return "manifest" }
func (Scanner) Supports(target scanner.Target) bool {
	info, err := os.Stat(target.Path)
	return err == nil && info.IsDir()
}

type dependency struct{ Name, Version, Ecosystem, Scope, Type string }

func (s Scanner) Scan(ctx context.Context, target scanner.Target) scanner.Result {
	result := scanner.Result{Components: []model.Component{}, Errors: []model.ScanError{}}
	var rootManifest, rootLock []byte
	root, err := filepath.EvalSymlinks(target.Path)
	if err != nil {
		result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: "resolve root: " + err.Error()})
		return result
	}
	root, err = filepath.Abs(root)
	if err != nil {
		result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: "absolute root: " + err.Error()})
		return result
	}
	err = filepath.WalkDir(target.Path, func(path string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: walkErr.Error()})
			return nil
		}
		if entry.IsDir() && skippedDirectories[entry.Name()] && path != target.Path {
			return filepath.SkipDir
		}
		if entry.IsDir() || !isManifest(entry.Name()) {
			return nil
		}
		result.Coverage.ManifestsDiscovered++
		select {
		case <-ctx.Done():
			result.Coverage.ManifestsFailed++
			return ctx.Err()
		default:
		}
		resolved, resolveErr := filepath.EvalSymlinks(path)
		if resolveErr != nil {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "resolve path: " + resolveErr.Error()})
			return nil
		}
		resolved, resolveErr = filepath.Abs(resolved)
		if resolveErr != nil || !withinRoot(root, resolved) {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "resolved path escapes authorized repository root"})
			return nil
		}
		info, statErr := os.Stat(resolved)
		if statErr != nil {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: statErr.Error()})
			return nil
		}
		if info.Size() > maxManifestBytes {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: fmt.Sprintf("manifest exceeds %d-byte limit", maxManifestBytes)})
			return nil
		}
		if !info.Mode().IsRegular() {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "manifest is not a regular file"})
			return nil
		}
		file, openErr := os.Open(resolved)
		if openErr != nil {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: openErr.Error()})
			return nil
		}
		openedInfo, openedErr := file.Stat()
		if openedErr != nil || !openedInfo.Mode().IsRegular() || !os.SameFile(info, openedInfo) {
			file.Close()
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "manifest changed between validation and open"})
			return nil
		}
		limited := &io.LimitedReader{R: file, N: maxManifestBytes + 1}
		body, readErr := io.ReadAll(limited)
		closeErr := file.Close()
		if readErr != nil || int64(len(body)) > maxManifestBytes {
			result.Coverage.ManifestsFailed++
			if readErr == nil {
				readErr = fmt.Errorf("manifest exceeds %d-byte read limit", maxManifestBytes)
			}
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: readErr.Error()})
			return nil
		}
		if closeErr != nil {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: closeErr.Error()})
			return nil
		}
		if bytes.Contains(body, []byte("-----BEGIN ")) && bytes.Contains(body, []byte("PRIVATE KEY-----")) {
			result.Coverage.ManifestsFailed++
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "private material marker in dependency manifest; parsing refused"})
			return nil
		}
		var buildContext []model.Component
		var deps []dependency
		var parseErr error
		if strings.HasSuffix(strings.ToLower(entry.Name()), ".csproj") {
			buildContext, parseErr = declaredDotNetContext(ctx, body)
		}
		if parseErr == nil {
			deps, parseErr = parseWithContext(ctx, entry.Name(), bytes.NewReader(body))
		}
		if parseErr != nil {
			result.Coverage.ManifestsFailed++
			message := "dependency manifest is malformed or unsupported"
			if strings.EqualFold(entry.Name(), "package-lock.json") {
				message = errNPMLock.Error()
			} else if strings.EqualFold(entry.Name(), "package.json") {
				message = errNPMManifest.Error()
			}
			result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: message})
			return nil
		}
		for index := range deps {
			dep := &deps[index]
			dep.Version = strings.TrimSpace(dep.Version)
			dep.Scope = strings.TrimSpace(dep.Scope)
			if recognized(dep.Ecosystem, dep.Name) && (!safeDeclaredVersion(dep.Version) || !safeDeclaredName(dep.Ecosystem, dep.Name) || !safeDependencyScope(*dep)) {
				result.Coverage.ManifestsFailed++
				result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: path, Message: "dependency metadata uses unsupported opaque or sensitive reference syntax"})
				return nil
			}
		}
		rel, _ := filepath.Rel(target.Path, path)
		for _, component := range buildContext {
			component.Path = filepath.ToSlash(rel)
			result.Components = append(result.Components, component)
		}
		if target.RequireNPMReconciliation && entry.Type()&os.ModeSymlink == 0 {
			switch filepath.ToSlash(rel) {
			case "package.json":
				rootManifest = append([]byte(nil), body...)
			case "package-lock.json":
				rootLock = append([]byte(nil), body...)
			}
		}
		for _, dep := range deps {
			if !recognized(dep.Ecosystem, dep.Name) {
				continue
			}
			kind := dep.Type
			if kind == "" {
				kind = "crypto-library-dependency"
			}
			result.Components = append(result.Components, model.Component{Name: dep.Name, Version: dep.Version, Type: kind, Path: filepath.ToSlash(rel), Ecosystem: dep.Ecosystem, DependencyType: dep.Scope, Algorithms: []string{}})
		}
		result.Coverage.ManifestsAnalyzed++
		return nil
	})
	if err != nil {
		result.Errors = append(result.Errors, model.ScanError{Scanner: s.Name(), Target: target.Path, Message: err.Error()})
	}
	if target.RequireNPMReconciliation && err == nil && result.Coverage.ManifestsFailed == 0 && len(rootManifest) > 0 && len(rootLock) > 0 {
		result.NPMReconciliation, _ = nativeNPMEvidence(ctx, rootManifest, rootLock)
		if result.NPMReconciliation != nil {
			for _, claim := range result.NPMReconciliation.Claims {
				if claim.State != "MATCHED_ROOT_RECORD" {
					result.Errors = append(result.Errors, model.ScanError{Scanner: model.NPMReconciliationScanner, Target: model.NPMReconciliationTarget, Message: model.NPMReconciliationUnresolvedMessage})
					break
				}
			}
		}
	}
	for i := range rootManifest {
		rootManifest[i] = 0
	}
	for i := range rootLock {
		rootLock[i] = 0
	}
	result.Components = deduplicate(result.Components)
	return result
}

func isManifest(name string) bool {
	lower := strings.ToLower(name)
	return lower == "package-lock.json" || lower == "go.mod" || lower == "package.json" || lower == "pyproject.toml" || lower == "pom.xml" || lower == "build.gradle" || lower == "build.gradle.kts" || lower == "cargo.toml" || strings.HasPrefix(lower, "requirements") && strings.HasSuffix(lower, ".txt") || strings.HasSuffix(lower, ".csproj")
}

func parse(name string, reader io.Reader) ([]dependency, error) {
	return parseWithContext(context.Background(), name, reader)
}

func parseWithContext(ctx context.Context, name string, reader io.Reader) ([]dependency, error) {
	lower := strings.ToLower(name)
	switch {
	case lower == "package-lock.json":
		return parseNPMLock(ctx, reader)
	case lower == "package.json":
		return parsePackageJSON(ctx, reader)
	case lower == "pom.xml":
		return parseMaven(reader)
	case strings.HasSuffix(lower, ".csproj"):
		return parseNuGet(reader)
	case lower == "go.mod":
		return parseGoMod(reader)
	case strings.HasPrefix(lower, "requirements"):
		return parseRequirements(reader)
	case lower == "pyproject.toml":
		return parseTOML(reader, "pypi")
	case lower == "cargo.toml":
		return parseTOML(reader, "cargo")
	case strings.HasPrefix(lower, "build.gradle"):
		return parseGradle(reader)
	default:
		return nil, nil
	}
}

const maxNPMManifestDependencies = 10000

var errNPMManifest = errors.New("package.json is malformed, ambiguous, unsupported or exceeds the supported inventory limits")
var npmVersionToken = regexp.MustCompile(`^[A-Za-z0-9*^~<>=|.+\- ]*$`)

func parsePackageJSON(ctx context.Context, reader io.Reader) ([]dependency, error) {
	if ctx.Err() != nil {
		return nil, errNPMManifest
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxManifestBytes+1))
	if err != nil || int64(len(body)) > maxManifestBytes || !utf8.Valid(body) || len(bytes.TrimSpace(body)) == 0 || bytes.TrimSpace(body)[0] != '{' {
		return nil, errNPMManifest
	}
	if bytes.Contains(body, []byte("-----BEGIN ")) && bytes.Contains(body, []byte("PRIVATE KEY-----")) {
		return nil, errNPMManifest
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	budget := maxLockJSONValuesAndKeys
	if consumeUniqueJSON(ctx, decoder, 0, &budget) != nil {
		return nil, errNPMManifest
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errNPMManifest
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil {
		return nil, errNPMManifest
	}
	sections := []struct{ name, scope string }{{"dependencies", "runtime"}, {"devDependencies", "development"}, {"optionalDependencies", "optional"}}
	for key := range top {
		for _, section := range sections {
			if strings.EqualFold(key, section.name) && key != section.name {
				return nil, errNPMManifest
			}
		}
	}
	seen := map[string]bool{}
	var out []dependency
	total := 0
	for _, section := range sections {
		raw, exists := top[section.name]
		if !exists {
			continue
		}
		raw = bytes.TrimSpace(raw)
		if len(raw) == 0 || raw[0] != '{' {
			return nil, errNPMManifest
		}
		var values map[string]json.RawMessage
		if json.Unmarshal(raw, &values) != nil || values == nil {
			return nil, errNPMManifest
		}
		total += len(values)
		if total > maxNPMManifestDependencies {
			return nil, errNPMManifest
		}
		for name, encoded := range values {
			if ctx.Err() != nil {
				return nil, errNPMManifest
			}
			var version string
			if json.Unmarshal(encoded, &version) != nil || bytes.Equal(bytes.TrimSpace(encoded), []byte("null")) {
				return nil, errNPMManifest
			}
			if !recognized("npm", name) {
				continue
			}
			version = strings.TrimSpace(version)
			if seen[strings.ToLower(name)] || !safeDeclaredName("npm", name) || !safeNPMRequestedVersion(version) {
				return nil, errNPMManifest
			}
			seen[strings.ToLower(name)] = true
			out = append(out, dependency{Name: name, Version: version, Ecosystem: "npm", Scope: section.scope})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		return out[i].Scope < out[j].Scope
	})
	return out, nil
}

func safeNPMRequestedVersion(value string) bool {
	return len(value) <= 128 && safeDeclaredVersion(value) && npmVersionToken.MatchString(value)
}

func parseGoMod(reader io.Reader) ([]dependency, error) {
	var out []dependency
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), int(maxManifestBytes))
	inRequire := false
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "//", 2)[0])
		if line == "require (" {
			inRequire = true
			continue
		}
		if inRequire && line == ")" {
			inRequire = false
			continue
		}
		if strings.HasPrefix(line, "require ") {
			line = strings.TrimSpace(strings.TrimPrefix(line, "require "))
		} else if !inRequire {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) >= 2 {
			out = append(out, dependency{Name: fields[0], Version: fields[1], Ecosystem: "go", Scope: "runtime"})
		}
	}
	return out, scanner.Err()
}

func parseRequirements(reader io.Reader) ([]dependency, error) {
	var out []dependency
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), int(maxManifestBytes))
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" || strings.HasPrefix(line, "-") {
			continue
		}
		name, version := splitPythonRequirement(line)
		out = append(out, dependency{Name: name, Version: version, Ecosystem: "pypi", Scope: "runtime"})
	}
	return out, scanner.Err()
}

var pythonSeparator = regexp.MustCompile(`\s*(===|==|~=|>=|<=|!=|>|<)\s*`)

func splitPythonRequirement(value string) (string, string) {
	value = strings.TrimSpace(strings.SplitN(value, ";", 2)[0])
	index := pythonSeparator.FindStringIndex(value)
	if index == nil {
		return strings.TrimSpace(strings.SplitN(value, "[", 2)[0]), ""
	}
	return strings.TrimSpace(strings.SplitN(value[:index[0]], "[", 2)[0]), strings.TrimSpace(value[index[0]:])
}

func parseTOML(reader io.Reader, ecosystem string) ([]dependency, error) {
	var out []dependency
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), int(maxManifestBytes))
	section := ""
	inProjectDependencies := false
	for scanner.Scan() {
		line := strings.TrimSpace(strings.SplitN(scanner.Text(), "#", 2)[0])
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "[") {
			section = strings.ToLower(strings.Trim(line, "[] "))
			inProjectDependencies = false
			continue
		}
		if ecosystem == "pypi" && section == "project" {
			if strings.HasPrefix(line, "dependencies") && strings.Contains(line, "[") {
				inProjectDependencies = true
				line = strings.TrimSpace(strings.SplitN(line, "[", 2)[1])
			}
			if inProjectDependencies {
				if strings.Contains(line, "]") {
					inProjectDependencies = false
					line = strings.SplitN(line, "]", 2)[0]
				}
				value := strings.Trim(strings.TrimSpace(line), `"', `)
				if value != "" {
					name, version := splitPythonRequirement(value)
					out = append(out, dependency{Name: name, Version: version, Ecosystem: ecosystem, Scope: "runtime"})
				}
				continue
			}
		}
		if !strings.Contains(section, "dependenc") {
			continue
		}
		parts := strings.SplitN(line, "=", 2)
		if len(parts) != 2 {
			continue
		}
		name := strings.Trim(strings.TrimSpace(parts[0]), `"'`)
		version := strings.Trim(strings.TrimSpace(parts[1]), `"', `)
		if ecosystem == "pypi" && name == "python" {
			continue
		}
		out = append(out, dependency{Name: name, Version: version, Ecosystem: ecosystem, Scope: scopeFromSection(section)})
	}
	return out, scanner.Err()
}

func scopeFromSection(section string) string {
	if strings.Contains(section, "dev") {
		return "development"
	}
	return "runtime"
}

type mavenProject struct {
	Dependencies []struct {
		GroupID    string `xml:"groupId"`
		ArtifactID string `xml:"artifactId"`
		Version    string `xml:"version"`
		Scope      string `xml:"scope"`
	} `xml:"dependencies>dependency"`
}

func parseMaven(reader io.Reader) ([]dependency, error) {
	var project mavenProject
	if err := xml.NewDecoder(reader).Decode(&project); err != nil {
		return nil, fmt.Errorf("parse pom.xml: %w", err)
	}
	out := make([]dependency, 0, len(project.Dependencies))
	for _, item := range project.Dependencies {
		scope := item.Scope
		if scope == "" {
			scope = "compile"
		}
		out = append(out, dependency{Name: strings.Trim(item.GroupID+":"+item.ArtifactID, ":"), Version: item.Version, Ecosystem: "maven", Scope: scope})
	}
	return out, nil
}

type nugetProject struct {
	References []struct {
		Include        string `xml:"Include,attr"`
		Version        string `xml:"Version,attr"`
		VersionElement string `xml:"Version"`
	} `xml:"ItemGroup>PackageReference"`
}

func parseNuGet(reader io.Reader) ([]dependency, error) {
	var project nugetProject
	if err := xml.NewDecoder(reader).Decode(&project); err != nil {
		return nil, fmt.Errorf("parse csproj: %w", err)
	}
	out := make([]dependency, 0, len(project.References))
	for _, item := range project.References {
		version := item.Version
		if version == "" {
			version = item.VersionElement
		}
		out = append(out, dependency{Name: item.Include, Version: version, Ecosystem: "nuget", Scope: "runtime"})
	}
	return out, nil
}

var gradleCoordinate = regexp.MustCompile(`["']([^:"']+):([^:"']+):([^"']+)["']`)

func parseGradle(reader io.Reader) ([]dependency, error) {
	var out []dependency
	scanner := bufio.NewScanner(reader)
	scanner.Buffer(make([]byte, 64*1024), int(maxManifestBytes))
	for scanner.Scan() {
		line := scanner.Text()
		match := gradleCoordinate.FindStringSubmatch(line)
		if len(match) != 4 {
			continue
		}
		scope := "runtime"
		if strings.Contains(strings.ToLower(line), "test") {
			scope = "development"
		}
		out = append(out, dependency{Name: match[1] + ":" + match[2], Version: match[3], Ecosystem: "maven", Scope: scope})
	}
	return out, scanner.Err()
}

var catalog = map[string][]string{
	"go":    {"golang.org/x/crypto", "github.com/cloudflare/circl", "github.com/open-quantum-safe/liboqs-go"},
	"npm":   {"crypto-js", "node-forge", "jose", "libsodium-wrappers", "openpgp", "@noble/*"},
	"pypi":  {"cryptography", "pycryptodome", "pycryptodomex", "pynacl", "pyopenssl", "pqcrypto", "liboqs-python"},
	"maven": {"org.bouncycastle:*", "com.google.crypto.tink:*", "org.signal:*"},
	"nuget": {"bouncycastle.cryptography", "nsec.cryptography", "sodium.core"},
	"cargo": {"ring", "rustls", "openssl", "rsa", "p256", "p384", "ed25519-dalek", "pqcrypto-*", "oqs"},
}

func recognized(ecosystem, name string) bool {
	value := strings.ToLower(strings.TrimSpace(name))
	for _, candidate := range catalog[ecosystem] {
		if (strings.HasSuffix(candidate, "*") && strings.HasPrefix(value, strings.TrimSuffix(candidate, "*"))) || value == candidate {
			return true
		}
	}
	return false
}

func safeDeclaredVersion(version string) bool {
	// Registry constraints/tags remain declarations. URLs, paths and aliases
	// need a separately minimized source-reference contract before retention.
	return len(version) <= 256 && !strings.ContainsAny(version, ":/\\@\r\n\x00") && !strings.Contains(strings.ToUpper(version), "PRIVATE KEY")
}

var dependencyNameToken = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var goDependencyName = regexp.MustCompile(`^[A-Za-z0-9_.\-/]+$`)

func safeDeclaredName(ecosystem, name string) bool {
	if len(name) > 256 || name != strings.TrimSpace(name) {
		return false
	}
	switch ecosystem {
	case "npm":
		parsed, ok := lockPackageName("node_modules/" + name)
		return ok && parsed == name && name == strings.ToLower(name)
	case "maven":
		parts := strings.Split(name, ":")
		return len(parts) == 2 && dependencyNameToken.MatchString(parts[0]) && dependencyNameToken.MatchString(parts[1])
	case "go":
		return goDependencyName.MatchString(name)
	default:
		return dependencyNameToken.MatchString(name)
	}
}

func safeDependencyScope(dep dependency) bool {
	if dep.Type == "crypto-library-lock-entry" {
		switch dep.Scope {
		case "lockfile", "lockfile:dev", "lockfile:optional", "lockfile:devOptional", "lockfile:dev:optional", "lockfile:dev:devOptional", "lockfile:optional:devOptional", "lockfile:dev:optional:devOptional":
			return true
		default:
			return false
		}
	}
	switch dep.Scope {
	case "runtime", "development", "optional", "compile", "test", "provided", "system", "import":
		return true
	default:
		return false
	}
}

func deduplicate(components []model.Component) []model.Component {
	byKey := map[string]model.Component{}
	for _, component := range components {
		key := strings.Join([]string{component.Path, component.Ecosystem, component.Name, component.Version, component.DependencyType, component.Type}, "\x00")
		byKey[key] = component
	}
	out := make([]model.Component, 0, len(byKey))
	for _, component := range byKey {
		out = append(out, component)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Path != out[j].Path {
			return out[i].Path < out[j].Path
		}
		if out[i].Ecosystem != out[j].Ecosystem {
			return out[i].Ecosystem < out[j].Ecosystem
		}
		if out[i].Name != out[j].Name {
			return out[i].Name < out[j].Name
		}
		if out[i].Version != out[j].Version {
			return out[i].Version < out[j].Version
		}
		if out[i].DependencyType != out[j].DependencyType {
			return out[i].DependencyType < out[j].DependencyType
		}
		return out[i].Type < out[j].Type
	})
	return out
}

func withinRoot(root, path string) bool {
	relative, err := filepath.Rel(root, path)
	return err == nil && relative != ".." && !strings.HasPrefix(relative, ".."+string(filepath.Separator))
}
