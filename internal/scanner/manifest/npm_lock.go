package manifest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"
)

const maxLockPackages = 10000
const maxLockCryptoRecords = 1024
const maxLockJSONValuesAndKeys = 200000

var errNPMLock = errors.New("package-lock.json is malformed, ambiguous, unsupported or exceeds the supported inventory limits")
var errJSONStructure = errors.New("structured JSON is malformed, ambiguous or exceeds limits")
var lockNamePart = regexp.MustCompile(`^[A-Za-z0-9_~][A-Za-z0-9._~-]*$`)
var lockVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)

// Only projects bounded recorded package-version metadata. It never resolves
// URLs, validates/downloads artifacts, follows links or executes install scripts.
func parseNPMLock(ctx context.Context, reader io.Reader) ([]dependency, error) {
	if ctx.Err() != nil {
		return nil, errNPMLock
	}
	body, err := io.ReadAll(io.LimitReader(reader, maxManifestBytes+1))
	if err != nil || int64(len(body)) > maxManifestBytes || !utf8.Valid(body) {
		return nil, errNPMLock
	}
	if bytes.Contains(body, []byte("-----BEGIN ")) && bytes.Contains(body, []byte("PRIVATE KEY-----")) {
		return nil, errNPMLock
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.UseNumber()
	budget := maxLockJSONValuesAndKeys
	if err := consumeUniqueJSON(ctx, decoder, 0, &budget); err != nil {
		return nil, errNPMLock
	}
	if _, err := decoder.Token(); err != io.EOF {
		return nil, errNPMLock
	}
	var lock struct {
		LockfileVersion int                        `json:"lockfileVersion"`
		Packages        map[string]json.RawMessage `json:"packages"`
	}
	var top map[string]json.RawMessage
	if json.Unmarshal(body, &top) != nil || json.Unmarshal(top["lockfileVersion"], &lock.LockfileVersion) != nil || json.Unmarshal(top["packages"], &lock.Packages) != nil || (lock.LockfileVersion != 2 && lock.LockfileVersion != 3) || lock.Packages == nil || len(lock.Packages) > maxLockPackages {
		return nil, errNPMLock
	}
	paths := make([]string, 0, len(lock.Packages))
	for p := range lock.Packages {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	var out []dependency
	seenRecords := map[dependency]bool{}
	for _, p := range paths {
		if ctx.Err() != nil {
			return nil, errNPMLock
		}
		raw := bytes.TrimSpace(lock.Packages[p])
		if len(raw) == 0 || raw[0] != '{' {
			return nil, errNPMLock
		}
		var entry struct {
			Name        string `json:"name"`
			Version     string `json:"version"`
			Link        bool   `json:"link"`
			Dev         bool   `json:"dev"`
			Optional    bool   `json:"optional"`
			DevOptional bool   `json:"devOptional"`
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(raw, &fields) != nil {
			return nil, errNPMLock
		}
		for _, field := range []struct {
			name  string
			value any
		}{{"name", &entry.Name}, {"version", &entry.Version}, {"link", &entry.Link}, {"dev", &entry.Dev}, {"optional", &entry.Optional}, {"devOptional", &entry.DevOptional}} {
			if value, ok := fields[field.name]; ok {
				if bytes.Equal(bytes.TrimSpace(value), []byte("null")) || json.Unmarshal(value, field.value) != nil {
					return nil, errNPMLock
				}
			}
		}
		if entry.Link {
			return nil, errNPMLock
		}
		if p == "" {
			continue
		}
		name, ok := lockPackageName(p)
		_, hasName := fields["name"]
		if !ok || (hasName && entry.Name != name) {
			return nil, errNPMLock
		}
		if !recognized("npm", name) {
			continue
		}
		if name != strings.ToLower(name) {
			return nil, errNPMLock
		}
		if !validLockVersion(entry.Version) {
			return nil, errNPMLock
		}
		scope := "lockfile"
		if entry.Dev {
			scope += ":dev"
		}
		if entry.Optional {
			scope += ":optional"
		}
		if entry.DevOptional {
			scope += ":devOptional"
		}
		record := dependency{Name: strings.ToLower(name), Version: entry.Version, Ecosystem: "npm", Scope: scope, Type: "crypto-library-lock-entry"}
		if !seenRecords[record] {
			if len(out) >= maxLockCryptoRecords {
				return nil, errNPMLock
			}
			seenRecords[record] = true
			out = append(out, record)
		}
	}
	return out, nil
}

func validLockVersion(version string) bool {
	if len(version) > 128 || !lockVersion.MatchString(version) {
		return false
	}
	core := strings.SplitN(version, "+", 2)[0]
	if i := strings.IndexByte(core, '-'); i >= 0 {
		for _, part := range strings.Split(core[i+1:], ".") {
			numeric := true
			for _, c := range part {
				if c < '0' || c > '9' {
					numeric = false
					break
				}
			}
			if numeric && len(part) > 1 && part[0] == '0' {
				return false
			}
		}
	}
	return true
}

// Paths are parsed as metadata, never joined to or read from the filesystem.
// Workspace/link and alias layouts require a later reviewed graph adapter.
func lockPackageName(p string) (string, bool) {
	if len(p) > 1024 || strings.ContainsAny(p, "\\:\x00") {
		return "", false
	}
	parts := strings.Split(p, "/")
	name := ""
	for i := 0; i < len(parts); {
		if parts[i] != "node_modules" || i+1 >= len(parts) {
			return "", false
		}
		i++
		if strings.HasPrefix(parts[i], "@") {
			if !lockNamePart.MatchString(strings.TrimPrefix(parts[i], "@")) || i+1 >= len(parts) || !lockNamePart.MatchString(parts[i+1]) {
				return "", false
			}
			name = parts[i] + "/" + parts[i+1]
			i += 2
		} else {
			if !lockNamePart.MatchString(parts[i]) {
				return "", false
			}
			name = parts[i]
			i++
		}
		if len(name) > 214 {
			return "", false
		}
	}
	return name, name != ""
}

// consumeUniqueJSON enforces an exact-key, bounded JSON tree before Go's
// case-insensitive struct decoding or duplicate-key last-write behavior can
// discard conflicting source claims.
func consumeUniqueJSON(ctx context.Context, d *json.Decoder, depth int, budget *int) error {
	if ctx.Err() != nil || depth > 64 || *budget <= 0 {
		return errJSONStructure
	}
	*budget--
	token, err := d.Token()
	if err != nil {
		return errJSONStructure
	}
	delim, ok := token.(json.Delim)
	if !ok {
		return nil
	}
	switch delim {
	case '{':
		seen := map[string]bool{}
		for d.More() {
			if *budget <= 0 {
				return errJSONStructure
			}
			*budget--
			key, err := d.Token()
			if err != nil {
				return errJSONStructure
			}
			name, ok := key.(string)
			if !ok || seen[name] {
				return errJSONStructure
			}
			seen[name] = true
			if consumeUniqueJSON(ctx, d, depth+1, budget) != nil {
				return errJSONStructure
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim('}') {
			return errJSONStructure
		}
	case '[':
		for d.More() {
			if consumeUniqueJSON(ctx, d, depth+1, budget) != nil {
				return errJSONStructure
			}
		}
		end, err := d.Token()
		if err != nil || end != json.Delim(']') {
			return errJSONStructure
		}
	default:
		return errJSONStructure
	}
	return nil
}
