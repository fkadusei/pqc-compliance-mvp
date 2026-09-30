package manifest

import (
	"bytes"
	"context"
	_ "embed"
	"encoding/json"
	"errors"
	"strings"

	"github.com/example/pqcscan/internal/model"
	"github.com/google/jsonschema-go/jsonschema"
)

const NPMReconciliationSchemaVersion = "1.0.0"
const MaxNPMInputBytes = maxManifestBytes
const maxNPMReconciliationClaims = 1024
const maxNPMReconciliationOutputBytes = 1 << 20

var ErrNPMReconciliation = errors.New("npm reconciliation input is invalid, ambiguous or unsupported")

//go:embed npm_reconcile.schema.json
var npmReconciliationSchema []byte

type NPMReconciliationClaim struct {
	Name                       string `json:"name"`
	Scope                      string `json:"scope"`
	RequestedVersion           string `json:"requested_version"`
	RootRequestedVersion       string `json:"root_requested_version,omitempty"`
	TopLevelRecordedVersion    string `json:"top_level_recorded_version,omitempty"`
	TopLevelSlot               string `json:"top_level_slot,omitempty"`
	AdditionalRecordedVersions int    `json:"additional_recorded_versions"`
	State                      string `json:"state"`
	Reason                     string `json:"reason"`
}

type NPMReconciliation struct {
	SchemaVersion  string                   `json:"schema_version"`
	Mode           string                   `json:"mode"`
	EvidenceTrust  string                   `json:"evidence_trust"`
	ManifestSource string                   `json:"manifest_source"`
	LockSource     string                   `json:"lock_source"`
	Claims         []NPMReconciliationClaim `json:"claims"`
}

// ReconcileNPM compares only safe direct root requests with the exact root
// descriptor and top-level package slot of a validated v2/v3 lockfile. It
// neither resolves ranges nor attests installed packages or algorithm use.
func ReconcileNPM(ctx context.Context, manifestBody, lockBody []byte) (NPMReconciliation, error) {
	if ctx.Err() != nil {
		return NPMReconciliation{}, ctx.Err()
	}
	requested, err := parsePackageJSON(ctx, bytes.NewReader(manifestBody))
	if err != nil || len(requested) > maxNPMReconciliationClaims {
		return NPMReconciliation{}, ErrNPMReconciliation
	}
	if _, err := parseNPMLock(ctx, bytes.NewReader(lockBody)); err != nil {
		return NPMReconciliation{}, ErrNPMReconciliation
	}
	var manifest map[string]json.RawMessage
	var lock map[string]json.RawMessage
	if json.Unmarshal(manifestBody, &manifest) != nil || json.Unmarshal(lockBody, &lock) != nil {
		return NPMReconciliation{}, ErrNPMReconciliation
	}
	if hasCaseConfusingKey(manifest, "name", "workspaces") || hasCaseConfusingKey(lock, "packages", "lockfileVersion") {
		return NPMReconciliation{}, ErrNPMReconciliation
	}
	var manifestName string
	if raw, ok := manifest["name"]; ok && json.Unmarshal(raw, &manifestName) != nil {
		return NPMReconciliation{}, ErrNPMReconciliation
	}
	var packages map[string]json.RawMessage
	if json.Unmarshal(lock["packages"], &packages) != nil {
		return NPMReconciliation{}, ErrNPMReconciliation
	}
	_, manifestWorkspace := manifest["workspaces"]
	var root map[string]json.RawMessage
	rootBody, rootPresent := packages[""]
	rootName := ""
	rootRequests := map[string]dependency{}
	rootNameKnown := false
	if rootPresent {
		if json.Unmarshal(rootBody, &root) != nil || root == nil {
			return NPMReconciliation{}, ErrNPMReconciliation
		}
		if hasCaseConfusingKey(root, "name", "workspaces") {
			return NPMReconciliation{}, ErrNPMReconciliation
		}
		if value, ok := root["name"]; ok {
			if json.Unmarshal(value, &rootName) == nil && safeNPMProjectName(rootName) {
				rootNameKnown = true
			}
		}
		rootDeps, err := parsePackageJSON(ctx, bytes.NewReader(rootBody))
		if err != nil {
			return NPMReconciliation{}, ErrNPMReconciliation
		}
		for _, dep := range rootDeps {
			rootRequests[dep.Name] = dep
		}
	}
	manifestNameKnown := safeNPMProjectName(manifestName)
	result := NPMReconciliation{SchemaVersion: NPMReconciliationSchemaVersion, Mode: "LOCAL_PAIR_PREVIEW", EvidenceTrust: "UNVERIFIED_LOCAL_FILES", ManifestSource: "package.json", LockSource: "package-lock.json", Claims: make([]NPMReconciliationClaim, 0, len(requested))}
	for _, dep := range requested {
		if err := ctx.Err(); err != nil {
			return NPMReconciliation{}, err
		}
		claim := NPMReconciliationClaim{Name: dep.Name, Scope: dep.Scope, RequestedVersion: dep.Version, State: "UNKNOWN", Reason: "ROOT_RECORD_MISSING"}
		if !rootPresent {
			result.Claims = append(result.Claims, claim)
			continue
		}
		if _, rootWorkspace := root["workspaces"]; manifestWorkspace || rootWorkspace {
			claim.Reason = "WORKSPACE_LAYOUT_UNSUPPORTED"
			result.Claims = append(result.Claims, claim)
			continue
		}
		if !manifestNameKnown || !rootNameKnown {
			claim.Reason = "ROOT_IDENTITY_MISSING"
			result.Claims = append(result.Claims, claim)
			continue
		}
		if manifestName != rootName {
			claim.State, claim.Reason = "CONFLICT", "ROOT_IDENTITY_MISMATCH"
			result.Claims = append(result.Claims, claim)
			continue
		}
		rootDep, exists := rootRequests[dep.Name]
		if !exists {
			claim.Reason = "ROOT_REQUEST_MISSING"
			result.Claims = append(result.Claims, claim)
			continue
		}
		claim.RootRequestedVersion = rootDep.Version
		if rootDep.Scope != dep.Scope {
			claim.State, claim.Reason = "CONFLICT", "ROOT_SCOPE_MISMATCH"
			result.Claims = append(result.Claims, claim)
			continue
		}
		if rootDep.Version != dep.Version {
			claim.State, claim.Reason = "CONFLICT", "ROOT_REQUEST_MISMATCH"
			result.Claims = append(result.Claims, claim)
			continue
		}
		slot := "node_modules/" + dep.Name
		entryBody, exists := packages[slot]
		if !exists {
			claim.AdditionalRecordedVersions = additionalRecordedVersions(packages, dep.Name, "")
			if validLockVersion(dep.Version) {
				claim.Reason = "TOP_LEVEL_SLOT_MISSING"
			} else {
				claim.Reason = "REQUEST_RANGE_NOT_EVALUATED"
			}
			result.Claims = append(result.Claims, claim)
			continue
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(entryBody, &fields) != nil {
			return NPMReconciliation{}, ErrNPMReconciliation
		}
		if json.Unmarshal(fields["version"], &claim.TopLevelRecordedVersion) != nil || !validLockVersion(claim.TopLevelRecordedVersion) {
			return NPMReconciliation{}, ErrNPMReconciliation
		}
		claim.TopLevelSlot = slot
		claim.AdditionalRecordedVersions = additionalRecordedVersions(packages, dep.Name, claim.TopLevelRecordedVersion)
		if !validLockVersion(dep.Version) {
			claim.Reason = "REQUEST_RANGE_NOT_EVALUATED"
			result.Claims = append(result.Claims, claim)
			continue
		}
		if claim.TopLevelRecordedVersion != dep.Version {
			claim.State, claim.Reason = "CONFLICT", "TOP_LEVEL_VERSION_MISMATCH"
		} else {
			claim.State, claim.Reason = "MATCHED_ROOT_RECORD", "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH"
		}
		result.Claims = append(result.Claims, claim)
	}
	return result, nil
}

func hasCaseConfusingKey(fields map[string]json.RawMessage, exact ...string) bool {
	for key := range fields {
		for _, expected := range exact {
			if key != expected && strings.EqualFold(key, expected) {
				return true
			}
		}
	}
	return false
}

func safeNPMProjectName(name string) bool {
	if name == "" || len(name) > 214 || strings.ContainsAny(name, "\x00\r\n:@\\") {
		return false
	}
	parsed, ok := lockPackageName("node_modules/" + name)
	return ok && parsed == name && name == strings.ToLower(name)
}

func additionalRecordedVersions(packages map[string]json.RawMessage, name, topVersion string) int {
	versions := map[string]bool{}
	for slot, raw := range packages {
		if slot == "" || slot == "node_modules/"+name {
			continue
		}
		parsed, ok := lockPackageName(slot)
		if !ok || parsed != name {
			continue
		}
		var entry struct {
			Version string `json:"version"`
		}
		if json.Unmarshal(raw, &entry) == nil && entry.Version != topVersion {
			versions[entry.Version] = true
		}
	}
	return len(versions)
}

func MarshalNPMReconciliation(result NPMReconciliation) ([]byte, error) {
	body, err := json.MarshalIndent(result, "", "  ")
	if err != nil || len(body) > maxNPMReconciliationOutputBytes {
		return nil, ErrNPMReconciliation
	}
	var schema jsonschema.Schema
	if json.Unmarshal(npmReconciliationSchema, &schema) != nil {
		return nil, ErrNPMReconciliation
	}
	resolved, err := schema.Resolve(nil)
	if err != nil {
		return nil, ErrNPMReconciliation
	}
	var value any
	if json.Unmarshal(body, &value) != nil || resolved.Validate(value) != nil {
		return nil, ErrNPMReconciliation
	}
	return body, nil
}

// nativeNPMEvidence projects the already validated root-pair comparison into
// the versioned signed-report shape. Only the governed repository scan asks
// for this; ordinary scanner and local-preview outputs remain unchanged.
func nativeNPMEvidence(ctx context.Context, manifestBody, lockBody []byte) (*model.NPMReconciliationEvidence, error) {
	local, err := ReconcileNPM(ctx, manifestBody, lockBody)
	if err != nil || len(local.Claims) < 1 || len(local.Claims) > 256 {
		return nil, ErrNPMReconciliation
	}
	out := &model.NPMReconciliationEvidence{SchemaVersion: "1.0.0", Mode: "NATIVE_REPOSITORY_ROOT_PAIR", EvidenceTrust: "TARGET_CONTROLLED_RECORDS", ManifestSource: "package.json", LockSource: "package-lock.json", Claims: make([]model.NPMReconciliationClaim, 0, len(local.Claims))}
	for _, claim := range local.Claims {
		out.Claims = append(out.Claims, model.NPMReconciliationClaim{Name: claim.Name, Scope: claim.Scope, RequestedVersion: claim.RequestedVersion, RootRequestedVersion: claim.RootRequestedVersion, TopLevelRecordedVersion: claim.TopLevelRecordedVersion, TopLevelSlot: claim.TopLevelSlot, AdditionalRecordedVersions: claim.AdditionalRecordedVersions, State: claim.State, Reason: claim.Reason})
	}
	return out, nil
}
