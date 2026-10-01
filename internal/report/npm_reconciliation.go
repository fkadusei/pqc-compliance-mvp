package report

import (
	"errors"
	"regexp"
	"strings"

	"github.com/example/pqcscan/internal/model"
)

var errNPMEvidence = errors.New("invalid npm reconciliation evidence")
var exactNPMVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
var safeNPMRequest = regexp.MustCompile(`^[A-Za-z0-9*^~<>=|.+\- ]*$`)

// validateNPMReconciliation checks consistency with the signed report's own
// minimized CBOM. This is corroboration, not independent proof of an npm
// installation slot or of package execution.
func validateNPMReconciliation(r model.Report) error {
	e := r.NPMReconciliation
	if e == nil || r.Asset.Type != "repository" || len(e.Claims) < 1 || len(e.Claims) > 256 || e.SchemaVersion != "1.0.0" || e.Mode != "NATIVE_REPOSITORY_ROOT_PAIR" || e.EvidenceTrust != "TARGET_CONTROLLED_RECORDS" || e.ManifestSource != "package.json" || e.LockSource != "package-lock.json" || r.Coverage.ManifestsFailed != 0 || r.Coverage.ManifestsDiscovered < 2 || r.Coverage.ManifestsAnalyzed < 2 || r.Coverage.ManifestsAnalyzed > r.Coverage.ManifestsDiscovered {
		return errNPMEvidence
	}
	previous := ""
	unresolved := false
	for _, claim := range e.Claims {
		if claim.Name <= previous || claim.TopLevelSlot != "" && claim.TopLevelSlot != "node_modules/"+claim.Name || (claim.TopLevelSlot == "") != (claim.TopLevelRecordedVersion == "") {
			return errNPMEvidence
		}
		if claim.TopLevelRecordedVersion != "" && !validExactNPMVersion(claim.TopLevelRecordedVersion) {
			return errNPMEvidence
		}
		previous = claim.Name
		if claim.State != "MATCHED_ROOT_RECORD" {
			unresolved = true
		}
		if !hasDirectNPMClaim(r.CBOM, claim) || !validNPMClaimState(claim) {
			return errNPMEvidence
		}
		if claim.TopLevelRecordedVersion != "" && !hasRecordedNPMVersion(r.CBOM, claim.Name, claim.TopLevelRecordedVersion) {
			return errNPMEvidence
		}
		if countNPMOtherVersions(r.CBOM, claim.Name, claim.TopLevelRecordedVersion) < claim.AdditionalRecordedVersions {
			return errNPMEvidence
		}
		if claim.TopLevelSlot != "" || claim.Reason == "TOP_LEVEL_SLOT_MISSING" {
			if countNPMOtherVersions(r.CBOM, claim.Name, claim.TopLevelRecordedVersion) != claim.AdditionalRecordedVersions {
				return errNPMEvidence
			}
		}
	}
	markers := 0
	for _, scanError := range r.Errors {
		if scanError.Scanner == model.NPMReconciliationScanner && scanError.Target == model.NPMReconciliationTarget && scanError.Message == model.NPMReconciliationUnresolvedMessage {
			markers++
		}
	}
	if (unresolved && markers != 1) || (!unresolved && markers != 0) {
		return errNPMEvidence
	}
	return nil
}

func hasDirectNPMClaim(components []model.Component, claim model.NPMReconciliationClaim) bool {
	for _, c := range components {
		if c.Type == "crypto-library-dependency" && c.Ecosystem == "npm" && c.Path == "package.json" && c.Name == claim.Name && c.Version == claim.RequestedVersion && c.DependencyType == claim.Scope && len(c.Algorithms) == 0 {
			return true
		}
	}
	return false
}

func hasRecordedNPMVersion(components []model.Component, name, version string) bool {
	for _, c := range components {
		if c.Type == "crypto-library-lock-entry" && c.Ecosystem == "npm" && c.Path == "package-lock.json" && c.Name == name && c.Version == version && len(c.Algorithms) == 0 {
			return true
		}
	}
	return false
}

func countNPMOtherVersions(components []model.Component, name, excluded string) int {
	versions := map[string]bool{}
	for _, c := range components {
		if c.Type == "crypto-library-lock-entry" && c.Ecosystem == "npm" && c.Path == "package-lock.json" && c.Name == name && c.Version != excluded {
			versions[c.Version] = true
		}
	}
	return len(versions)
}

func validNPMClaimState(c model.NPMReconciliationClaim) bool {
	if c.Name == "" || c.AdditionalRecordedVersions < 0 || c.AdditionalRecordedVersions > 10000 || !safeNPMRequestVersion(c.RequestedVersion) || !safeNPMRequestVersion(c.RootRequestedVersion) {
		return false
	}
	exact := validExactNPMVersion(c.RequestedVersion)
	switch c.State {
	case "MATCHED_ROOT_RECORD":
		return c.Reason == "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH" && exact && c.RootRequestedVersion == c.RequestedVersion && c.TopLevelRecordedVersion == c.RequestedVersion && c.TopLevelSlot != ""
	case "CONFLICT":
		switch c.Reason {
		case "ROOT_IDENTITY_MISMATCH":
			return c.RootRequestedVersion == "" && c.TopLevelSlot == ""
		case "ROOT_SCOPE_MISMATCH":
			return c.RootRequestedVersion == c.RequestedVersion && c.TopLevelSlot == ""
		case "ROOT_REQUEST_MISMATCH":
			return c.RootRequestedVersion != "" && c.RootRequestedVersion != c.RequestedVersion && c.TopLevelSlot == ""
		case "TOP_LEVEL_VERSION_MISMATCH":
			return exact && c.RootRequestedVersion == c.RequestedVersion && c.TopLevelSlot != "" && c.TopLevelRecordedVersion != c.RequestedVersion
		}
	case "UNKNOWN":
		switch c.Reason {
		case "ROOT_RECORD_MISSING", "ROOT_IDENTITY_MISSING", "ROOT_REQUEST_MISSING", "WORKSPACE_LAYOUT_UNSUPPORTED":
			return c.RootRequestedVersion == "" && c.TopLevelSlot == ""
		case "REQUEST_RANGE_NOT_EVALUATED":
			return !exact && c.RootRequestedVersion == c.RequestedVersion
		case "TOP_LEVEL_SLOT_MISSING":
			return exact && c.RootRequestedVersion == c.RequestedVersion && c.TopLevelSlot == ""
		}
	}
	return false
}

func safeNPMRequestVersion(value string) bool {
	return len(value) <= 128 && safeNPMRequest.MatchString(value) && !strings.Contains(strings.ToUpper(value), "PRIVATE KEY")
}

func validExactNPMVersion(version string) bool {
	if len(version) > 128 || !exactNPMVersion.MatchString(version) {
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
