package execution

import (
	"errors"
	"regexp"
	"time"
)

var errCurrentCompatibility = errors.New("current result compatibility policy is invalid or unsupported")

var releasedRunnerVersion = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)

// ValidateCurrentCompatibility is the operator-configuration admission gate.
// It accepts only the already implemented result/report versions. In
// particular, listing report 1.7 cannot turn its dormant contract into an
// issuing job, signer, or hosted receiver. A future activation requires a
// separately reviewed versioned transition, not an environment-only edit.
func ValidateCurrentCompatibility(policy CompatibilityPolicy) error {
	if policy.MaxClockSkew < 0 || policy.MaxClockSkew > 5*time.Minute ||
		!exactVersionSet(policy.ResultSchemaVersions, map[string]bool{ResultSchemaVersion: true, PolicyResultSchemaVersion: true}, 2) ||
		!exactVersionSet(policy.ReportSchemaVersions, map[string]bool{"1.4.0": true, "1.5.0": true, "1.6.0": true}, 3) ||
		len(policy.RunnerVersions) == 0 || len(policy.RunnerVersions) > 8 {
		return errCurrentCompatibility
	}
	runners := make(map[string]bool, len(policy.RunnerVersions))
	for _, version := range policy.RunnerVersions {
		if len(version) > 32 || !releasedRunnerVersion.MatchString(version) || runners[version] {
			return errCurrentCompatibility
		}
		runners[version] = true
	}
	if containsVersion(policy.ReportSchemaVersions, "1.6.0") && !containsVersion(policy.ResultSchemaVersions, PolicyResultSchemaVersion) {
		return errCurrentCompatibility
	}
	return nil
}

func exactVersionSet(versions []string, allowed map[string]bool, maximum int) bool {
	if len(versions) == 0 || len(versions) > maximum {
		return false
	}
	seen := make(map[string]bool, len(versions))
	for _, version := range versions {
		if !allowed[version] || seen[version] {
			return false
		}
		seen[version] = true
	}
	return true
}

func containsVersion(versions []string, want string) bool {
	for _, version := range versions {
		if version == want {
			return true
		}
	}
	return false
}
