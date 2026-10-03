package cryptodb

import (
	"regexp"
	"strconv"
	"strings"
)

var csharpPBKDF2Profile = regexp.MustCompile(`^(?:Rfc2898DeriveBytes|KeyDerivation)\.Pbkdf2\(<redacted>\); iterations=(unknown|invalid|[1-9][0-9]{0,9}); digest=(unknown|SHA-1|SHA-256|SHA-384|SHA-512); role=(source-call|unresolved-call); provenance=bounded-csharp-pbkdf2-v1$`)

// CSharpPBKDF2Parameters validates one closed, argument-free per-call profile.
// Multiple calls cannot share scalar parameters.
func CSharpPBKDF2Parameters(facts []string) (iterations int, digest string, invalid bool, valid bool) {
	if len(facts) != 1 {
		return
	}
	m := csharpPBKDF2Profile.FindStringSubmatch(facts[0])
	if len(m) != 4 || m[3] == "unresolved-call" && (m[1] != "unknown" || m[2] != "unknown") {
		return
	}
	if strings.HasPrefix(facts[0], "KeyDerivation.") && m[2] == "SHA-384" {
		return
	}
	if m[1] != "unknown" && m[1] != "invalid" {
		var err error
		iterations, err = strconv.Atoi(m[1])
		if err != nil || iterations > 1_000_000_000 {
			return 0, "", false, false
		}
	}
	if m[2] != "unknown" {
		digest = m[2]
	}
	return iterations, digest, m[1] == "invalid", true
}
