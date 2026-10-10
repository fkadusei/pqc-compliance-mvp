package cryptodb

import (
	"strconv"
	"strings"

	"github.com/example/pqcscan/internal/model"
)

const (
	GoScryptSourceRule   = "go-scrypt-source"
	GoPoly1305SourceRule = "go-poly1305-source"
	GoSHA256SourceRule   = "go-sha256-source"
	GoOpenPGPSourceRule  = "go-openpgp-source"
)

func IsGoResticSourceRule(rule string) bool {
	return rule == GoScryptSourceRule || rule == GoPoly1305SourceRule || rule == GoSHA256SourceRule || rule == GoOpenPGPSourceRule
}

type GoResticSource struct {
	Valid                                       bool
	Method, Algorithm, Role, Confidence, Digest string
	Operation                                   model.CryptoOperation
}

// This closed inventory carries source operation, not deployment/purpose,
// actual key/cost strength or cryptographic compliance authority.
func GoResticSourceParameters(rule, fact string) GoResticSource {
	p := GoResticSource{Valid: true, Confidence: "HIGH"}
	switch {
	case rule == GoScryptSourceRule && validGoScryptFact(fact):
		p.Method, p.Algorithm, p.Role, p.Operation = "golang.org/x/crypto/scrypt.Key", "scrypt", "kdf-request-source-observation", model.OperationKeyDerivation
	case rule == GoPoly1305SourceRule && fact == "golang.org/x/crypto/poly1305.Sum(<opaque>); role=mac-computation-source; provenance=bounded-go-poly1305-v1":
		p.Method, p.Algorithm, p.Role, p.Operation = "golang.org/x/crypto/poly1305.Sum", "Poly1305", "mac-computation-source-observation", model.OperationMessageAuthentication
	case rule == GoPoly1305SourceRule && fact == "golang.org/x/crypto/poly1305.Verify(<opaque>); role=mac-verification-source; provenance=bounded-go-poly1305-v1":
		p.Method, p.Algorithm, p.Role, p.Operation = "golang.org/x/crypto/poly1305.Verify", "Poly1305", "mac-verification-source-observation", model.OperationVerification
	case rule == GoSHA256SourceRule && fact == "crypto/sha256.New(<opaque>); role=hash-construction-source; provenance=bounded-go-sha256-v1":
		p.Method, p.Algorithm, p.Role, p.Operation, p.Confidence, p.Digest = "crypto/sha256.New", "SHA-256", "hash-construction-source-observation", model.OperationUnknown, "LOW", "SHA-256"
	case rule == GoSHA256SourceRule && fact == "crypto/sha256.Sum256(<opaque>); role=hash-computation-source; provenance=bounded-go-sha256-v1":
		p.Method, p.Algorithm, p.Role, p.Operation, p.Digest = "crypto/sha256.Sum256", "SHA-256", "hash-computation-source-observation", model.OperationHashing, "SHA-256"
	case rule == GoOpenPGPSourceRule && fact == "golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature(<opaque>); role=detached-verification-source; signature-algorithm=unknown; provenance=bounded-go-openpgp-v1":
		p.Method, p.Algorithm, p.Role, p.Operation = "golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature", "OpenPGP (signature algorithm unresolved)", "detached-verification-source-observation", model.OperationVerification
	default:
		return GoResticSource{}
	}
	return p
}

func validGoScryptFact(fact string) bool {
	p := strings.Split(fact, "; ")
	if len(p) != 5 || p[0] != "golang.org/x/crypto/scrypt.Key(<opaque>)" || p[1] != "role=kdf-request-source" || p[4] != "provenance=bounded-go-scrypt-v1" ||
		!strings.HasPrefix(p[2], "requested-cost=") || !strings.HasPrefix(p[3], "requested-output=") {
		return false
	}
	valid := func(s string) bool {
		if s == "unknown" {
			return true
		}
		n, e := strconv.ParseUint(s, 10, 64)
		return e == nil && n <= 1_000_000_000 && strconv.FormatUint(n, 10) == s
	}
	cost := strings.TrimPrefix(p[2], "requested-cost=")
	if cost != "unknown" {
		v := strings.Split(cost, ",")
		if len(v) != 3 || cost == "unknown,unknown,unknown" {
			return false
		}
		for _, s := range v {
			if !valid(s) {
				return false
			}
		}
	}
	return valid(strings.TrimPrefix(p[3], "requested-output="))
}

func GoResticSourceRole(rule, role, algorithm string) GoResticSource {
	// Closed metadata-only projection, independently checked against an exact
	// typed parameter tuple by the classical receiver. No arbitrary facts.
	for _, fact := range []string{
		"golang.org/x/crypto/scrypt.Key(<opaque>); role=kdf-request-source; requested-cost=unknown; requested-output=unknown; provenance=bounded-go-scrypt-v1",
		"golang.org/x/crypto/poly1305.Sum(<opaque>); role=mac-computation-source; provenance=bounded-go-poly1305-v1",
		"golang.org/x/crypto/poly1305.Verify(<opaque>); role=mac-verification-source; provenance=bounded-go-poly1305-v1",
		"crypto/sha256.New(<opaque>); role=hash-construction-source; provenance=bounded-go-sha256-v1",
		"crypto/sha256.Sum256(<opaque>); role=hash-computation-source; provenance=bounded-go-sha256-v1",
		"golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature(<opaque>); role=detached-verification-source; signature-algorithm=unknown; provenance=bounded-go-openpgp-v1",
	} {
		p := GoResticSourceParameters(rule, fact)
		if p.Valid && p.Role == role && p.Algorithm == algorithm {
			return p
		}
	}
	return GoResticSource{}
}
