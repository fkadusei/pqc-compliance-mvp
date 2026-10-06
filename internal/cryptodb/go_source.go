package cryptodb

const (
	GoRandomReadRule          = "go-crypto-rng-read"
	GoConstantTimeCompareRule = "go-constant-time-compare"
)

type GoSourceParameters struct {
	Valid     bool
	Algorithm string
	Role      string
}

// GoSourceCallParameters accepts only facts emitted by the exact-import Go
// source collector. Source arguments and key bytes are never parameters.
func GoSourceCallParameters(ruleID, fact string) GoSourceParameters {
	switch ruleID {
	case GoRandomReadRule:
		switch fact {
		case "crypto/rand.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1",
			"crypto/rand.Reader.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1",
			"io.ReadFull(crypto/rand.Reader,<opaque>); role=random-read-source; provenance=bounded-go-rng-v1":
			return GoSourceParameters{Valid: true, Algorithm: "Go crypto/rand source (implementation unresolved)", Role: "random-read-source-observation"}
		}
	case GoConstantTimeCompareRule:
		if fact == "crypto/subtle.ConstantTimeCompare(<opaque>); role=constant-time-comparison-source; provenance=bounded-go-subtle-v1" {
			return GoSourceParameters{Valid: true, Algorithm: "Constant-time comparison", Role: "comparison-source-observation"}
		}
	}
	return GoSourceParameters{}
}
