package cryptodb

import "testing"

func TestGoSourceCallFactsAreClosed(t *testing.T) {
	db, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]Rule{}
	for _, rule := range db.Rules {
		rules[rule.ID] = rule
	}
	for _, tc := range []struct {
		rule string
		fact string
		want string
	}{
		{GoRandomReadRule, "crypto/rand.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1", "Go crypto/rand source (implementation unresolved)"},
		{GoRandomReadRule, "crypto/rand.Reader.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1", "Go crypto/rand source (implementation unresolved)"},
		{GoRandomReadRule, "io.ReadFull(crypto/rand.Reader,<opaque>); role=random-read-source; provenance=bounded-go-rng-v1", "Go crypto/rand source (implementation unresolved)"},
		{GoConstantTimeCompareRule, "crypto/subtle.ConstantTimeCompare(<opaque>); role=constant-time-comparison-source; provenance=bounded-go-subtle-v1", "Constant-time comparison"},
		{GoCTRSourceRule, "crypto/cipher.NewCTR(<opaque>); role=ctr-stream-construction-source; block=unknown; iv=unknown; direction=unknown; provenance=bounded-go-ctr-v1", "CTR (block algorithm unresolved)"},
		{GoCTRSourceRule, "crypto/cipher.NewCTR(<opaque>); role=ctr-stream-transform-source; block=unknown; iv=unknown; direction=unknown; provenance=bounded-go-ctr-v1", "CTR (block algorithm unresolved)"},
	} {
		p := GoSourceCallParameters(tc.rule, tc.fact)
		if !p.Valid || p.Algorithm != tc.want || p.Role == "" || !rules[tc.rule].Matches(tc.fact) || rules[tc.rule].QuantumRisk || rules[tc.rule].Status != "GRAY" {
			t.Fatalf("source rule invalid: %+v", tc)
		}
		for _, changed := range []string{tc.fact + "; key=secret", tc.fact + "KEY_CANARY", "math/rand.Read(<opaque>); role=random-read-source; provenance=bounded-go-rng-v1"} {
			if GoSourceCallParameters(tc.rule, changed).Valid {
				t.Fatal("unreviewed or sensitive Go source fact admitted")
			}
		}
	}
}
