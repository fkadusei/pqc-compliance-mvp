package webaccess

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
)

func TestPKCES256IsCanonicalRedactedAndDowngradeClosed(t *testing.T) {
	verifier, challenge, err := issuePKCE(bytes.NewReader(bytes.Repeat([]byte{0x61}, opaqueBytes)))
	if err != nil || ValidatePKCE(verifier, challenge) != nil || len(verifier.Reveal()) != 43 || len(challenge.Value) != 43 {
		t.Fatalf("verifier=%v challenge=%+v error=%v", verifier, challenge, err)
	}
	encoded, _ := json.Marshal(verifier)
	if bytes.Contains(encoded, []byte(verifier.Reveal())) || strings.Contains(fmt.Sprintf("%v %#v", verifier, verifier), verifier.Reveal()) {
		t.Fatal("PKCE verifier leaked")
	}
	plain := challenge
	plain.Method = "plain"
	if !errors.Is(ValidatePKCE(verifier, plain), ErrInvalidContract) {
		t.Fatal("PKCE plain downgrade accepted")
	}
	changed := challenge
	changed.Value = strings.Repeat("A", 43)
	if ValidatePKCE(verifier, changed) == nil {
		t.Fatal("changed PKCE challenge accepted")
	}
}

func TestOpaqueParserRejectsNonCanonicalOrWrongSizedValues(t *testing.T) {
	value, _, _ := issueCorrelation(bytes.NewReader(bytes.Repeat([]byte{0x51}, opaqueBytes)), PurposeSession)
	parsed, err := ParseOpaqueValue(value.Reveal())
	if err != nil || parsed.Reveal() != value.Reveal() {
		t.Fatal("canonical opaque value rejected")
	}
	for _, candidate := range []string{"", value.Reveal() + "=", value.Reveal()[:42], strings.Repeat("_", 44)} {
		if _, err := ParseOpaqueValue(candidate); err == nil {
			t.Fatalf("invalid opaque value accepted: %q", candidate)
		}
	}
}
