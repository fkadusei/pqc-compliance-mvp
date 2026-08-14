package contentdigest

import (
	"strings"
	"testing"
)

func TestClosedDigestRegistry(t *testing.T) {
	tests := []struct {
		algorithm Algorithm
		length    int
	}{
		{SHA256, 71},
		{SHA384, 103},
		{SHA3_384, 105},
		{SHA3_512, 137},
	}
	for _, test := range tests {
		digest, err := Compute([]byte("pqcscan-content"), test.algorithm)
		if err != nil || len(digest) != test.length {
			t.Fatalf("algorithm=%s digest=%q err=%v", test.algorithm, digest, err)
		}
		if err := Verify([]byte("pqcscan-content"), digest); err != nil {
			t.Fatal(err)
		}
		if err := Verify([]byte("changed"), digest); err == nil {
			t.Fatalf("changed content matched %s", test.algorithm)
		}
	}
	for _, invalid := range []string{"", "sha1:" + strings.Repeat("0", 40), "SHA256:" + strings.Repeat("0", 64), "sha256:" + strings.Repeat("A", 64)} {
		if err := Validate(invalid); err == nil {
			t.Errorf("invalid digest %q was accepted", invalid)
		}
	}
}
