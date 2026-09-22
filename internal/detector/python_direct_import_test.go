//go:build cgo

package detector

import (
	"fmt"
	"strings"
	"testing"
)

func TestNativePythonDirectImportsAreBoundedAndUnambiguous(t *testing.T) {
	for _, tc := range []struct {
		name, source, target string
		want                 bool
	}{
		{"rsa-alias", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nkey = make(key_size=3072, public_exponent=65537)\n", "rsa.generate_private_key", true},
		{"rsa-direct", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\nkey = generate_private_key(key_size=2048, public_exponent=65537)\n", "rsa.generate_private_key", true},
		{"multiline", "from cryptography.hazmat.primitives.asymmetric.rsa import (generate_private_key as make)\nkey = make(\n public_exponent=65537,\n key_size=3072,\n)\n", "rsa.generate_private_key", true},
		{"ec-alias", "from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key as make\nkey = make(curve)\n", "ec.generate_private_key", true},
		{"lookalike", "from notcryptography.rsa import generate_private_key as make\nkey = make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"assignment", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nmake = other\nkey = make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"parameter", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\ndef f(make):\n return make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"reimport", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nfrom other import make\nkey = make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"wildcard", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nfrom other import *\nkey = make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"globals", "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nglobals()['make'] = other\nkey = make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"before-import", "key = make(key_size=3072)\nfrom cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\n", "rsa.generate_private_key", false},
		{"nested-import", "def f():\n from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\n return make(key_size=3072)\n", "rsa.generate_private_key", false},
		{"comment", "# from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nkey = make(key_size=3072)\n", "rsa.generate_private_key", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, ok := newNativePythonAnalyzer([]byte(tc.source))
			if !ok {
				t.Fatal("native parse unavailable")
			}
			found := false
			for i, line := range strings.Split(tc.source, "\n") {
				for _, fact := range a.Analyze(i+1, line).Facts {
					if strings.Contains(fact, tc.target+"(") {
						found = true
					}
				}
			}
			if found != tc.want {
				t.Fatalf("direct import attribution=%t want=%t", found, tc.want)
			}
		})
	}
}

func TestNativePythonDirectImportBudgetClosesExpansion(t *testing.T) {
	var source strings.Builder
	for i := 0; i < 65; i++ {
		fmt.Fprintf(&source, "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make%d\n", i)
	}
	source.WriteString("key=make0(key_size=2048)\n")
	a, ok := newNativePythonAnalyzer([]byte(source.String()))
	if !ok {
		t.Fatal("native parser unavailable")
	}
	for i, line := range strings.Split(source.String(), "\n") {
		if containsFact(a.Analyze(i+1, line).Facts, "rsa.generate_private_key") {
			t.Fatal("over-budget direct imports expanded")
		}
	}
}
