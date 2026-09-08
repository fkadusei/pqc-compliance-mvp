package directory

import (
	"strings"
	"testing"
)

func FuzzFilterEscaping(f *testing.F) {
	for _, seed := range []string{"alice", `*)(objectClass=*)`, "a\\b", "δοκιμή", " leading", "bad\x00value"} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		output, err := EscapeFilterValue(input)
		if err != nil {
			return
		}
		if output == "" || strings.ContainsRune(output, 0) {
			t.Fatal("accepted filter value produced unsafe output")
		}
		for index := 0; index < len(output); index++ {
			switch output[index] {
			case '(', ')', '*':
				t.Fatal("filter metacharacter remained unescaped")
			case '\\':
				if index+2 >= len(output) || !isHex(output[index+1]) || !isHex(output[index+2]) {
					t.Fatal("filter escape is not canonical hexadecimal")
				}
				index += 2
			}
		}
	})
}

func FuzzDistinguishedNameValidation(f *testing.F) {
	for _, seed := range []string{"uid=alice,ou=people,dc=example,dc=test", `cn=Last\, First,dc=example,dc=test`, "", `uid=alice\q,dc=test`} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, input string) {
		_ = validDN(input)
	})
}

func FuzzTrustBundleParsing(f *testing.F) {
	f.Add([]byte(""))
	f.Add([]byte("-----BEGIN PRIVATE KEY-----"))
	f.Add([]byte("-----BEGIN CERTIFICATE-----\nAA==\n-----END CERTIFICATE-----\n"))
	f.Fuzz(func(t *testing.T, value []byte) {
		pool, err := parseTrustBundle(value)
		if err == nil && pool == nil {
			t.Fatal("successful trust parse returned no pool")
		}
		if err != nil && pool != nil {
			t.Fatal("failed trust parse returned a pool")
		}
	})
}
