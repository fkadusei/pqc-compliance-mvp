package detector

import (
	"strings"
	"testing"
)

func TestCSharpStaticOwnershipArityAndPrivacy(t *testing.T) {
	for _, source := range []string{
		`using System.Security.Cryptography; class C { void F(){HMACSHA3_256.HashData(KEY_CANARY,DATA_CANARY);SHA3_384.TryHashData(DATA_CANARY,DESTINATION_CANARY,out written);} }`,
		`using H=System.Security.Cryptography.HMACSHA3_256; using S=System.Security.Cryptography.SHA3_384; class C { void F(){H.HashData(KEY_CANARY,DATA_CANARY);S.TryHashData(DATA_CANARY,DESTINATION_CANARY,out written);} }`,
		`class C { void F(){global::System.Security.Cryptography.HMACSHA3_256.HashData(KEY_CANARY,DATA_CANARY);System.Security.Cryptography.SHA3_384.TryHashData(DATA_CANARY,DESTINATION_CANARY,out written);} }`,
	} {
		for _, rule := range []string{"csharp-static-mac", "csharp-static-hash"} {
			facts := inventoryFacts(source, rule)
			if len(facts) != 1 || !strings.Contains(facts[0], "static-role=source-call; ownership=owned;") || strings.Contains(facts[0], "CANARY") {
				t.Fatalf("static admission differs: %v", facts)
			}
		}
	}
	for _, body := range []string{`HMACSHA256.HashData(key);`, `HMACSHA256.TryHashData(key,data,destination,written);`, `HMACSHA256.HashData(32,data);`, `HMACSHA256.HashData("KEY_CANARY",data);`, `HMACSHA256.HashData(key:key,data:data);`} {
		facts := inventoryFacts("using System.Security.Cryptography; class C { void F(){"+body+"} }", "csharp-static-mac")
		if len(facts) != 1 || !strings.Contains(facts[0], "static-role=unresolved-call;") || strings.Contains(facts[0], "CANARY") {
			t.Fatalf("unsupported shape gained operation or lost inventory: %v", facts)
		}
	}
}

func TestCSharpStaticLookalikesAreNotVerifiedCrypto(t *testing.T) {
	for _, source := range []string{
		`using System.Security.Cryptography; class HMACSHA256 {} class C { void F(){HMACSHA256.HashData(key,data);} }`,
		`using System.Security.Cryptography; class SHA3_256 {} class C { void F(){SHA3_256.HashData(data);} }`,
		`using H=Other.HMACSHA256; class C { void F(){H.HashData(key,data);} }`,
		`using System.Security.Cryptography; class C { void F(){var HMACSHA256=other;HMACSHA256.HashData(key,data);} }`,
		`using System.Security.Cryptography; class C { string note="HMACSHA256.HashData(key,data);SHA3_256.HashData(data)"; }`,
	} {
		for _, rule := range []string{"csharp-static-mac", "csharp-static-hash"} {
			for _, fact := range inventoryFacts(source, rule) {
				if strings.Contains(fact, "static-role=source-call;") {
					t.Fatal("lookalike gained verified static operation")
				}
			}
		}
	}
}
