package detector

import (
	"strings"
	"testing"
)

func TestCSharpPBKDF2SafeDirectParameters(t *testing.T) {
	for _, tc := range []struct{ body, iterations, digest string }{
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,HashAlgorithmName.SHA256,32)`, "999", "SHA-256"},
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,OUTPUT_CANARY,60_000,HashAlgorithmName.SHA512)`, "60000", "SHA-512"},
		{`Rfc2898DeriveBytes.Pbkdf2(hashAlgorithm:HashAlgorithmName.SHA1,outputLength:32,password:PASSWORD_CANARY,iterations:1000,salt:SALT_CANARY)`, "1000", "SHA-1"},
		{`Rfc2898DeriveBytes.Pbkdf2(password:"PASSWORD_CANARY",salt:SALT_CANARY,iterations:999,hashAlgorithm:HashAlgorithmName.SHA256,outputLength:32)`, "999", "SHA-256"},
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,rounds,HashAlgorithmName.SHA256,32)`, "unknown", "SHA-256"},
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,999,algorithm,32)`, "unknown", "unknown"},
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,-1,HashAlgorithmName.SHA256,32)`, "invalid", "SHA-256"},
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,0,HashAlgorithmName.SHA256,32)`, "invalid", "SHA-256"},
		{`Rfc2898DeriveBytes.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,1_000_000_001,HashAlgorithmName.SHA256,32)`, "unknown", "SHA-256"},
	} {
		facts := inventoryFacts("using System.Security.Cryptography; class C { void F() { "+tc.body+"; } }", "csharp-pbkdf2")
		if len(facts) != 1 || !strings.Contains(facts[0], "iterations="+tc.iterations+";") || !strings.Contains(facts[0], "digest="+tc.digest+";") || strings.Contains(facts[0], "CANARY") {
			t.Fatalf("bad parameter profile: %v", facts)
		}
	}
}

func TestCSharpPBKDF2MicrosoftOwnershipAndAliases(t *testing.T) {
	for index, source := range []string{
		`using Microsoft.AspNetCore.Cryptography.KeyDerivation; class C { void F(){KeyDerivation.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,KeyDerivationPrf.HMACSHA256,100000,32);} }`,
		`using K=Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation; using P=Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivationPrf; class C { void F(){K.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,P.HMACSHA256,100000,32);} }`,
		`class C { void F(){global::Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2(PASSWORD_CANARY,SALT_CANARY,global::Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivationPrf.HMACSHA256,100000,32);} }`,
	} {
		facts := inventoryFacts(source, "csharp-pbkdf2")
		if len(facts) != 1 || !strings.Contains(facts[0], "iterations=100000; digest=SHA-256;") || strings.Contains(facts[0], "CANARY") {
			t.Fatalf("qualified Microsoft case %d differs: %v", index, facts)
		}
	}
	for _, source := range []string{
		`class C { void F(){Rfc2898DeriveBytes.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`,
		`using System.Security.Cryptography; class Rfc2898DeriveBytes {} class C { void F(){Rfc2898DeriveBytes.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`,
		`using Rfc2898DeriveBytes=Other.Rfc2898DeriveBytes; class C { void F(){Rfc2898DeriveBytes.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`,
		`using Microsoft.AspNetCore.Cryptography.KeyDerivation; class KeyDerivation {} class C { void F(){KeyDerivation.Pbkdf2(p,s,KeyDerivationPrf.HMACSHA256,999,32);} }`,
		`namespace Microsoft.AspNetCore.Cryptography.KeyDerivation { class KeyDerivation {} } class C { void F(){Microsoft.AspNetCore.Cryptography.KeyDerivation.KeyDerivation.Pbkdf2(p,s,prf,999,32);} }`,
		`using System.Security.Cryptography; class C { void F(){var Rfc2898DeriveBytes=other;Rfc2898DeriveBytes.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`,
		`using K=System.Security.Cryptography.Rfc2898DeriveBytes; class C { void F(){var K=other;K.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`,
		`using K=System.Security.Cryptography.Rfc2898DeriveBytes; class C { object K {get;} void F(){K.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`,
		`using System=Other; class C { void F(){System.Security.Cryptography.Rfc2898DeriveBytes.Pbkdf2(p,s,999,System.Security.Cryptography.HashAlgorithmName.SHA256,32);} }`,
		`using System.Security.Cryptography; class C { void F(){string text="Rfc2898DeriveBytes.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32)";} }`,
	} {
		if facts := inventoryFacts(source, "csharp-pbkdf2"); len(facts) != 0 {
			t.Fatalf("unowned/inert PBKDF2 admitted: %v", facts)
		}
	}
}

func TestCSharpPBKDF2MultilineAndSelectorShadow(t *testing.T) {
	good := `using R=System.Security.Cryptography.Rfc2898DeriveBytes; using H=System.Security.Cryptography.HashAlgorithmName;
class C { void F(){ R.Pbkdf2(
password: PASSWORD_CANARY, salt: SALT_CANARY, destination: BUFFER_CANARY,
iterations: 10000, hashAlgorithm: H.SHA384); } }`
	facts := inventoryFacts(good, "csharp-pbkdf2")
	if len(facts) != 1 || !strings.Contains(facts[0], "iterations=10000; digest=SHA-384;") {
		t.Fatalf("multiline named selector lost: %v", facts)
	}
	bad := `using System.Security.Cryptography; class HashAlgorithmName {} class C { void F(){Rfc2898DeriveBytes.Pbkdf2(p,s,999,HashAlgorithmName.SHA256,32);} }`
	facts = inventoryFacts(bad, "csharp-pbkdf2")
	if len(facts) != 1 || !strings.Contains(facts[0], "iterations=unknown; digest=unknown;") {
		t.Fatal("shadowed selector selected an overload")
	}
	facts = inventoryFacts(`using Microsoft.AspNetCore.Cryptography.KeyDerivation; class C { void F(){KeyDerivation.Pbkdf2(p,s,KeyDerivationPrf.SHA256,999,32);} }`, "csharp-pbkdf2")
	if len(facts) != 1 || !strings.Contains(facts[0], "digest=unknown;") {
		t.Fatal("nonexistent enum member became a public selector")
	}
}

func TestCSharpPBKDF2UnknownCannotBorrowArguments(t *testing.T) {
	for _, body := range []string{
		`Rfc2898DeriveBytes.Pbkdf2(999,HashAlgorithmName.SHA512,rounds,algorithm,32)`,
		`Rfc2898DeriveBytes.Pbkdf2(p,s,999,Fake.HashAlgorithmName.SHA256,32)`,
		`Rfc2898DeriveBytes.Pbkdf2(p,s,999,condition?HashAlgorithmName.SHA256:HashAlgorithmName.SHA1,32)`,
		`Rfc2898DeriveBytes.Pbkdf2(p,s,100+200,algorithm,32)`,
		`Rfc2898DeriveBytes.Pbkdf2(password:p,salt:s,iterations:999,iterations:10000,hashAlgorithm:HashAlgorithmName.SHA256)`,
		`Rfc2898DeriveBytes.Pbkdf2(p,s,999)`,
	} {
		facts := inventoryFacts("using System.Security.Cryptography; class C { void F(){"+body+";} }", "csharp-pbkdf2")
		if len(facts) != 1 || !strings.Contains(facts[0], "iterations=unknown; digest=unknown;") {
			t.Fatalf("ambiguous argument gained parameter: %v", facts)
		}
	}
}
