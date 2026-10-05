//go:build cgo

package detector

import (
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func TestNativeJavaFiltersDescriptionsAndExtractsCryptoCalls(t *testing.T) {
	source := []byte(`import java.security.KeyPairGenerator;
class Service {
  String documentation = "KeyPairGenerator.getInstance(\"EC\")";
  void log(String value) {}
  Object key() throws Exception {
    log("KeyPairGenerator.getInstance(\"EC\")");
    return KeyPairGenerator.getInstance(
      "RSA"
    );
  }
}`)
	a := ForSource("Service.java", source)
	for _, line := range []int{3, 6} {
		got := a.Analyze(line, strings.Split(string(source), "\n")[line-1])
		if got.Searchable != "" || len(got.Facts) != 0 {
			t.Fatalf("descriptive Java text remained searchable on line %d: %+v", line, got)
		}
	}
	call := a.Analyze(7, "    return KeyPairGenerator.getInstance(")
	if call.Detector != "java-tree-sitter-v4" || call.Confidence != "HIGH" || !containsFact(call.Facts, `KeyPairGenerator.getInstance("RSA")`) {
		t.Fatalf("missing native Java call fact: %+v", call)
	}
}

func TestNativeJavaTracksTypedCryptoVariables(t *testing.T) {
	source := []byte(`import java.security.KeyPairGenerator;
class Service {
  void key() throws Exception {
    KeyPairGenerator kpg = KeyPairGenerator.getInstance("EC");
    kpg.initialize(new ECGenParameterSpec("secp256r1"));
  }
}`)
	a := ForSource("Service.java", source)
	call := a.Analyze(5, `    kpg.initialize(new ECGenParameterSpec("secp256r1"));`)
	if call.Detector != "java-tree-sitter-v4" || !containsFact(call.Facts, `KeyPairGenerator.initialize`, `secp256r1`) {
		t.Fatalf("typed Java receiver was not canonicalized: %+v", call)
	}
}

func TestNativeJavaScriptAliasesAndFiltersGenericCalls(t *testing.T) {
	source := []byte(`import { generateKeyPairSync as makePair } from "node:crypto";
console.log("RS256 migration documentation");
const key = makePair("rsa", { modulusLength: 3072 });`)
	a := ForSource("service.js", source)
	description := a.Analyze(2, `console.log("RS256 migration documentation");`)
	if description.Searchable != "" || len(description.Facts) != 0 {
		t.Fatalf("generic descriptive call remained searchable: %+v", description)
	}
	call := a.Analyze(3, `const key = makePair("rsa", { modulusLength: 3072 });`)
	if call.Detector != "javascript-tree-sitter-v2" || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`, "modulusLength: 3072") {
		t.Fatalf("missing native JavaScript call fact: %+v", call)
	}
	if strings.Contains(call.Searchable, "rsa") {
		t.Fatalf("literal argument leaked into searchable source instead of semantic facts: %+v", call)
	}
}

func TestNativeTypeScriptAndTSX(t *testing.T) {
	tests := []struct {
		path   string
		source string
		line   int
	}{
		{
			path: "keys.ts",
			source: `import { generateKeyPairSync as makePair } from "node:crypto";
const pair: object = makePair("rsa", { modulusLength: 2048 });`,
			line: 2,
		},
		{
			path: "Keys.tsx",
			source: `import { generateKeyPairSync } from "node:crypto";
const banner = <div>RS256 migration documentation</div>;
const pair = generateKeyPairSync("rsa", { modulusLength: 2048 });`,
			line: 3,
		},
	}
	for _, tc := range tests {
		t.Run(tc.path, func(t *testing.T) {
			a := ForSource(tc.path, []byte(tc.source))
			call := a.Analyze(tc.line, strings.Split(tc.source, "\n")[tc.line-1])
			if call.Detector != "typescript-tree-sitter-v1" || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`) {
				t.Fatalf("missing native TypeScript fact: %+v", call)
			}
		})
	}
}

func TestNativeCommonJSDestructuringAlias(t *testing.T) {
	source := []byte(`const { generateKeyPairSync: makePair } = require("crypto");
const pair = makePair("rsa", { modulusLength: 2048 });`)
	a := ForSource("service.js", source)
	call := a.Analyze(2, `const pair = makePair("rsa", { modulusLength: 2048 });`)
	if call.Detector != "javascript-tree-sitter-v2" || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`) {
		t.Fatalf("missing destructured CommonJS alias fact: %+v", call)
	}
}

func TestNativeJWTLibraryCallIsActiveButUnboundLookalikeIsNot(t *testing.T) {
	source := []byte(`const jwt = require("jsonwebtoken");
const mock = { sign() {} };
mock.sign("RS256 documentation");
jwt.sign(payload, privateKey, { algorithm: "RS256" });`)
	a := ForSource("tokens.js", source)
	lookalike := a.Analyze(3, `mock.sign("RS256 documentation");`)
	if lookalike.Searchable != "" || len(lookalike.Facts) != 0 {
		t.Fatalf("unbound lookalike call was treated as crypto: %+v", lookalike)
	}
	call := a.Analyze(4, `jwt.sign(payload, privateKey, { algorithm: "RS256" });`)
	if call.Detector != "javascript-tree-sitter-v2" || !containsFact(call.Facts, `jsonwebtoken.sign`, `RS256`) {
		t.Fatalf("bound jsonwebtoken call was not canonicalized: %+v", call)
	}
}

func TestNativeSemanticFactsRedactNonAlgorithmStrings(t *testing.T) {
	const canary = "PQC-SECRET-RSA-CANARY-DO-NOT-REPORT"
	source := []byte(`import crypto from "node:crypto";
crypto.generateKeyPairSync("rsa", {
  modulusLength: 3072,
  privateKeyEncoding: { type: "pkcs8", passphrase: "` + canary + `" }
});`)
	a := ForSource("keys.js", source)
	call := a.Analyze(2, `crypto.generateKeyPairSync("rsa", {`)
	if call.Detector != "javascript-tree-sitter-v2" || !containsFact(call.Facts, `generateKeyPairSync("rsa"`, `modulusLength: 3072`, `"<redacted>"`) {
		t.Fatalf("missing redacted native fact: %+v", call)
	}
	if strings.Contains(strings.Join(call.Facts, " "), canary) {
		t.Fatalf("non-algorithm string leaked into semantic facts: %+v", call)
	}
}

func TestSafeCryptoLiteralAllowlist(t *testing.T) {
	for _, value := range []string{`"RSA"`, `"AES/GCM/NoPadding"`, `"AES/ECB/NoPadding"`, `"AES/CBC/PKCS5Padding"`, `"DESede"`, `"RC4"`, `"MD5"`, `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`, `"ML-KEM-768"`, `"X25519MLKEM768"`, `"secp256r1"`, `"RS256"`, `"ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256"`, `"X25519MLKEM768:X25519"`} {
		if !safeCryptoLiteral(value) {
			t.Errorf("expected algorithm literal to be retained: %s", value)
		}
	}
	for _, value := range []string{`"PQC-SECRET-RSA-CANARY"`, `"billing:write"`, `"ECDHE-RSA-AES256-GCM-SHA384:PQC-SECRET-CANARY"`, `"migration documentation RSA"`, `"correct-horse-battery-staple"`} {
		if safeCryptoLiteral(value) {
			t.Errorf("expected non-algorithm literal to be redacted: %s", value)
		}
	}
}

func TestNativeParseBudgetIsBoundedAndSizeScaled(t *testing.T) {
	if got := nativeParseBudgetMicros(0); got != minNativeParseMicros {
		t.Fatalf("unexpected minimum parse budget: %d", got)
	}
	if got := nativeParseBudgetMicros(64 * 1024); got != minNativeParseMicros+64*1024 {
		t.Fatalf("parse budget did not scale with source size: %d", got)
	}
	if got := nativeParseBudgetMicros(10 * 1024 * 1024); got != maxNativeParseMicros {
		t.Fatalf("parse budget exceeded hard maximum: %d", got)
	}
}

func TestNativeTemplateInterpolationRetainsExecutableCryptoCall(t *testing.T) {
	source := []byte("import { generateKeyPairSync as makePair } from \"node:crypto\";\nconst value = `key: ${makePair(\"rsa\", { modulusLength: 2048 })}`;")
	a := ForSource("service.ts", source)
	call := a.Analyze(2, "const value = `key: ${makePair(\"rsa\", { modulusLength: 2048 })}`;")
	if call.Detector != "typescript-tree-sitter-v1" || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`) {
		t.Fatalf("template interpolation call was lost: %+v", call)
	}
}

func TestNativeCallBudgetFallsBack(t *testing.T) {
	var source strings.Builder
	source.WriteString(`import { generateKeyPairSync } from "node:crypto";\n`)
	for i := 0; i <= maxNativeCallFacts; i++ {
		source.WriteString(`generateKeyPairSync("rsa", { modulusLength: 2048 });\n`)
	}
	a := ForSource("many.js", []byte(source.String()))
	got := a.Analyze(2, `generateKeyPairSync("rsa", { modulusLength: 2048 });`)
	if got.Detector != "javascript-lexical-v4" {
		t.Fatalf("expected bounded native parser to use lexical fallback: %+v", got)
	}
}

func TestNativeCOpenSSLCallsAndFiltersLookalikes(t *testing.T) {
	source := []byte(`#include <openssl/evp.h>
static const char *documentation = "EVP_PKEY_RSA migration example";
void audit_RSA_generate_key(void);
EVP_PKEY_CTX *new_context(void) {
  audit_RSA_generate_key();
  return EVP_PKEY_CTX_new_id(
    EVP_PKEY_RSA,
    NULL
  );
}`)
	a := ForSource("keys.c", source)
	for _, line := range []int{1, 2, 3, 5} {
		got := a.Analyze(line, strings.Split(string(source), "\n")[line-1])
		if got.Searchable != "" || len(got.Facts) != 0 {
			t.Fatalf("non-crypto C syntax remained searchable on line %d: %+v", line, got)
		}
	}
	call := a.Analyze(6, "  return EVP_PKEY_CTX_new_id(")
	facts, restricted := a.(RuleFilter).RuleFacts(6, cryptodb.OpenSSLRSASourceRule)
	if call.Detector != "c-tree-sitter-v1" || !restricted || len(facts) != 1 || !cryptodb.OpenSSLRSASourceParameters(facts).Valid || !strings.Contains(facts[0], "role=context-construction") || strings.Contains(strings.Join(call.Facts, " "), "EVP_PKEY_RSA") {
		t.Fatalf("OpenSSL context must be an opaque source request: %+v facts=%v", call, facts)
	}
}

func TestNativeCOpenSSLTLSConfigurationRetainsOnlyValidatedLists(t *testing.T) {
	const canary = "PQC-SECRET-TLS-CANARY"
	source := []byte(`int configure(SSL_CTX *ctx) {
  SSL_CTX_set_cipher_list(ctx,
    "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256");
  return SSL_CTX_set1_groups_list(ctx,
    "X25519MLKEM768:X25519");
}
int secret(SSL_CTX *ctx) {
  return SSL_CTX_set_cipher_list(ctx, "ECDHE-RSA-AES256-GCM-SHA384:` + canary + `");
}`)
	a := ForSource("tls.c", source)
	ciphers := a.Analyze(2, "  SSL_CTX_set_cipher_list(ctx,")
	if ciphers.Detector != "c-tree-sitter-v1" || !containsFact(ciphers.Facts, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256") {
		t.Fatalf("validated OpenSSL cipher list was not retained: %+v", ciphers)
	}
	groups := a.Analyze(4, "  return SSL_CTX_set1_groups_list(ctx,")
	if !containsFact(groups.Facts, "X25519MLKEM768:X25519") {
		t.Fatalf("validated OpenSSL group list was not retained: %+v", groups)
	}
	secret := a.Analyze(8, `  return SSL_CTX_set_cipher_list(ctx, "unsafe");`)
	joined := strings.Join(secret.Facts, " ")
	if !strings.Contains(joined, `"<redacted>"`) || strings.Contains(joined, canary) {
		t.Fatalf("unvalidated OpenSSL cipher text was not redacted: %+v", secret)
	}
}

func TestNativeCPropagatesOnlyValidatedConstCipherLists(t *testing.T) {
	const canary = "PQC-SECRET-CONST-CANARY"
	source := []byte(`int configure(SSL_CTX *ctx) {
  const char *ciphers =
    "ECDHE-RSA-AES256-GCM-SHA384:"
    "ECDHE-ECDSA-AES128-GCM-SHA256";
  const char *secret = "ECDHE-RSA-AES256-GCM-SHA384:` + canary + `";
  SSL_CTX_set_cipher_list(ctx, secret);
  return SSL_CTX_set_cipher_list(ctx, ciphers);
}`)
	a := ForSource("tls.c", source)
	unsafeCall := a.Analyze(6, "  SSL_CTX_set_cipher_list(ctx, secret);")
	if containsFact(unsafeCall.Facts, canary) || containsFact(unsafeCall.Facts, "ECDHE-RSA") {
		t.Fatalf("unsafe const string propagated into C facts: %+v", unsafeCall)
	}
	validatedCall := a.Analyze(7, "  return SSL_CTX_set_cipher_list(ctx, ciphers);")
	if !containsFact(validatedCall.Facts, "ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256") {
		t.Fatalf("validated const cipher list was not propagated: %+v", validatedCall)
	}
}

func TestNativeCppRetainsAlgorithmsAndRedactsOtherStrings(t *testing.T) {
	const canary = "PQC-SECRET-OPENSSL-PROPERTIES-CANARY"
	source := []byte(`#include <openssl/evp.h>
EVP_CIPHER *cipher() {
  return EVP_CIPHER_fetch(
    nullptr,
    "AES-256-GCM",
    "` + canary + `"
  );
}`)
	a := ForSource("cipher.cpp", source)
	call := a.Analyze(3, "  return EVP_CIPHER_fetch(")
	joined := strings.Join(call.Facts, " ")
	if call.Detector != "cpp-tree-sitter-v1" || call.Confidence != "HIGH" || !strings.Contains(joined, `EVP_CIPHER_fetch(nullptr, "AES-256-GCM", "<redacted>")`) {
		t.Fatalf("missing redacted native C++ fact: %+v", call)
	}
	if strings.Contains(joined, canary) {
		t.Fatalf("non-algorithm C++ string leaked into semantic facts: %+v", call)
	}
}

func TestNativeCppHeaderUsesCppGrammar(t *testing.T) {
	source := []byte(`inline EVP_PKEY_CTX *pqc_context() {
  return EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);
}`)
	a := ForSource("crypto.hpp", source)
	call := a.Analyze(2, `  return EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr);`)
	if call.Detector != "cpp-tree-sitter-v1" || !containsFact(call.Facts, `EVP_PKEY_CTX_new_from_name(nullptr, "ML-KEM-768", nullptr)`) {
		t.Fatalf("C++ header did not use native grammar: %+v", call)
	}
}

func TestNativeCSharpAliasesAndCryptoOperations(t *testing.T) {
	const canary = "PQC-SECRET-CSHARP-PROVIDER-CANARY"
	source := []byte(`using RsaAlgorithm = System.Security.Cryptography.RSA;
class Service {
  string Documentation = "RsaAlgorithm.Create() migration example";
  void Log(string value) {}
  byte[] Sign(byte[] data) {
    Log("RSA.Create() documentation");
    using var signer = RsaAlgorithm.Create("` + canary + `");
    return signer.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);
  }
}`)
	a := ForSource("Service.cs", source)
	for _, line := range []int{3, 6} {
		got := a.Analyze(line, strings.Split(string(source), "\n")[line-1])
		if got.Searchable != "" || len(got.Facts) != 0 {
			t.Fatalf("descriptive C# syntax remained searchable on line %d: %+v", line, got)
		}
	}
	create := a.Analyze(7, `    using var signer = RsaAlgorithm.Create("provider");`)
	if create.Detector != "csharp-tree-sitter-v9" || create.Confidence != "HIGH" || !containsFact(create.Facts, `RSA.Create(<redacted>)`, "ownership=owned") {
		t.Fatalf("missing canonical redacted C# factory fact: %+v", create)
	}
	if strings.Contains(strings.Join(create.Facts, " "), canary) {
		t.Fatalf("C# provider canary leaked into semantic facts: %+v", create)
	}
	sign := a.Analyze(8, "    return signer.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pss);")
	if sign.Detector != "csharp-tree-sitter-v9" || !containsFact(sign.Facts, "RSA.SignData", "RSASignaturePadding.Pss") {
		t.Fatalf("typed C# receiver was not canonicalized: %+v", sign)
	}
}

func TestNativeCSharpObjectCreationAndInterpolatedCall(t *testing.T) {
	source := []byte(`using System.Security.Cryptography;
class Service {
  object Encrypt(byte[] key) {
    using var cipher = new AesGcm(key);
    var diagnostic = $"created {RSA.Create()}";
    return cipher;
  }
}`)
	a := ForSource("Service.cs", source)
	constructor := a.Analyze(4, "    using var cipher = new AesGcm(key);")
	if constructor.Detector != "csharp-tree-sitter-v9" || !containsFact(constructor.Facts, "new AesGcm(<redacted>)", "ownership=owned") {
		t.Fatalf("missing C# AES-GCM constructor fact: %+v", constructor)
	}
	interpolated := a.Analyze(5, `    var diagnostic = $"created {RSA.Create()}";`)
	if interpolated.Detector != "csharp-tree-sitter-v9" || !containsFact(interpolated.Facts, "RSA.Create(<redacted>)", "ownership=unresolved") {
		t.Fatalf("crypto call inside C# interpolation was lost: %+v", interpolated)
	}
	if strings.Contains(interpolated.Searchable, "created") {
		t.Fatalf("C# interpolated descriptive text remained searchable: %+v", interpolated)
	}
}

func TestNativeCSharpRejectsUnboundLookalikes(t *testing.T) {
	source := []byte(`class FakeRsa { public object Create() => new object(); }
class Service {
  object Build() {
    var notrsa = new FakeRsa();
    return notrsa.Create();
  }
}`)
	a := ForSource("Service.cs", source)
	call := a.Analyze(5, "    return notrsa.Create();")
	if call.Searchable != "" || len(call.Facts) != 0 {
		t.Fatalf("unbound C# lookalike was treated as cryptography: %+v", call)
	}
}
