//go:build cgo

package detector

import (
	"strings"
	"testing"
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
	if call.Detector != "java-tree-sitter-v1" || call.Confidence != "HIGH" || !containsFact(call.Facts, `KeyPairGenerator.getInstance("RSA")`) {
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
	if call.Detector != "java-tree-sitter-v1" || !containsFact(call.Facts, `KeyPairGenerator.initialize`, `secp256r1`) {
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
	if call.Detector != "javascript-tree-sitter-v1" || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`, "modulusLength: 3072") {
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
	if call.Detector != "javascript-tree-sitter-v1" || !containsFact(call.Facts, `crypto.generateKeyPairSync("rsa"`) {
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
	if call.Detector != "javascript-tree-sitter-v1" || !containsFact(call.Facts, `jsonwebtoken.sign`, `RS256`) {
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
	if call.Detector != "javascript-tree-sitter-v1" || !containsFact(call.Facts, `generateKeyPairSync("rsa"`, `modulusLength: 3072`, `"<redacted>"`) {
		t.Fatalf("missing redacted native fact: %+v", call)
	}
	if strings.Contains(strings.Join(call.Facts, " "), canary) {
		t.Fatalf("non-algorithm string leaked into semantic facts: %+v", call)
	}
}

func TestSafeCryptoLiteralAllowlist(t *testing.T) {
	for _, value := range []string{`"RSA"`, `"AES/GCM/NoPadding"`, `"RSA/ECB/OAEPWithSHA-256AndMGF1Padding"`, `"ML-KEM-768"`, `"X25519MLKEM768"`, `"secp256r1"`, `"RS256"`} {
		if !safeCryptoLiteral(value) {
			t.Errorf("expected algorithm literal to be retained: %s", value)
		}
	}
	for _, value := range []string{`"PQC-SECRET-RSA-CANARY"`, `"billing:write"`, `"migration documentation RSA"`, `"correct-horse-battery-staple"`} {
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
	if got.Detector != "javascript-lexical-v1" {
		t.Fatalf("expected bounded native parser to use lexical fallback: %+v", got)
	}
}
