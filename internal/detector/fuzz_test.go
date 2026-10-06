package detector

import (
	"strings"
	"testing"
)

func FuzzPythonAnalyzer(f *testing.F) {
	f.Add("# rsa.generate_private_key()\nkey = rsa.generate_private_key(key_size=2048)\n")
	f.Add("\"\"\"ECDSA docs\"\"\"\n")
	f.Add("from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key as make\nkey=make(public_exponent=65537,key_size=3072)\n")
	f.Add("from cryptography.hazmat.primitives.asymmetric.ec import generate_private_key as make\ndef f(make):\n return make(curve)\n")
	f.Add("from cryptography.hazmat.primitives.asymmetric import rsa\ndef make_key(bits):\n return rsa.generate_private_key(public_exponent=65537,key_size=bits)\nkey=make_key(3072)\n")
	f.Add("note = \"rsa.generate_private_key(key_size=1024) PQC_PY_FUZZ_CANARY\"\n")
	f.Add("label = f\"{rsa.generate_private_key(key_size=2048)}\"\n")
	f.Add("note = '''rsa.generate_private_key(\nkey_size=1024)'''\n")
	f.Add("note = \"rsa.generate_private_key(key_size=1024)\n")
	f.Fuzz(func(t *testing.T, source string) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("f.py", []byte(source))
		for i, line := range strings.Split(source, "\n") {
			_ = a.Analyze(i+1, line)
		}
	})
}

func FuzzCStyleAnalyzers(f *testing.F) {
	f.Add("f.java", `class F { Object k() throws Exception { return KeyPairGenerator.getInstance("RSA"); } }`)
	f.Add("f.java", `class KeyPairGenerator { static Object getInstance(String value) { return value; } } class F { Object k() { return KeyPairGenerator.getInstance("RSA"); } }`)
	f.Add("f.js", `const crypto = require("crypto"); crypto.generateKeyPairSync("rsa");`)
	f.Add("f.ts", `const value: string = "RSA documentation";`)
	f.Add("f.c", `EVP_PKEY_CTX *ctx(void) { return EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL); }`)
	f.Add("f.cpp", `auto cipher() { return EVP_CIPHER_fetch(nullptr, "AES-256-GCM", nullptr); }`)
	f.Add("f.cs", `class F { object Key() { return RSA.Create(); } }`)
	f.Add("f.cs", `class RSA { public static object Create() { return new object(); } } class F { string note = "RSA.Create()"; object Key() { return RSA.Create(); } }`)
	f.Fuzz(func(t *testing.T, path, source string) {
		if len(path) > 256 || len(source) > 64*1024 {
			t.Skip()
		}
		ext := ".js"
		for _, candidate := range []string{".java", ".js", ".jsx", ".ts", ".tsx", ".c", ".cc", ".cpp", ".h", ".hpp", ".cs"} {
			if strings.HasSuffix(strings.ToLower(path), candidate) {
				ext = candidate
				break
			}
		}
		a := ForSource("f"+ext, []byte(source))
		for i, line := range strings.Split(source, "\n") {
			_ = a.Analyze(i+1, line)
		}
	})
}
