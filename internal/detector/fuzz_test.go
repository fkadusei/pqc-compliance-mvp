package detector

import (
	"strings"
	"testing"
)

func FuzzPythonAnalyzer(f *testing.F) {
	f.Add("# rsa.generate_private_key()\nkey = rsa.generate_private_key(key_size=2048)\n")
	f.Add("\"\"\"ECDSA docs\"\"\"\n")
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
	f.Add("f.js", `const crypto = require("crypto"); crypto.generateKeyPairSync("rsa");`)
	f.Add("f.ts", `const value: string = "RSA documentation";`)
	f.Fuzz(func(t *testing.T, path, source string) {
		if len(path) > 256 || len(source) > 64*1024 {
			t.Skip()
		}
		ext := ".js"
		for _, candidate := range []string{".java", ".js", ".jsx", ".ts", ".tsx"} {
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
