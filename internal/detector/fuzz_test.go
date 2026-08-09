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
