package detector

import (
	"strings"
	"testing"
)

func TestPythonLexicalMasksInertStringsWithoutLosingCalls(t *testing.T) {
	source := "from cryptography.hazmat.primitives.asymmetric import rsa as r\n" +
		"note = \"rsa.generate_private_key(key_size=1024) PQC_PY_STRING_CANARY_5198\"\n" +
		"def explain():\n return '''rsa.generate_private_key(\n key_size=1024)'''\n" +
		"key = r.generate_private_key(public_exponent=65537, key_size=3072) # rsa.generate_private_key(key_size=1024)\n" +
		"label = f\"rsa.generate_private_key(key_size=1024)\"\n"
	lines, ok := maskPythonSource([]byte(source))
	if !ok || len(lines) != 8 {
		t.Fatalf("valid source rejected or line count changed: ok=%v lines=%d", ok, len(lines))
	}
	for _, line := range []int{2, 4, 5, 7} {
		if strings.Contains(lines[line-1], "rsa.generate_private_key") || strings.Contains(lines[line-1], "PQC_PY_STRING_CANARY_5198") {
			t.Fatalf("inert string entered lexical evidence on line %d", line)
		}
	}
	if !strings.Contains(lines[6-1], "r.generate_private_key(public_exponent=65537, key_size=3072)") || strings.Contains(lines[6-1], "1024") {
		t.Fatal("real call or comment masking changed")
	}
	if !strings.Contains(lines[0], "from cryptography.hazmat.primitives.asymmetric import rsa as r") {
		t.Fatal("real import lost")
	}
}

func TestPythonLexicalStringAmbiguityClosesCoverage(t *testing.T) {
	for _, source := range []string{
		"note = \"rsa.generate_private_key(key_size=1024)\n",
		"note = '''rsa.generate_private_key(key_size=1024)\n",
		"note = f\"{rsa.generate_private_key(key_size=1024)}\"\n",
		"note = f\"{make_key(2048)}\"\n",
		"note = fr'''prefix {rsa.generate_private_key(\nkey_size=1024)}'''\n",
		"note = f'''prefix {make_key\n(2048)}'''\n",
		strings.Repeat("x", maxPythonMaskBytes+1),
		strings.Repeat("\n", maxPythonMaskLines),
	} {
		if _, ok := maskPythonSource([]byte(source)); ok {
			t.Fatal("malformed, interpolated or over-budget lexical source accepted")
		}
	}
}

func TestPythonMalformedOrOverBudgetSourceFailsClosed(t *testing.T) {
	for _, source := range []string{
		"note = \"rsa.generate_private_key(key_size=1024)\n",
		"note = '''rsa.generate_private_key(key_size=1024)\n",
		strings.Repeat("x", maxPythonMaskBytes+1),
	} {
		a := ForSource("fixture.py", []byte(source))
		if b, ok := a.(AnalysisBudget); !ok || !b.BudgetExceeded() || a.Analyze(1, source).Searchable != "" {
			t.Fatal("unverifiable Python source could enter completed evidence")
		}
	}
}

func TestPythonLexicalEscapedQuotesAndHashRemainInert(t *testing.T) {
	source := "message = \"escaped \\\"rsa.generate_private_key(key_size=1024)\\\" # still text\"\n" +
		"# actual comment rsa.generate_private_key(key_size=1024)\n" +
		"key = rsa.generate_private_key(key_size=2048)\n" +
		"note = \"rsa.generate_private_key(key_size=1024)\"; second = rsa.generate_private_key(key_size=3072)\n" +
		"note = '''rsa.generate_private_key(key_size=1024)'''; third = rsa.generate_private_key(key_size=4096)\n"
	lines, ok := maskPythonSource([]byte(source))
	if !ok || len(lines) != 6 || strings.Contains(strings.Join(lines[:2], " "), "rsa.generate_private_key") || !strings.Contains(lines[2], "rsa.generate_private_key(key_size=2048)") ||
		strings.Count(lines[3], "rsa.generate_private_key") != 1 || !strings.Contains(lines[3], "key_size=3072") || strings.Count(lines[4], "rsa.generate_private_key") != 1 || !strings.Contains(lines[4], "key_size=4096") {
		t.Fatal("escaped quote, hash or real call misclassified")
	}
}

func TestPythonLexicalFStringInterpolationDoesNotConsumeFollowingCall(t *testing.T) {
	source := "value = f\"{letters}{digits}-_=\".encode(\"ascii\")\n" +
		"other = f'''{letters}{digits}'''.encode(\"ascii\")\n" +
		"literal = f\"{{rsa.generate_private_key(key_size=1024)}}\"\n"
	lines, ok := maskPythonSource([]byte(source))
	if !ok || len(lines) != 4 || !strings.Contains(lines[0], ".encode(") || !strings.Contains(lines[1], ".encode(") ||
		strings.Contains(lines[0], "letters") || strings.Contains(lines[1], "digits") || strings.Contains(lines[0], "ascii") || strings.Contains(lines[2], "rsa.generate_private_key") {
		t.Fatalf("ordinary f-string with following call misclassified: ok=%v lines=%q", ok, lines)
	}
}
