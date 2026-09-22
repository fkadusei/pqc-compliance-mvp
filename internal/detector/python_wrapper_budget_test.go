//go:build cgo

package detector

import (
	"fmt"
	"strings"
	"testing"
)

func TestNativePythonWrapperBudgetBoundary(t *testing.T) {
	for _, count := range []int{32, 33} {
		var source strings.Builder
		source.WriteString("from cryptography.hazmat.primitives.asymmetric import rsa\n")
		for i := 0; i < count; i++ {
			fmt.Fprintf(&source, "def make%d(bits):\n return rsa.generate_private_key(public_exponent=65537,key_size=bits)\n", i)
		}
		source.WriteString("key=make0(3072)\n")
		a, ok := newNativePythonAnalyzer([]byte(source.String()))
		if !ok {
			t.Fatal("native parser unavailable")
		}
		filter := a.(RuleFilter)
		facts, _ := filter.RuleFacts(3, "rsa")
		proof := false
		for _, fact := range facts {
			if fact == pythonWrapperProof {
				proof = true
			}
		}
		if proof != (count == 32) {
			t.Fatalf("wrapper cap not enforced at %d candidates", count)
		}
	}
}
