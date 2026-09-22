package manifest

import (
	"strings"
	"testing"
)

func TestMavenScopePreservesDefaultAndExplicitMeaning(t *testing.T) {
	for _, scope := range []string{"", "compile", "runtime", "test", "provided", "system", "import"} {
		body := `<project><dependencies><dependency><groupId>org.bouncycastle</groupId><artifactId>bcprov-jdk18on</artifactId><version>1.81</version><scope>` + scope + `</scope></dependency></dependencies></project>`
		deps, err := parseMaven(strings.NewReader(body))
		want := scope
		if want == "" {
			want = "compile"
		}
		if err != nil || len(deps) != 1 || deps[0].Scope != want {
			t.Fatalf("scope %q was not preserved/defaulted to %q", scope, want)
		}
	}
}

func TestPythonDeclarationPreservesConstraintOperator(t *testing.T) {
	for _, constraint := range []string{"==45.0.0", ">=45.0.0", "~=45.0", "!=45.0.0"} {
		name, got := splitPythonRequirement("cryptography" + constraint)
		if name != "cryptography" || got != constraint {
			t.Fatal("declared constraint lost its operator")
		}
	}
}
