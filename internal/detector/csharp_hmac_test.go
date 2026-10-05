package detector

import (
	"strings"
	"testing"
)

func csharpHMACOperations(source string) ([]string, []string) {
	a := ForSource("Hmac.cs", []byte(source))
	var operations, factories []string
	f := a.(RuleFilter)
	for i, line := range strings.Split(source, "\n") {
		facts, _ := f.RuleFacts(i+1, "hmac")
		for _, fact := range facts {
			if strings.Contains(fact, "factory-observation") {
				factories = append(factories, fact)
			} else if strings.Contains(fact, "ComputeHash") {
				operations = append(operations, fact)
			}
		}
		_ = line
	}
	return operations, factories
}

func TestCSharpHMACReceiverAndFactoryFacts(t *testing.T) {
	for _, body := range []string{
		`using(HMAC mac=Build()) { mac.Key=key; return mac.ComputeHash(data); }`,
		`HMACSHA256 mac=new HMACSHA256(key); return mac.ComputeHash(data);`,
		`using var mac=new HMACSHA256(key); return mac.ComputeHash(data);`,
		`HMAC mac=Build(); return mac.ComputeHash(data,0,12);`,
	} {
		source := "using System.Security.Cryptography;\nclass C { byte[] M(byte[] data,byte[] key) { " + body + " } }"
		ops, _ := csharpHMACOperations(source)
		if len(ops) != 1 || ops[0] != "HMAC.ComputeHash(<redacted>); parameter-provenance=bounded-csharp-hmac-receiver-v1" {
			t.Fatalf("missing bounded operation for %s: %v", body, ops)
		}
	}
	for _, typ := range []string{"HMACSHA1", "HMACSHA256", "HMACSHA384", "HMACSHA512", "HMACMD5"} {
		ops, factories := csharpHMACOperations("using System.Security.Cryptography;\nclass C { object M() { return new " + typ + "(FACTORY_KEY_CANARY); } }")
		want := typ + "(); factory-observation"
		if typ == "HMACMD5" {
			want += "; parameter-provenance=bounded-csharp-hmac-v1"
		}
		if len(ops) != 0 || len(factories) != 1 || factories[0] != want {
			t.Fatalf("constructor semantics changed: %v %v", ops, factories)
		}
	}
}

func TestCSharpHMACReceiverConflictsClose(t *testing.T) {
	for _, body := range []string{
		`HMAC mac=Build(); mac=Other(); mac.ComputeHash(data);`,
		`HMAC mac=Build(); Pass(mac); mac.ComputeHash(data);`,
		`HMAC mac=Build(); Pass(ref mac); mac.ComputeHash(data);`,
		`HMAC mac=Build(); { object mac=Other(); mac.ComputeHash(data); }`,
		`{ HMAC mac=Build(); } mac.ComputeHash(data);`,
		`using(HMAC mac=Build()) { } mac.ComputeHash(data);`,
		`HMAC mac=Build(); object alias=mac; alias.ComputeHash(data);`,
		`HMAC mac=Build(); var f=()=>mac.ComputeHash(data);`,
		`HMAC mac=Build(); void Inner() { mac.ComputeHash(data); }`,
		`HMAC mac=Build(); mac.ComputeHash();`,
		`HMAC mac=Build(); mac.ComputeHash(data,12);`,
		`HMAC mac=Build(); mac.ComputeHash(512);`,
		`this.mac.ComputeHash(data);`,
		`string text="HMAC mac=Build(); mac.ComputeHash(data)";`,
	} {
		ops, _ := csharpHMACOperations("using System.Security.Cryptography;\nclass C { void M(byte[] data) { " + body + " } }")
		if len(ops) != 0 {
			t.Fatalf("unbound/escaped operation admitted for %s: %v", body, ops)
		}
	}
	for _, prefix := range []string{"", "using HMAC=Other.HMAC;", "using HMAC=global::global::System.Security.Cryptography.HMAC;", "using HMAC=System.Sec urity.Cryptography.HMAC;", "using System.Security.Cryptography; class HMAC {}"} {
		ops, _ := csharpHMACOperations(prefix + "\nclass C { void M(byte[] data) { HMAC mac=Build(); mac.ComputeHash(data); } }")
		if len(ops) != 0 {
			t.Fatalf("unowned type admitted: %s", prefix)
		}
	}
}

func TestCSharpHMACScopesAndQualifiedTypes(t *testing.T) {
	for _, source := range []string{
		`class C { byte[] M(byte[] data) { global::System.Security.Cryptography.HMAC mac=Build(); return mac.ComputeHash(data); } }`,
		`using Mac=System.Security.Cryptography.HMAC; class C { byte[] M(byte[] data) { Mac mac=Build(); return mac.ComputeHash(data); } }`,
		`using System.Security.Cryptography; class C { byte[] M(HMAC mac,byte[] data) { return mac.ComputeHash(data); } }`,
	} {
		ops, _ := csharpHMACOperations(source)
		if len(ops) != 1 {
			t.Fatalf("qualified/parameter source lost: %v", ops)
		}
	}
	source := `using System.Security.Cryptography; class C { void A(byte[] data) { HMAC mac=Build(); mac.ComputeHash(data); } void B(byte[] data) { HMAC mac=Build(); mac.ComputeHash(data); } }`
	ops, _ := csharpHMACOperations(source)
	// Same-rule/same-line candidates intentionally collapse; split source lines
	// to verify the independent method binding does not leak across methods.
	source = strings.ReplaceAll(source, "void B", "\nvoid B")
	ops, _ = csharpHMACOperations(source)
	if len(ops) != 2 {
		t.Fatalf("independent methods lost: %v", ops)
	}
}

func TestCSharpHMACFactsAreDefensiveAndKeyFree(t *testing.T) {
	source := []byte("using System.Security.Cryptography;\nclass C { void M(byte[] data) {\n var mac=new HMACSHA256(FACTORY_KEY_CANARY);\n mac.ComputeHash(OPERATION_DATA_CANARY);\n} }")
	a := ForSource("Hmac.cs", source).(RuleFilter)
	for _, line := range []int{3, 4} {
		facts, _ := a.RuleFacts(line, "hmac")
		if len(facts) != 1 || strings.Contains(facts[0], "CANARY") {
			t.Fatal("key/data argument retained")
		}
		facts[0] = "changed"
		again, _ := a.RuleFacts(line, "hmac")
		if again[0] == "changed" {
			t.Fatal("facts share mutable storage")
		}
	}
}

func TestCSharpUnresolvedHMACCallIsRetainedWithoutOperationProof(t *testing.T) {
	source := []byte("using System.Security.Cryptography;\nclass C { HMACSHA256 mac=new HMACSHA256(FIELD_KEY_CANARY);\nbyte[] M(byte[] data) { return mac.ComputeHash(FIELD_DATA_CANARY); } }")
	a := ForSource("Field.cs", source).(RuleFilter)
	known, _ := a.RuleFacts(3, "hmac")
	unresolved, _ := a.RuleFacts(3, "csharp-unresolved-hmac-call")
	if len(known) != 0 || len(unresolved) != 1 || unresolved[0] != "HMAC.ComputeHash(<redacted>); receiver-unresolved=csharp-hmac-v1" {
		t.Fatal("field call lost or promoted to proven operation")
	}
	if strings.Contains(unresolved[0], "CANARY") {
		t.Fatal("unresolved argument retained")
	}
}

func FuzzCSharpHMACClosedFacts(f *testing.F) {
	f.Add([]byte(`using System.Security.Cryptography; class C { void M(byte[] data) { HMAC h=Build(); h.ComputeHash(data); } }`))
	f.Add([]byte(`class HMAC {} class C { object M() { return new HMAC(); } }`))
	f.Add([]byte(`using System.Security.Cryptography; class C {byte[] F(HMAC? mac,byte[] data){return mac?.ComputeHash(data);}}`))
	f.Add([]byte(`using System.Security.Cryptography; class C {private readonly HMACSHA256 mac=new HMACSHA256(key);byte[] F(byte[] data){return this.mac.ComputeHash(data);}}`))
	f.Fuzz(func(t *testing.T, source []byte) {
		if len(source) > 64*1024 {
			t.Skip()
		}
		a := ForSource("Fuzz.cs", source)
		filter, ok := a.(RuleFilter)
		if !ok {
			return
		}
		for line := 1; line <= strings.Count(string(source), "\n")+1; line++ {
			for _, rule := range []string{"hmac", "csharp-unresolved-hmac-call"} {
				facts, _ := filter.RuleFacts(line, rule)
				for _, fact := range facts {
					if len(fact) > 160 || !strings.HasPrefix(fact, "HMAC") || strings.ContainsAny(fact, "\r\n") {
						t.Fatal("fact escaped closed metadata profile")
					}
				}
			}
		}
	})
}
