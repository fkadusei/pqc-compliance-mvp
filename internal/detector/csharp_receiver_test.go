package detector

import (
	"strings"
	"testing"
)

func TestCSharpNullableAndReadonlyFieldReceiverDesiredSites(t *testing.T) {
	for name, body := range map[string]string{
		"nullable parameter": `byte[] F(HMAC? mac,byte[] data){return mac.ComputeHash(data);}`,
		"nullable local":     `byte[] F(byte[] data){HMAC? mac=Build();return mac.ComputeHash(data);}`,
		"conditional":        `byte[] F(HMAC? mac,byte[] data){return mac?.ComputeHash(data);}`,
		"forgiving":          `byte[] F(HMAC? mac,byte[] data){return mac!.ComputeHash(data);}`,
		"readonly field":     `private readonly HMACSHA256 mac=new HMACSHA256(KEY_CANARY); byte[] F(byte[] data){return mac.ComputeHash(data);}`,
		"qualified field":    `private readonly HMACSHA256 mac=new HMACSHA256(KEY_CANARY); byte[] F(byte[] data){return this.mac.ComputeHash(data);}`,
		"forward field":      `byte[] F(byte[] data){return this.mac.ComputeHash(data);} private readonly HMACSHA256 mac=new HMACSHA256(KEY_CANARY);`,
	} {
		t.Run(name, func(t *testing.T) {
			ops, _ := csharpHMACOperations("using System.Security.Cryptography; class C {" + body + "}")
			if len(ops) != 1 {
				t.Fatalf("desired source site missing: %v", ops)
			}
			if strings.Contains(ops[0], "CANARY") {
				t.Fatal("private argument retained")
			}
		})
	}
}

func TestCSharpReceiverStateAndShadowClosure(t *testing.T) {
	for name, body := range map[string]string{
		"mutable":             `private HMACSHA256 mac=new HMACSHA256(key); byte[] F(byte[] data){return this.mac.ComputeHash(data);}`,
		"constructor write":   `private readonly HMACSHA256 mac=new HMACSHA256(key); C(){mac=Build();} byte[] F(byte[] data){return this.mac.ComputeHash(data);}`,
		"escape":              `private readonly HMACSHA256 mac=new HMACSHA256(key); object Leak(){return mac;} byte[] F(byte[] data){return this.mac.ComputeHash(data);}`,
		"injected":            `private readonly HMAC mac; C(HMAC value){mac=value;} byte[] F(byte[] data){return this.mac.ComputeHash(data);}`,
		"qualified shadow":    `private HMAC mac; byte[] F(HMAC mac,byte[] data){return this.mac.ComputeHash(data);}`,
		"local shadows field": `private HMAC mac; byte[] F(byte[] data){HMAC mac=Build();return this.mac.ComputeHash(data);}`,
		"lambda":              `private readonly HMACSHA256 mac=new HMACSHA256(key); void F(byte[] data){Func<byte[]> callback=()=>this.mac.ComputeHash(data);}`,
		"nested function":     `private readonly HMACSHA256 mac=new HMACSHA256(key); void F(byte[] data){byte[] Inner(){return this.mac.ComputeHash(data);}}`,
		"conditional field":   "#if FRAMEWORK\nprivate readonly HMACSHA256 mac=new HMACSHA256(key);\n#endif\nbyte[] F(byte[] data){return this.mac.ComputeHash(data);}",
		"coalesce write":      `private readonly HMACSHA256 mac=new HMACSHA256(key); C(){mac??=Build();} byte[] F(byte[] data){return this.mac.ComputeHash(data);}`,
	} {
		t.Run(name, func(t *testing.T) {
			ops, _ := csharpHMACOperations("using System.Security.Cryptography; class C {" + body + "}")
			if len(ops) != 0 {
				t.Fatalf("unproven field gained source proof: %v", ops)
			}
		})
	}
	for _, header := range []string{"partial class C", "class C : Base", "class C<T>", "class C(int x)"} {
		ops, _ := csharpHMACOperations("using System.Security.Cryptography; " + header + " {private readonly HMACSHA256 mac=new HMACSHA256(key); byte[] F(byte[] data){return this.mac.ComputeHash(data);}}")
		if len(ops) != 0 {
			t.Fatal("unsupported class acquired receiver proof")
		}
	}
}

func TestCSharpNullableWritesEscapesAndReceiverFacts(t *testing.T) {
	for _, body := range []string{
		`HMAC? mac=Build();mac=Other();mac?.ComputeHash(data);`,
		`HMAC? mac=Build();mac??=Other();mac?.ComputeHash(data);`,
		`HMAC? mac=Build();Pass(ref mac);mac!.ComputeHash(data);`,
		`HMAC? mac=Build();Pass(mac);mac?.ComputeHash(data);`,
	} {
		ops, _ := csharpHMACOperations("using System.Security.Cryptography; class C {void F(byte[] data){" + body + "}}")
		if len(ops) != 0 {
			t.Fatal("nullable mutation/escape gained operation proof")
		}
	}
	source := "using System.Security.Cryptography; class C {void F(HMAC? mac,byte[] data){mac?.ComputeHash(DATA_CANARY);}}"
	ops, _ := csharpHMACOperations(source)
	if len(ops) != 1 || !strings.Contains(ops[0], "receiver-access=conditional") || strings.Contains(ops[0], "CANARY") {
		t.Fatal("conditional distinction/private argument lost")
	}
}
