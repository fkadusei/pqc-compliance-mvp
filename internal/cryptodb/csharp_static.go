package cryptodb

import "strings"

type CSharpStatic struct {
	Rule, Digest         string
	Source, Owned, Valid bool
}

func CSharpStaticParameters(facts []string) (out CSharpStatic) {
	if len(facts) != 1 {
		return
	}
	p := strings.Split(facts[0], "; ")
	if len(p) != 4 || p[3] != "provenance=bounded-csharp-static-v1" || p[1] != "static-role=source-call" && p[1] != "static-role=unresolved-call" || p[2] != "ownership=owned" && p[2] != "ownership=unresolved" {
		return
	}
	name := strings.TrimSuffix(p[0], "(<redacted>)")
	if name == p[0] {
		return
	}
	call := strings.Split(name, ".")
	if len(call) != 2 || call[1] != "HashData" && call[1] != "TryHashData" {
		return
	}
	mac := strings.HasPrefix(call[0], "HMAC")
	typ := strings.TrimPrefix(call[0], "HMAC")
	for _, pair := range [][2]string{{"MD5", "MD5"}, {"SHA1", "SHA-1"}, {"SHA256", "SHA-256"}, {"SHA384", "SHA-384"}, {"SHA512", "SHA-512"}, {"SHA3_256", "SHA3-256"}, {"SHA3_384", "SHA3-384"}, {"SHA3_512", "SHA3-512"}} {
		if typ == pair[0] {
			out.Digest = pair[1]
		}
	}
	if out.Digest == "" {
		return CSharpStatic{}
	}
	out.Rule = "csharp-static-hash"
	if mac {
		out.Rule = "csharp-static-mac"
	}
	out.Owned = p[2] == "ownership=owned"
	out.Source = p[1] == "static-role=source-call"
	if !out.Owned && out.Source {
		return CSharpStatic{}
	}
	if !out.Owned {
		out.Digest = ""
	}
	out.Valid = true
	return
}
