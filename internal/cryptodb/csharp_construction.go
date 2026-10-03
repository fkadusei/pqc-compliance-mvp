package cryptodb

import (
	"strconv"
	"strings"
)

type CSharpConstruction struct {
	Rule                         string
	Owned, Invalid, Valid        bool
	KeyBits, TagBits, Iterations int
	Digest                       string
}

func CSharpConstructionParameters(facts []string) (out CSharpConstruction) {
	if len(facts) != 1 {
		return
	}
	p := strings.Split(facts[0], "; ")
	if len(p) != 5 || !strings.HasPrefix(p[1], "request=") || !strings.HasPrefix(p[2], "digest=") || p[4] != "provenance=bounded-csharp-construction-v1" {
		return
	}
	switch p[0] {
	case "RSA.Create(<redacted>)":
		out.Rule = "rsa"
	case "Aes.Create(<redacted>)":
		out.Rule = "aes-block"
	case "new AesGcm(<redacted>)":
		out.Rule = "aes-gcm"
	case "new Rfc2898DeriveBytes(<redacted>)":
		out.Rule = "pbkdf2"
	default:
		return
	}
	if p[3] != "ownership=owned" && p[3] != "ownership=unresolved" {
		return CSharpConstruction{}
	}
	out.Owned = p[3] == "ownership=owned"
	request, digest := strings.TrimPrefix(p[1], "request="), strings.TrimPrefix(p[2], "digest=")
	if !out.Owned && (request != "unknown" || digest != "unknown") {
		return CSharpConstruction{}
	}
	n := 0
	if request == "invalid" {
		out.Invalid = true
	} else if request != "unknown" {
		var err error
		n, err = strconv.Atoi(request)
		if err != nil || n < 1 || n > 1_000_000_000 || strconv.Itoa(n) != request {
			return CSharpConstruction{}
		}
	}
	if out.Rule != "pbkdf2" && digest != "unknown" {
		return CSharpConstruction{}
	}
	if digest != "unknown" {
		switch digest {
		case "SHA-1", "SHA-256", "SHA-384", "SHA-512":
			out.Digest = digest
		default:
			return CSharpConstruction{}
		}
	}
	switch out.Rule {
	case "rsa":
		if n > 65536 {
			return CSharpConstruction{}
		}
		out.KeyBits = n
	case "aes-gcm":
		if n != 0 && (n < 96 || n > 128 || n%8 != 0) {
			return CSharpConstruction{}
		}
		out.TagBits = n
	case "pbkdf2":
		out.Iterations = n
	case "aes-block":
		if request != "unknown" {
			return CSharpConstruction{}
		}
	}
	out.Valid = true
	return
}
