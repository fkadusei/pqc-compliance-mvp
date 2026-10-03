package detector

import (
	"strconv"
	"strings"
)

func csharpCallArguments(tokens []javaConfigToken, open, close int) [][]javaConfigToken {
	if close == open+1 {
		return nil
	}
	var args [][]javaConfigToken
	start := open + 1
	for i := start; i < close; i++ {
		if tokens[i].pair > i {
			i = tokens[i].pair
			continue
		}
		if tokens[i].text == "," {
			args = append(args, tokens[start:i])
			start = i + 1
		}
	}
	return append(args, tokens[start:close])
}

func csharpConstructionRule(name string) string {
	switch name {
	case "RSA.Create":
		return "rsa"
	case "Aes.Create":
		return "aes-block"
	case "new AesGcm":
		return "aes-gcm"
	case "new Rfc2898DeriveBytes":
		return "pbkdf2"
	}
	return ""
}

func csharpConstructionFact(name, request, digest, ownership string) string {
	return name + "(<redacted>); request=" + request + "; digest=" + digest + "; ownership=" + ownership + "; provenance=bounded-csharp-construction-v1"
}

func csharpConstructionProfile(tokens []javaConfigToken, open, close int, name string, aliases map[string]string, owned func(int) bool) string {
	args := csharpCallArguments(tokens, open, close)
	request, digest := "unknown", "unknown"
	switch name {
	case "RSA.Create":
		if len(args) == 1 {
			arg := args[0]
			if len(arg) > 2 && arg[0].text == "keySizeInBits" && arg[1].text == ":" {
				arg = arg[2:]
			}
			request = csharpIterationLiteral(arg)
			if n, err := strconv.Atoi(request); err == nil && n > 65536 {
				request = "unknown"
			}
		}
	case "new AesGcm":
		if len(args) == 2 {
			request = csharpIterationLiteral(csharpConstructorArgument(args, 1, []string{"key", "tagSizeInBytes"}))
			if n, err := strconv.Atoi(request); err == nil {
				if n < 12 || n > 16 {
					request = "invalid"
				} else {
					request = strconv.Itoa(n * 8)
				}
			}
		}
	case "new Rfc2898DeriveBytes":
		if len(args) == 3 || len(args) == 4 {
			names := []string{"password", "salt", "iterations"}
			if len(args) == 4 {
				names = append(names, "hashAlgorithm")
			}
			request = csharpIterationLiteral(csharpConstructorArgument(args, 2, names))
			if len(args) == 4 {
				digest = csharpPBKDF2Digest(tokens, csharpConstructorArgument(args, 3, names), aliases, owned, "Rfc2898DeriveBytes")
			}
		}
	}
	return csharpConstructionFact(name, request, digest, "owned")
}

func csharpConstructorArgument(args [][]javaConfigToken, index int, names []string) []javaConfigToken {
	allNamed := true
	for _, arg := range args {
		allNamed = allNamed && len(arg) > 1 && arg[1].text == ":"
	}
	if allNamed {
		values := map[string][]javaConfigToken{}
		for _, arg := range args {
			name := arg[0].text
			if name == "saltSize" {
				name = "salt"
			}
			known := false
			for _, expected := range names {
				known = known || name == expected
			}
			if _, exists := values[name]; exists || !known {
				return nil
			}
			values[name] = arg[2:]
		}
		return values[names[index]]
	}
	for i, arg := range args {
		if len(arg) > 1 && arg[1].text == ":" && arg[0].text != names[i] && !(names[i] == "salt" && arg[0].text == "saltSize") {
			return nil
		}
	}
	arg := args[index]
	if len(arg) > 1 && arg[1].text == ":" {
		return arg[2:]
	}
	return arg
}

func csharpBaseConstruction(fact string) (string, string) {
	open := strings.IndexByte(fact, '(')
	if open < 0 {
		return "", ""
	}
	name := strings.TrimSpace(fact[:open])
	constructor := strings.HasPrefix(name, "new ")
	name = strings.TrimPrefix(name, "new ")
	name = strings.TrimPrefix(strings.TrimPrefix(name, "global::"), "System.Security.Cryptography.")
	if !constructor && (name == "AesGcm" || name == "Rfc2898DeriveBytes") {
		constructor = true
	}
	if constructor {
		name = "new " + name
	}
	return name, csharpConstructionRule(name)
}
