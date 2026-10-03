package detector

import (
	"sort"
	"strconv"
	"strings"
)

// Only public literal parameters leave this reader. It resolves neither values
// nor overloads by executing target code, and never retains password/salt bytes.
func csharpPBKDF2Fact(tokens []javaConfigToken, open, close int, typ string, aliases map[string]string, owned func(int) bool) string {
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
	args = append(args, tokens[start:close])
	iterations, digest := "unknown", "unknown"
	role := "unresolved-call"
	if len(args) == 5 {
		named := map[string][]javaConfigToken{}
		allNamed, valid := true, true
		for _, arg := range args {
			if len(arg) < 3 || arg[1].text != ":" {
				allNamed = false
				break
			}
			if _, duplicate := named[arg[0].text]; duplicate {
				valid = false
			}
			named[arg[0].text] = arg[2:]
		}
		if allNamed && valid {
			count, hash := "iterations", "hashAlgorithm"
			last := "outputLength"
			if _, ok := named["destination"]; ok {
				last = "destination"
			}
			if typ == "KeyDerivation" {
				count, hash, last = "iterationCount", "prf", "numBytesRequested"
			}
			for key := range named {
				if key != "password" && key != "salt" && key != count && key != hash && key != last {
					valid = false
				}
			}
			if valid {
				role = "source-call"
				iterations = csharpIterationLiteral(named[count])
				digest = csharpPBKDF2Digest(tokens, named[hash], aliases, owned, typ)
			}
		} else if !allNamed {
			positional := true
			for _, arg := range args {
				if len(arg) > 1 && arg[1].text == ":" {
					positional = false
				}
			}
			if positional {
				role = "source-call"
				if typ == "KeyDerivation" {
					iterations = csharpIterationLiteral(args[3])
					digest = csharpPBKDF2Digest(tokens, args[2], aliases, owned, typ)
				} else {
					// Two framework overload layouts share arity. A positively owned
					// enum selector disambiguates; otherwise all parameters stay unknown.
					d3 := csharpPBKDF2Digest(tokens, args[3], aliases, owned, typ)
					d4 := csharpPBKDF2Digest(tokens, args[4], aliases, owned, typ)
					if d3 != "unknown" && d4 == "unknown" {
						iterations, digest = csharpIterationLiteral(args[2]), d3
					}
					if d4 != "unknown" && d3 == "unknown" {
						iterations, digest = csharpIterationLiteral(args[3]), d4
					}
				}
			}
		}
	}
	return typ + ".Pbkdf2(<redacted>); iterations=" + iterations + "; digest=" + digest + "; role=" + role + "; provenance=bounded-csharp-pbkdf2-v1"
}

func csharpIterationLiteral(arg []javaConfigToken) string {
	negative := len(arg) == 2 && arg[0].text == "-"
	if negative {
		arg = arg[1:]
	}
	if len(arg) != 1 || arg[0].kind != 'n' {
		return "unknown"
	}
	value := arg[0].text
	for i, r := range value {
		if r >= '0' && r <= '9' {
			continue
		}
		if r != '_' || i == 0 || i+1 == len(value) || value[i-1] == '_' {
			return "unknown"
		}
	}
	n, err := strconv.Atoi(strings.ReplaceAll(value, "_", ""))
	if err != nil || n > 1_000_000_000 {
		return "unknown"
	}
	if negative || n == 0 {
		return "invalid"
	}
	return strconv.Itoa(n)
}

func csharpPBKDF2Digest(tokens, arg []javaConfigToken, aliases map[string]string, owned func(int) bool, typ string) string {
	if len(arg) < 3 || arg[len(arg)-2].text != "." {
		return "unknown"
	}
	typeToken := arg[len(arg)-3]
	name := typeToken.text
	if aliases[name] != "" {
		name = aliases[name]
	}
	want := "HashAlgorithmName"
	if typ == "KeyDerivation" {
		want = "KeyDerivationPrf"
	}
	if name != want {
		return "unknown"
	}
	// Ensure the entire expression is the owned enum member, not another call,
	// arithmetic, ternary, or unrelated prefix ending in a familiar selector.
	index := sort.Search(len(tokens), func(i int) bool { return tokens[i].start >= typeToken.start })
	if index == len(tokens) || tokens[index].start != typeToken.start || !owned(index) {
		return "unknown"
	}
	qualified := len(arg) == 3
	if len(arg) > 3 {
		parts := strings.Split(strings.TrimSuffix(csharpInventoryNamespace(want), "."), ".")
		var expected []string
		for _, part := range parts {
			expected = append(expected, part, ".")
		}
		offset := 0
		if len(arg) > 2 && arg[0].text == "global" && arg[1].text == "::" {
			offset = 2
		}
		qualified = len(arg) == len(expected)+3+offset
		for i, part := range expected {
			if !qualified || arg[offset+i].text != part {
				qualified = false
				break
			}
		}
	}
	if !qualified {
		return "unknown"
	}
	selector := arg[len(arg)-1].text
	if typ == "KeyDerivation" {
		if !strings.HasPrefix(selector, "HMAC") {
			return "unknown"
		}
		selector = strings.TrimPrefix(selector, "HMAC")
	}
	switch selector {
	case "SHA1":
		return "SHA-1"
	case "SHA256":
		return "SHA-256"
	case "SHA384":
		if typ != "KeyDerivation" {
			return "SHA-384"
		}
	case "SHA512":
		return "SHA-512"
	}
	return "unknown"
}
