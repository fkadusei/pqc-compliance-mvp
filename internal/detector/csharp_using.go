package detector

import "strings"

// Using authority is a bounded same-file declaration, never compilation proof
// or a repository-wide global import. No target build/project state is evaluated.
type csharpUsingDirective struct {
	scope, after  int
	alias, target string
}

type csharpUsingContext struct {
	configuration *javaConfiguration
	directives    []csharpUsingDirective
	aliases       map[string]string
	conflicts     map[string]bool
}

func newCSharpUsingContext(c *javaConfiguration) csharpUsingContext {
	u := csharpUsingContext{configuration: c, aliases: map[string]string{}, conflicts: map[string]bool{}}
	namespaces := map[int]bool{-1: true}
	headClosed := map[int]bool{}
	seenAliases := map[string]bool{}
	fileNamespace := -1
	tokens := c.tokens
	invalid := false
	for i, t := range tokens {
		if t.text != "namespace" {
			continue
		}
		end := i + 1
		for end < len(tokens) && end-i <= 64 && tokens[end].text != "{" && tokens[end].text != ";" {
			end++
		}
		if end >= len(tokens) || end-i > 64 {
			invalid = true
			continue
		}
		validName := end > i+1 && (end-i-1)%2 == 1 && namespaces[t.scope]
		for j := i + 1; j < end; j++ {
			if (j-i)%2 == 1 {
				validName = validName && tokens[j].kind == 'i'
			} else {
				validName = validName && tokens[j].text == "."
			}
		}
		if !validName {
			invalid = true
			continue
		}
		if tokens[end].text == "{" {
			namespaces[end] = true
		} else if t.scope == -1 && fileNamespace == -1 {
			fileNamespace = end
		} else {
			invalid = true
		}
	}
	if len(namespaces) > 64 {
		invalid = true
	}
	conditionalDepth := 0
	directiveCount := 0
	ordinaryRootUsing := false
	for i := 0; i < len(tokens); i++ {
		t := tokens[i]
		if t.text == "#" && i+1 < len(tokens) {
			switch tokens[i+1].text {
			case "if":
				conditionalDepth++
			case "endif":
				if conditionalDepth == 0 {
					invalid = true
				} else {
					conditionalDepth--
				}
			case "else", "elif":
				if conditionalDepth == 0 {
					invalid = true
				}
			}
		}
		scope := t.scope
		if scope == -1 && fileNamespace >= 0 && i > fileNamespace {
			scope = -2
		}
		if t.text == "namespace" || t.text == "class" || t.text == "struct" || t.text == "interface" || t.text == "record" || t.text == "enum" {
			headClosed[scope] = true
		}
		if t.text != "using" || scope != -2 && !namespaces[scope] {
			continue
		}
		if conditionalDepth > 0 {
			invalid = true
			continue
		}
		global := i > 0 && tokens[i-1].text == "global"
		if scope == -1 && global && ordinaryRootUsing {
			invalid = true
			continue
		}
		if headClosed[scope] || global && (scope != -1 || fileNamespace >= 0 && i > fileNamespace) {
			continue
		}
		end := i + 1
		for end < len(tokens) && end-i <= 64 && tokens[end].text != ";" && tokens[end].text != "{" && tokens[end].text != "(" {
			end++
		}
		if end >= len(tokens) || end-i > 64 || tokens[end].text != ";" {
			continue
		} // Resource using and unsupported syntax do not import types.
		directiveCount++
		if scope == -1 && !global {
			ordinaryRootUsing = true
		}
		if directiveCount > 128 {
			invalid = true
			break
		}
		start := i + 1
		alias := ""
		if start+1 < end && tokens[start+1].text == "=" {
			alias = tokens[start].text
			start += 2
		}
		if start+1 < end && tokens[start].text == "global" && tokens[start+1].text == "::" {
			start += 2
		}
		var parts []string
		valid := start < end
		for j := start; j < end; j++ {
			if (j-start)%2 == 0 {
				valid = valid && tokens[j].kind == 'i'
				parts = append(parts, tokens[j].text)
			} else {
				valid = valid && tokens[j].text == "."
			}
		}
		valid = valid && (end-start)%2 == 1
		target := strings.Join(parts, ".")
		if alias != "" {
			if seenAliases[alias] {
				u.conflicts[alias] = true
			}
			seenAliases[alias] = true
			if len(parts) == 0 {
				u.conflicts[alias] = true
				continue
			}
			typ := parts[len(parts)-1]
			if !valid || !csharpInventoryType(typ) || target != csharpInventoryNamespace(typ)+typ {
				if csharpInventoryType(alias) || alias == "System" || alias == "Microsoft" {
					u.conflicts[alias] = true
				}
				continue
			}
			if _, exists := u.aliases[alias]; exists {
				u.conflicts[alias] = true
			}
			u.aliases[alias] = typ
		} else if !valid || target != "System.Security.Cryptography" && target != "Microsoft.AspNetCore.Cryptography.KeyDerivation" {
			continue
		}
		after := -1
		if scope == -2 {
			after = fileNamespace
		}
		u.directives = append(u.directives, csharpUsingDirective{scope, after, alias, target})
		if len(u.directives) > 128 {
			invalid = true
			break
		}
		i = end
	}
	if invalid || conditionalDepth != 0 {
		u.directives = nil
	} // Keep conflicts, but never gain import authority on ambiguity/budget failure.
	return u
}

func (u csharpUsingContext) owns(at int, name string) bool {
	if at < 0 || at >= len(u.configuration.tokens) || u.conflicts[name] {
		return false
	}
	visibleScopes := map[int]bool{}
	for scope := u.configuration.tokens[at].scope; scope >= 0; scope = u.configuration.scopes[scope].parent {
		visibleScopes[scope] = true
	}
	for _, d := range u.directives {
		if d.after >= 0 && at <= d.after {
			continue
		}
		visible := d.scope == -1 || d.scope == -2 || visibleScopes[d.scope]
		if !visible {
			continue
		}
		if d.alias == name && u.aliases[name] != "" || d.alias == "" && u.aliases[name] == "" && d.target == strings.TrimSuffix(csharpInventoryNamespace(name), ".") {
			return true
		}
	}
	return false
}
