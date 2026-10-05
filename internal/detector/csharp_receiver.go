package detector

type csharpReceiverField struct {
	declaration int
	family      string
	eligible    bool
}

func csharpReceiverMember(tokens []javaConfigToken, at int) (member, open int, access string, ok bool) {
	p := at + 1
	access = "direct"
	if p < len(tokens) && (tokens[p].text == "?" || tokens[p].text == "!") {
		if tokens[p].text == "?" {
			access = "conditional"
		} else {
			access = "forgiving"
		}
		p++
	}
	if p+2 >= len(tokens) || tokens[p].text != "." || tokens[p+1].kind != 'i' || tokens[p+2].text != "(" {
		return 0, 0, "", false
	}
	return p + 1, p + 2, access, true
}

func csharpReceiverWrite(tokens []javaConfigToken, at int) bool {
	return javaConfigWrite(tokens, at) || at+3 < len(tokens) && tokens[at+1].text == "?" && tokens[at+2].text == "?" && tokens[at+3].text == "="
}

// Fields supply declared receiver context only. No value/key/digest, runtime or
// constructor/DI/cross-file tracing is performed.
func csharpReceiverFields(c *javaConfiguration, aliases map[string]string, owned func(int) bool) map[int]map[string]csharpReceiverField {
	out := map[int]map[string]csharpReceiverField{}
	tokens := c.tokens
	count := 0
	for j, t := range tokens {
		if j < 1 || j+1 >= len(tokens) || t.kind != 'i' || (tokens[j+1].text != "=" && tokens[j+1].text != ";") {
			continue
		}
		class := t.scope
		if class < 0 || c.scopes[class].kind != "class" {
			continue
		}
		typeEnd := j - 1
		if tokens[typeEnd].text == "?" {
			typeEnd--
		}
		if typeEnd < 0 || !owned(typeEnd) {
			continue
		}
		typ := tokens[typeEnd].text
		if aliases[typ] != "" {
			typ = aliases[typ]
		}
		if !csharpReceiverType(typ) {
			continue
		}
		count++
		if count > 128 {
			return nil
		}
		if out[class] == nil {
			out[class] = map[string]csharpReceiverField{}
		}
		f := csharpReceiverField{j, typ, true}
		start := c.statementStart(j)
		private, readonly := false, false
		for k := start; k < typeEnd; k++ {
			private = private || tokens[k].text == "private"
			readonly = readonly || tokens[k].text == "readonly"
			switch tokens[k].text {
			case "public", "protected", "internal", "static", "volatile", "event", "fixed":
				f.eligible = false
			}
		}
		f.eligible = f.eligible && private && readonly && typeEnd-start <= 64
		// Exclude partial, inherited, generic and other unsupported class shapes.
		classStart := c.statementStart(class)
		for k := classStart; k < class; k++ {
			switch tokens[k].text {
			case "partial", ":", "<", "(", "record", "struct":
				f.eligible = false
			}
		}
		if class-classStart > 64 {
			f.eligible = false
		}
		if c.scopes[class].name == "" {
			f.eligible = false
		}
		if tokens[j+1].text != "=" {
			f.eligible = false
		} else {
			k := j + 2
			constructor := k < len(tokens) && tokens[k].text == "new"
			if constructor {
				k++
			}
			open := k
			for open < len(tokens) && open-k < 16 && tokens[open].text != "(" {
				open++
			}
			initType := -1
			if open < len(tokens) && tokens[open].text == "(" {
				initType = open - 1
				if !constructor && open >= 3 && tokens[open-1].text == "Create" && tokens[open-2].text == "." {
					initType = open - 3
				}
			}
			if initType < 0 || !owned(initType) || tokens[open].pair <= open || tokens[open].pair+1 >= len(tokens) || tokens[tokens[open].pair+1].text != ";" || tokens[tokens[open].pair].end-tokens[j].start > 16*1024 {
				f.eligible = false
			} else {
				initFamily := tokens[initType].text
				if aliases[initFamily] != "" {
					initFamily = aliases[initFamily]
				}
				f.eligible = f.eligible && (initFamily == typ || typ == "HMAC" && csharpHMACType(initFamily) || typ == "RandomNumberGenerator" && csharpRNGType(initFamily))
				if !constructor && (tokens[open-1].text != "Create" || tokens[open].pair != open+1) {
					f.eligible = false
				}
			}
		}
		if _, duplicate := out[class][t.text]; duplicate {
			f.eligible = false
		}
		out[class][t.text] = f
	}
	for class, fields := range out {
		for name, f := range fields {
			for j := class + 1; j < tokens[class].pair; j++ {
				if tokens[j].text == "#" {
					f.eligible = false
				}
				if tokens[j].text != name || j == f.declaration {
					continue
				}
				if c.nearest(tokens[j].scope, "class") != class || csharpReceiverWrite(tokens, j) || j > 0 && (tokens[j-1].text == "ref" || tokens[j-1].text == "out" || tokens[j-1].text == "in") {
					f.eligible = false
					continue
				}
				p := j + 1
				if p < len(tokens) && (tokens[p].text == "?" || tokens[p].text == "!") {
					p++
				}
				if p+1 >= len(tokens) || tokens[p].text != "." {
					f.eligible = false
					continue
				}
				switch tokens[p+1].text {
				case "ComputeHash", "GetBytes", "GetNonZeroBytes", "Dispose", "Key":
				default:
					f.eligible = false
				}
			}
			fields[name] = f
		}
	}
	return out
}
