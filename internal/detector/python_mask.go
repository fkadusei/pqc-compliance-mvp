package detector

import (
	"regexp"
	"strings"
)

// The lexical path is a conservative text adapter, not a Python evaluator.
// Mask quoted text before rule matching so migration prose cannot become a
// cryptographic operation. Unbalanced strings and call-shaped f-string
// interpolation close file coverage instead of silently claiming inspection.
const (
	maxPythonMaskBytes = 2 * 1024 * 1024
	maxPythonMaskLines = 100_000
)

var pythonInterpolatedCall = regexp.MustCompile(`\b[A-Za-z_][A-Za-z_0-9]*(?:\s*\.\s*[A-Za-z_][A-Za-z_0-9]*)*\s*\(`)

type pythonQuoteState struct {
	triple        byte
	fstring       bool
	interpolation bool
	callShape     bool
}

func maskPythonSource(source []byte) ([]string, bool) {
	if len(source) > maxPythonMaskBytes {
		return nil, false
	}
	state := pythonQuoteState{}
	rawLines := strings.Split(string(source), "\n")
	if len(rawLines) > maxPythonMaskLines {
		return nil, false
	}
	lines := make([]string, 0, len(rawLines))
	for _, raw := range rawLines {
		masked, _, ok := maskPythonLine(raw, &state)
		if !ok {
			return nil, false
		}
		lines = append(lines, masked)
	}
	if state.triple != 0 {
		return nil, false
	}
	return lines, true
}

func maskPythonLine(raw string, state *pythonQuoteState) (string, bool, bool) {
	out := []byte(raw)
	hadString := state.triple != 0
	if state.triple != 0 && state.fstring {
		end := pythonTripleContentEnd(raw, 0, state.triple)
		state.interpolation = state.interpolation || strings.Contains(raw[:end], "{")
		state.callShape = state.callShape || pythonInterpolatedCall.MatchString(raw[:end])
	}
	for i := 0; i < len(raw); {
		if state.triple != 0 {
			if raw[i] == '\\' && i+1 < len(raw) {
				out[i], out[i+1] = ' ', ' '
				i += 2
				continue
			}
			if i+2 < len(raw) && raw[i] == state.triple && raw[i+1] == state.triple && raw[i+2] == state.triple {
				out[i], out[i+1], out[i+2] = ' ', ' ', ' '
				i += 3
				if state.fstring && state.interpolation && state.callShape {
					return "", true, false
				}
				*state = pythonQuoteState{}
				continue
			}
			out[i] = ' '
			i++
			continue
		}
		switch raw[i] {
		case '#':
			return string(out[:i]), hadString, true
		case '\'', '"':
			hadString = true
			prefixStart, fstring := pythonPrefix(raw, i)
			for j := prefixStart; j < i; j++ {
				out[j] = ' '
			}
			quote := raw[i]
			if i+2 < len(raw) && raw[i+1] == quote && raw[i+2] == quote {
				state.triple, state.fstring = quote, fstring
				end := pythonTripleContentEnd(raw, i+3, quote)
				state.interpolation = fstring && strings.Contains(raw[i+3:end], "{")
				state.callShape = fstring && pythonInterpolatedCall.MatchString(raw[i+3:end])
				out[i], out[i+1], out[i+2] = ' ', ' ', ' '
				i += 3
				continue
			}
			start := i
			out[i] = ' '
			i++
			closed := false
			for i < len(raw) {
				if raw[i] == '\\' && i+1 < len(raw) {
					out[i], out[i+1] = ' ', ' '
					i += 2
					continue
				}
				if raw[i] == quote {
					out[i] = ' '
					i++
					closed = true
					break
				}
				out[i] = ' '
				i++
			}
			if !closed {
				return "", true, false
			}
			if fstring && pythonFStringCallShape(raw[start:i]) {
				return "", true, false
			}
		default:
			i++
		}
	}
	if state.triple != 0 && state.fstring && state.interpolation {
		return "", true, false // Cross-line interpolation is not safely tokenized.
	}
	return string(out), hadString, true
}

func pythonTripleContentEnd(raw string, start int, quote byte) int {
	for i := start; i+2 < len(raw); i++ {
		if raw[i] == '\\' && i+1 < len(raw) {
			i++
			continue
		}
		if raw[i] == quote && raw[i+1] == quote && raw[i+2] == quote {
			return i
		}
	}
	return len(raw)
}

func pythonFStringCallShape(literal string) bool {
	depth, expressionStart := 0, 0
	for i := 0; i < len(literal); i++ {
		switch literal[i] {
		case '{':
			if depth == 0 && i+1 < len(literal) && literal[i+1] == '{' {
				i++ // Escaped literal brace, not interpolation.
				continue
			}
			if depth == 0 {
				expressionStart = i + 1
			}
			depth++
		case '}':
			if depth == 0 && i+1 < len(literal) && literal[i+1] == '}' {
				i++
				continue
			}
			if depth == 0 {
				return true // Malformed or ambiguous interpolation.
			}
			depth--
			if depth == 0 && pythonInterpolatedCall.MatchString(literal[expressionStart:i]) {
				return true
			}
		}
	}
	return depth != 0
}

// Recognize only actual one- or two-letter Python string prefixes; an
// identifier ending in f must not convert a later quote into an f-string.
func pythonPrefix(raw string, quoteAt int) (int, bool) {
	start := quoteAt
	for start > 0 && quoteAt-start < 2 && strings.ContainsRune("rRfFbBuU", rune(raw[start-1])) {
		start--
	}
	if start > 0 && (raw[start-1] == '_' || raw[start-1] >= '0' && raw[start-1] <= '9' || raw[start-1] >= 'A' && raw[start-1] <= 'Z' || raw[start-1] >= 'a' && raw[start-1] <= 'z') {
		return quoteAt, false
	}
	prefix := strings.ToLower(raw[start:quoteAt])
	switch prefix {
	case "f", "fr", "rf":
		return start, true
	case "r", "b", "u", "br", "rb":
		return start, false
	}
	return quoteAt, false
}
