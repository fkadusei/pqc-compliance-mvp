package directory

import (
	"fmt"
	"strings"
	"unicode"
	"unicode/utf8"
)

// EscapeFilterValue applies the RFC 4515 escaping required for an assertion
// value. It never accepts invalid UTF-8 login input.
func EscapeFilterValue(value string) (string, error) {
	if !boundedText(value, 1, MaximumLogin) {
		return "", ErrInvalidContract
	}
	var output strings.Builder
	for _, character := range []byte(value) {
		switch character {
		case 0x00, '(', ')', '*', '\\':
			_, _ = fmt.Fprintf(&output, `\%02x`, character)
		default:
			output.WriteByte(character)
		}
	}
	return output.String(), nil
}

func userFilter(config Configuration, login string) (string, error) {
	escaped, err := EscapeFilterValue(login)
	if err != nil {
		return "", err
	}
	return "(&(objectClass=" + config.UserObjectClass + ")(" + config.LoginAttribute + "=" + escaped + "))", nil
}

// validDN is a conservative RFC 4514 subset: single-valued RDNs, escaped
// separators/specials, attribute names or numeric OIDs, and UTF-8 values.
func validDN(value string) bool {
	if len(value) < 3 || len(value) > 2048 || !utf8.ValidString(value) {
		return false
	}
	parts, ok := splitEscaped(value, ',')
	if !ok || len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		attribute, encoded, ok := splitFirstEscaped(part, '=')
		if !ok || !attributePattern.MatchString(attribute) || !validDNValue(encoded) {
			return false
		}
	}
	return true
}

func validDNValue(value string) bool {
	if value == "" || value[0] == ' ' || value[0] == '#' || value[len(value)-1] == ' ' {
		return false
	}
	for index := 0; index < len(value); {
		if value[index] == '\\' {
			if index+1 >= len(value) {
				return false
			}
			if index+2 < len(value) && isHex(value[index+1]) && isHex(value[index+2]) {
				decoded := hexValue(value[index+1])<<4 | hexValue(value[index+2])
				if decoded < 0x20 || decoded == 0x7f {
					return false
				}
				index += 3
				continue
			}
			if !strings.ContainsRune(` ,+"\\<>;=#`, rune(value[index+1])) {
				return false
			}
			index += 2
			continue
		}
		character, size := utf8.DecodeRuneInString(value[index:])
		if character == utf8.RuneError && size == 1 || unicode.IsControl(character) || strings.ContainsRune(`,+"<>;`, character) {
			return false
		}
		index += size
	}
	return true
}

func splitEscaped(value string, separator byte) ([]string, bool) {
	var parts []string
	start, escaped := 0, false
	for index := 0; index < len(value); index++ {
		if escaped {
			escaped = false
			continue
		}
		if value[index] == '\\' {
			escaped = true
			continue
		}
		if value[index] == separator {
			if index == start {
				return nil, false
			}
			parts = append(parts, value[start:index])
			start = index + 1
		}
	}
	if escaped || start == len(value) {
		return nil, false
	}
	return append(parts, value[start:]), true
}

func splitFirstEscaped(value string, separator byte) (string, string, bool) {
	escaped := false
	for index := 0; index < len(value); index++ {
		if escaped {
			escaped = false
			continue
		}
		if value[index] == '\\' {
			escaped = true
			continue
		}
		if value[index] == separator {
			return value[:index], value[index+1:], index > 0 && index+1 < len(value)
		}
	}
	return "", "", false
}

func isHex(value byte) bool {
	return value >= '0' && value <= '9' || value >= 'a' && value <= 'f' || value >= 'A' && value <= 'F'
}

func hexValue(value byte) byte {
	if value >= '0' && value <= '9' {
		return value - '0'
	}
	if value >= 'a' && value <= 'f' {
		return value - 'a' + 10
	}
	return value - 'A' + 10
}
