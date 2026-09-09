package directorylogin

import (
	"unicode/utf8"

	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/webaccess"
)

const MaximumLoginFormBytes = 4096

type FormSubmission struct {
	Token    webaccess.OpaqueValue
	Username string
	Password *directory.Password
}

func (submission *FormSubmission) Destroy() {
	if submission == nil {
		return
	}
	if submission.Password != nil {
		submission.Password.Destroy()
	}
	submission.Password = nil
	submission.Username = ""
}

// ParseLoginForm avoids converting the full form or password component into
// immutable strings. Only the bounded lookup name and form token become text.
func ParseLoginForm(body []byte) (FormSubmission, error) {
	if len(body) == 0 || len(body) > MaximumLoginFormBytes {
		return FormSubmission{}, webaccess.ErrInvalidContract
	}
	fields := map[string][]byte{}
	for _, pair := range splitForm(body, '&') {
		parts := splitFormN(pair, '=', 2)
		if len(parts) != 2 {
			clearFormFields(fields)
			return FormSubmission{}, webaccess.ErrInvalidContract
		}
		keyBytes, err := decodeForm(parts[0])
		if err != nil || !utf8.Valid(keyBytes) {
			clear(keyBytes)
			clearFormFields(fields)
			return FormSubmission{}, webaccess.ErrInvalidContract
		}
		key := string(keyBytes)
		clear(keyBytes)
		if _, exists := fields[key]; exists {
			clearFormFields(fields)
			return FormSubmission{}, webaccess.ErrInvalidContract
		}
		value, err := decodeForm(parts[1])
		if err != nil {
			clearFormFields(fields)
			return FormSubmission{}, webaccess.ErrInvalidContract
		}
		fields[key] = value
	}
	if len(fields) != 3 || fields["form_token"] == nil || fields["username"] == nil || fields["password"] == nil ||
		!utf8.Valid(fields["form_token"]) || !utf8.Valid(fields["username"]) {
		clearFormFields(fields)
		return FormSubmission{}, webaccess.ErrInvalidContract
	}
	token, tokenErr := webaccess.ParseOpaqueValue(string(fields["form_token"]))
	username := string(fields["username"])
	password, passwordErr := directory.NewPassword(fields["password"])
	clearFormFields(fields)
	if tokenErr != nil || passwordErr != nil {
		if password != nil {
			password.Destroy()
		}
		return FormSubmission{}, webaccess.ErrInvalidContract
	}
	return FormSubmission{Token: token, Username: username, Password: password}, nil
}

func decodeForm(input []byte) ([]byte, error) {
	result := make([]byte, 0, len(input))
	for index := 0; index < len(input); index++ {
		switch input[index] {
		case '+':
			result = append(result, ' ')
		case '%':
			if index+2 >= len(input) {
				clear(result)
				return nil, webaccess.ErrInvalidContract
			}
			high, highOK := formHex(input[index+1])
			low, lowOK := formHex(input[index+2])
			if !highOK || !lowOK {
				clear(result)
				return nil, webaccess.ErrInvalidContract
			}
			result = append(result, high<<4|low)
			index += 2
		default:
			result = append(result, input[index])
		}
	}
	return result, nil
}

func formHex(value byte) (byte, bool) {
	switch {
	case value >= '0' && value <= '9':
		return value - '0', true
	case value >= 'A' && value <= 'F':
		return value - 'A' + 10, true
	case value >= 'a' && value <= 'f':
		return value - 'a' + 10, true
	default:
		return 0, false
	}
}

func splitForm(value []byte, separator byte) [][]byte { return splitFormN(value, separator, -1) }

func splitFormN(value []byte, separator byte, maximum int) [][]byte {
	result := make([][]byte, 0, 4)
	start := 0
	for index, item := range value {
		if item == separator && (maximum < 0 || len(result) < maximum-1) {
			result = append(result, value[start:index])
			start = index + 1
		}
	}
	return append(result, value[start:])
}

func clearFormFields(fields map[string][]byte) {
	for key, value := range fields {
		clear(value)
		delete(fields, key)
	}
}
