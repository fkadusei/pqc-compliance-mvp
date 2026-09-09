package directorytestflow

import (
	"encoding/json"
	"strconv"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/identityprovider/directory"
	"github.com/example/pqcscan/internal/providermanagement"
)

const MaximumFormBytes = 4096

type Submission struct {
	Command  providermanagement.BrowserCommand
	Login    string
	Password *directory.Password
}

func (submission *Submission) Destroy() {
	if submission == nil {
		return
	}
	if submission.Password != nil {
		submission.Password.Destroy()
	}
	submission.Password = nil
	submission.Login = ""
}

// ParseSubmission accepts one exact URL-encoded form without ever converting
// the password component or complete body to an immutable Go string.
func ParseSubmission(body []byte) (Submission, error) {
	if len(body) == 0 || len(body) > MaximumFormBytes {
		return Submission{}, providermanagement.ErrInvalidContract
	}
	fields := map[string][]byte{}
	for _, pair := range split(body, '&') {
		parts := splitN(pair, '=', 2)
		if len(parts) != 2 {
			clearFields(fields)
			return Submission{}, providermanagement.ErrInvalidContract
		}
		keyBytes, err := decode(parts[0])
		if err != nil || !utf8.Valid(keyBytes) {
			clear(keyBytes)
			clearFields(fields)
			return Submission{}, providermanagement.ErrInvalidContract
		}
		key := string(keyBytes)
		clear(keyBytes)
		if _, exists := fields[key]; exists {
			clearFields(fields)
			return Submission{}, providermanagement.ErrInvalidContract
		}
		value, err := decode(parts[1])
		if err != nil {
			clearFields(fields)
			return Submission{}, providermanagement.ErrInvalidContract
		}
		fields[key] = value
	}
	want := []string{"schema_version", "request_id", "test_id", "provider_id", "expected_provider_version", "login", "password"}
	if len(fields) != len(want) {
		clearFields(fields)
		return Submission{}, providermanagement.ErrInvalidContract
	}
	for _, key := range want {
		if _, ok := fields[key]; !ok {
			clearFields(fields)
			return Submission{}, providermanagement.ErrInvalidContract
		}
	}
	stringField := func(key string) (string, bool) {
		value := fields[key]
		return string(value), utf8.Valid(value)
	}
	schema, schemaOK := stringField("schema_version")
	requestID, requestOK := stringField("request_id")
	testID, testOK := stringField("test_id")
	providerID, providerOK := stringField("provider_id")
	versionText, versionOK := stringField("expected_provider_version")
	login, loginOK := stringField("login")
	version, versionErr := strconv.ParseUint(versionText, 10, 64)
	if !schemaOK || !requestOK || !testOK || !providerOK || !versionOK || !loginOK || schema != providermanagement.SchemaVersion ||
		versionErr != nil || version == 0 || strconv.FormatUint(version, 10) != versionText {
		clearFields(fields)
		return Submission{}, providermanagement.ErrInvalidContract
	}
	password, err := directory.NewPassword(fields["password"])
	clear(fields["password"])
	fields["password"] = nil
	if err != nil {
		clearFields(fields)
		return Submission{}, providermanagement.ErrInvalidContract
	}
	request := providermanagement.TestRequest{SchemaVersion: schema, RequestID: requestID, TestID: testID,
		ProviderID: providerID, ExpectedProviderVersion: version}
	requestBody, err := json.Marshal(request)
	if err != nil {
		password.Destroy()
		clearFields(fields)
		return Submission{}, providermanagement.ErrInvalidContract
	}
	command, err := providermanagement.ParseBrowserCommand("test", requestBody)
	clear(requestBody)
	clearFields(fields)
	if err != nil {
		password.Destroy()
		return Submission{}, providermanagement.ErrInvalidContract
	}
	return Submission{Command: command, Login: login, Password: password}, nil
}

func decode(input []byte) ([]byte, error) {
	result := make([]byte, 0, len(input))
	for index := 0; index < len(input); index++ {
		switch input[index] {
		case '+':
			result = append(result, ' ')
		case '%':
			if index+2 >= len(input) {
				clear(result)
				return nil, providermanagement.ErrInvalidContract
			}
			high, highOK := hex(input[index+1])
			low, lowOK := hex(input[index+2])
			if !highOK || !lowOK {
				clear(result)
				return nil, providermanagement.ErrInvalidContract
			}
			result = append(result, high<<4|low)
			index += 2
		default:
			result = append(result, input[index])
		}
	}
	return result, nil
}

func hex(value byte) (byte, bool) {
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

func split(value []byte, separator byte) [][]byte {
	return splitN(value, separator, -1)
}

func splitN(value []byte, separator byte, maximum int) [][]byte {
	result := make([][]byte, 0, 8)
	start := 0
	for index, item := range value {
		if item == separator && (maximum < 0 || len(result) < maximum-1) {
			result = append(result, value[start:index])
			start = index + 1
		}
	}
	return append(result, value[start:])
}

func clearFields(fields map[string][]byte) {
	for key, value := range fields {
		clear(value)
		delete(fields, key)
	}
}
