package providermanagement

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestProviderCommandRejectsAmbiguousJSON(t *testing.T) {
	body, err := json.Marshal(testCreateRequest())
	if err != nil {
		t.Fatal(err)
	}
	valid := string(body)
	for name, malformed := range map[string]string{
		"duplicate":         strings.Replace(valid, `"request_id":`, `"request_id":"different","request_id":`, 1),
		"case alias":        strings.Replace(valid, `"request_id":`, `"REQUEST_ID":`, 1),
		"nested duplicate":  strings.Replace(valid, `"authority_url":`, `"authority_url":"https://wrong.example","authority_url":`, 1),
		"escaped duplicate": strings.Replace(valid, `"provider_id":`, `"provider_\u0069d":"wrong","provider_id":`, 1),
		"null config":       strings.Replace(valid, `"required_amr":["pwd"]`, `"required_amr":null`, 1),
	} {
		t.Run(name, func(t *testing.T) {
			if malformed == valid {
				t.Fatal("fixture did not change")
			}
			if _, err := ParseCreateRequest([]byte(malformed)); err == nil {
				t.Fatal("ambiguous command accepted")
			}
		})
	}
	if _, err := ParseCreateRequest(body); err != nil {
		t.Fatal(err)
	}
}

func FuzzProviderCommandParsing(f *testing.F) {
	body, _ := json.Marshal(testCreateRequest())
	f.Add(body)
	f.Add([]byte(`{"schema_version":null}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		for _, action := range []string{"create", "test", "enable", "rollback"} {
			if command, err := ParseBrowserCommand(action, body); err == nil {
				if digest, err := command.Digest(); err != nil || digest == "" {
					t.Fatal("accepted command lacks identity")
				}
			}
		}
		if request, err := ParseCreateRequest(body); err == nil && ValidateCreateRequest(request) != nil {
			t.Fatal("invalid parsed request")
		}
		if request, err := ParseTestRequest(body); err == nil && ValidateTestRequest(request) != nil {
			t.Fatal("invalid parsed test")
		}
		if request, err := ParseEnableRequest(body); err == nil && ValidateEnableRequest(request) != nil {
			t.Fatal("invalid parsed enable")
		}
	})
}
