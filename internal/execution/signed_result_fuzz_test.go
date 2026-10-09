package execution

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/jsonbound"
)

// FuzzSignedResultJSON exercises current legacy, hybrid and direct envelope
// admission only. It cannot enable report 1.7 or issue a hosted result.
func FuzzSignedResultJSON(f *testing.F) {
	envelope := validResult()
	plain, err := json.Marshal(envelope)
	if err != nil {
		f.Fatal(err)
	}
	_, mlPrivate := deterministicMLDSA65Key()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x73}, ed25519.SeedSize))
	signedAt := envelope.CompletedAt.Add(1)
	hybrid, err := SignHybridResultSubmission(mlPrivate, edPrivate, "lease-001", 1,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ml-key-001", "ed-key-001", signedAt, envelope)
	if err != nil {
		f.Fatal(err)
	}
	hybridBody, err := json.Marshal(hybrid)
	if err != nil {
		f.Fatal(err)
	}
	legacy, err := SignResultSubmission(edPrivate, "lease-001", 1,
		"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "ed-key-001", signedAt, envelope)
	if err != nil {
		f.Fatal(err)
	}
	legacyBody, err := json.Marshal(legacy)
	if err != nil {
		f.Fatal(err)
	}
	for _, seed := range []struct {
		kind uint8
		body []byte
	}{{0, plain}, {1, hybridBody}, {2, legacyBody},
		{1, duplicateSignedJSONField(f, hybridBody, `"lease_id":"lease-001",`)},
		{0, []byte(`{"unexpected":"PRIVATE KEY CANARY"}`)},
		{1, []byte(`{"unexpected":"PRIVATE KEY CANARY"}`)},
		{2, []byte(`{"unexpected":"PRIVATE KEY CANARY"}`)},
		{0, []byte{0xff}},
	} {
		f.Add(seed.kind, seed.body)
	}
	f.Fuzz(func(t *testing.T, kind uint8, body []byte) {
		if len(body) > 256*1024 {
			return // explicit 16-MiB test covers the transport boundary
		}
		var normalized []byte
		var parseErr error
		switch kind % 3 {
		case 0:
			value, err := ParseResult(body)
			if err == nil {
				normalized, err = json.Marshal(value)
			}
			parseErr = err
		case 1:
			value, err := ParseHybridResultSubmission(body)
			if err == nil {
				normalized, err = json.Marshal(value)
			}
			parseErr = err
		case 2:
			value, err := ParseResultSubmission(body)
			if err == nil {
				normalized, err = json.Marshal(value)
			}
			parseErr = err
		}
		if parseErr != nil {
			if bytes.Contains(body, []byte("PRIVATE KEY CANARY")) && strings.Contains(parseErr.Error(), "PRIVATE KEY CANARY") {
				t.Fatal("signed-result parse error reflected private-material canary")
			}
			return
		}
		if jsonbound.Validate(body, 16<<20, 80, 1_000_000) != nil || len(normalized) == 0 {
			t.Fatal("accepted signed result lost strict JSON or typed round-trip")
		}
	})
}
