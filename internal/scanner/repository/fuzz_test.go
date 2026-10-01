package repository

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/cryptodb"
)

func FuzzPrivateKeyBodyNeverReported(f *testing.F) {
	f.Add("PQC-CANARY-secret-body")
	f.Add("rsa.generate_private_key(key_size=2048)")
	f.Fuzz(func(t *testing.T, body string) {
		if len(body) > 16*1024 || strings.ContainsAny(body, "\r\n") {
			t.Skip()
		}
		db, err := cryptodb.Load()
		if err != nil {
			t.Fatal(err)
		}
		canary := fmt.Sprintf("PQC-FUZZ-CANARY-%x", sha256.Sum256([]byte(body)))
		input := "-----BEGIN PRIVATE KEY-----\n" + canary + "\n-----END PRIVATE KEY-----\n"
		findings, err := (Scanner{DB: db}).scanFile(context.Background(), ".", "fixture.pem", strings.NewReader(input), true)
		if err != nil {
			t.Fatal(err)
		}
		encoded, _ := json.Marshal(findings)
		if strings.Contains(string(encoded), canary) {
			t.Fatalf("private-key body leaked")
		}
	})
}
