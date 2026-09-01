package oidc

import (
	"encoding/base64"
	"testing"
)

func FuzzValidateUniqueJWTClaims(f *testing.F) {
	for _, seed := range [][]byte{
		[]byte(`{"iss":"https://id.example","sub":"subject-001","groups":["group-001"]}`),
		[]byte(`{"sub":"first","sub":"second"}`),
		[]byte(`{"nested":{"groups":["one","two"]}}`),
		[]byte(`[]`),
		[]byte(`{"incomplete":`),
	} {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, claims []byte) {
		if len(claims) > 300<<10 {
			t.Skip()
		}
		token := "e30." + base64.RawURLEncoding.EncodeToString(claims) + ".signature"
		_ = validateUniqueJWTClaims(token)
	})
}
