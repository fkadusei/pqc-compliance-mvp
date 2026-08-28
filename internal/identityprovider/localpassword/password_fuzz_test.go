package localpassword

import (
	"testing"
	"unicode/utf8"
)

func FuzzPasswordPolicy(f *testing.F) {
	f.Add([]byte("correct horse battery staple 2026"), "admin.one")
	f.Add([]byte("password"), "admin.one")
	f.Add([]byte{0xff, 0xfe}, "admin.one")
	f.Fuzz(func(t *testing.T, body []byte, username string) {
		if len(body) > MaximumPasswordBytes+1 || !utf8.Valid(body) {
			return
		}
		password, err := NewPassword(body)
		if err != nil {
			return
		}
		defer password.Destroy()
		normalized, err := newVerifier().validatePassword(password, username)
		if err == nil {
			if len(normalized) < 1 || len(normalized) > MaximumPasswordBytes {
				t.Fatal("accepted password normalization escaped bounds")
			}
			zero(normalized)
		}
	})
}
