package localpassword

import (
	"fmt"
	"net/netip"
	"strings"
	"testing"
)

func TestArgon2IDVerifierIsStrictAndRedacted(t *testing.T) {
	value := []byte("correct horse battery staple 2026")
	password, err := NewPassword(value)
	if err != nil {
		t.Fatal(err)
	}
	for index := range value {
		value[index] = 'x'
	}
	if strings.Contains(fmt.Sprintf("%v %#v", password, password), "correct") {
		t.Fatal("password formatter exposed material")
	}
	verifier := newVerifier()
	record, err := verifier.create(password, "admin.one")
	if err != nil || ValidateVerifierRecord(record) != nil || !verifier.verify(password, record) {
		t.Fatalf("record=%+v error=%v", record, err)
	}
	wrong, _ := NewPassword([]byte("correct horse battery staple 2027"))
	defer wrong.Destroy()
	if verifier.verify(wrong, record) {
		t.Fatal("wrong password verified")
	}
	password.Destroy()
	if verifier.verify(password, record) {
		t.Fatal("destroyed password verified")
	}
}

func TestPasswordConfirmationComparisonIsClosed(t *testing.T) {
	left, _ := NewPassword([]byte("same password confirmation 2026"))
	right, _ := NewPassword([]byte("same password confirmation 2026"))
	different, _ := NewPassword([]byte("other password confirmation 2026"))
	defer left.Destroy()
	defer right.Destroy()
	defer different.Destroy()
	if !PasswordsEqual(left, right) || PasswordsEqual(left, different) || PasswordsEqual(nil, right) {
		t.Fatal("password confirmation comparison is invalid")
	}
}

func TestPasswordPolicyAllowsPassphrasesAndRejectsUnsafeValues(t *testing.T) {
	verifier := newVerifier()
	valid, _ := NewPassword([]byte("Très long local test passphrase 2026"))
	defer valid.Destroy()
	if normalized, err := verifier.validatePassword(valid, "admin.one"); err != nil {
		t.Fatal(err)
	} else {
		zero(normalized)
	}
	for _, candidate := range []string{"short", "administrator", "admin.one", "valid length but\ncontrol", strings.Repeat("x", MaximumPasswordRunes+1)} {
		password, err := NewPassword([]byte(candidate))
		if err == nil {
			_, err = verifier.validatePassword(password, "admin.one")
			password.Destroy()
		}
		if err == nil {
			t.Fatalf("unsafe password accepted: %q", candidate)
		}
	}
}

func TestLoginSourceDigestIsStableAndPrivacyMinimized(t *testing.T) {
	first, err := DigestLoginSource(netip.MustParseAddr("192.0.2.10"))
	if err != nil || ValidateSourceDigest(first) != nil || strings.Contains(first, "192.0.2.10") {
		t.Fatalf("digest=%q error=%v", first, err)
	}
	same, _ := DigestLoginSource(netip.MustParseAddr("::ffff:192.0.2.10"))
	other, _ := DigestLoginSource(netip.MustParseAddr("192.0.2.11"))
	if first != same || first == other {
		t.Fatalf("first=%s same=%s other=%s", first, same, other)
	}
}
