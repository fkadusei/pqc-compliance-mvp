package x509facts

import (
	"crypto/x509"
	"reflect"
	"testing"
	"time"
)

func TestPolicyNormalizesOnlyPublicLifecycleAndUsageMetadata(t *testing.T) {
	certificate := &x509.Certificate{
		NotBefore: time.Date(2026, 1, 2, 3, 4, 5, 0, time.FixedZone("offset", 3600)),
		NotAfter:  time.Date(2027, 2, 3, 4, 5, 6, 0, time.UTC),
		IsCA:      false,
		KeyUsage:  x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
	}
	want := []string{
		"not-before=2026-01-02T02:04:05Z",
		"not-after=2027-02-03T04:05:06Z",
		"is-ca=false",
		"key-usage=digital-signature,key-encipherment",
	}
	if got := Policy(certificate); !reflect.DeepEqual(got, want) {
		t.Fatalf("policy facts=%v, want %v", got, want)
	}
	if Policy(nil) != nil {
		t.Fatal("nil certificate produced policy facts")
	}
}

func TestPolicyMarksAbsentKeyUsageAsUnconstrained(t *testing.T) {
	facts := Policy(&x509.Certificate{})
	if facts[3] != "key-usage=unconstrained" {
		t.Fatalf("key usage fact=%q", facts[3])
	}
}
