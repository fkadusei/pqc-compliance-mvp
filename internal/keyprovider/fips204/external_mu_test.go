package fips204

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestExternalMuMatchesIndependentFIPS204Vector(t *testing.T) {
	publicKey := append(bytes.Repeat(sequence256(), 7), sequence256()[:160]...)
	mu, err := ExternalMu(publicKey, []byte("pqcscan-result-submission-v1"), []byte("canonical-result-claims"))
	if err != nil {
		t.Fatal(err)
	}
	expected, err := hex.DecodeString("416f94fd4a12320e195037d96fd17837f5d2ebca43dc6e4cfc02fd78281aec0e164638904266a37bd87c203ad6da5d4bef40788a7c9e4405e81666512e420441")
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(mu, expected) {
		t.Fatalf("external mu=%x", mu)
	}
	if _, err := ExternalMu(publicKey, bytes.Repeat([]byte{1}, 256), []byte("message")); err == nil {
		t.Fatal("oversized ML-DSA context accepted")
	}
	if _, err := ExternalMu(nil, nil, []byte("message")); err == nil {
		t.Fatal("missing public key accepted")
	}
}

func sequence256() []byte {
	value := make([]byte, 256)
	for index := range value {
		value[index] = byte(index)
	}
	return value
}
