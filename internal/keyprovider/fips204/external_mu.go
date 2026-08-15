// Package fips204 contains provider-neutral FIPS 204 transformations used by
// managed result-signing adapters. It never handles private key material.
package fips204

import (
	"errors"

	"crypto/sha3"
)

// ExternalMu computes the pure ML-DSA message representative defined by
// FIPS 204: mu = SHAKE256(SHAKE256(pk, 64) || 0 || len(ctx) || ctx || M, 64).
func ExternalMu(publicKey, signatureContext, message []byte) ([]byte, error) {
	if len(publicKey) == 0 || len(message) == 0 {
		return nil, errors.New("FIPS 204 external mu: public key and message are required")
	}
	if len(signatureContext) > 255 {
		return nil, errors.New("FIPS 204 external mu: context exceeds the one-byte bound")
	}
	tr := make([]byte, 64)
	publicHash := sha3.NewSHAKE256()
	_, _ = publicHash.Write(publicKey)
	_, _ = publicHash.Read(tr)
	mu := make([]byte, 64)
	messageHash := sha3.NewSHAKE256()
	_, _ = messageHash.Write(tr)
	_, _ = messageHash.Write([]byte{0, byte(len(signatureContext))})
	_, _ = messageHash.Write(signatureContext)
	_, _ = messageHash.Write(message)
	_, _ = messageHash.Read(mu)
	return mu, nil
}
