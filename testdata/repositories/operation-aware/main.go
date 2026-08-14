package fixture

import (
	"crypto/cipher"
	"crypto/hmac"
	"crypto/sha1"
	"crypto/sha256"
	mrand "math/rand"

	"golang.org/x/crypto/pbkdf2"
)

func nonSecurityChecksum(payload []byte) [sha1.Size]byte {
	checksum := sha1.Sum(payload)
	return checksum
}

func deriveWeak(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, 999, 32, sha256.New)
}

func deriveForReview(password, salt []byte) []byte {
	return pbkdf2.Key(password, salt, 100000, 32, sha256.New)
}

func insecureToken() int64 {
	token := mrand.Int63()
	return token
}

func simulationValue() int64 {
	return mrand.Int63()
}

func fixedNonceEncryption(aead cipher.AEAD, plaintext []byte) []byte {
	return aead.Seal(nil, make([]byte, 12), plaintext, nil)
}

func messageTag(key, payload []byte) []byte {
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write(payload)
	return mac.Sum(nil)
}
