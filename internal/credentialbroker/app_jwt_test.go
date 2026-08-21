package credentialbroker

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeRSAKey(t *testing.T, bits int, mode os.FileMode) (*rsa.PrivateKey, string) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	path := filepath.Join(t.TempDir(), "github-app.pem")
	if err := os.WriteFile(path, encoded, mode); err != nil {
		t.Fatal(err)
	}
	return key, path
}

func writeRSAKeyToPath(t *testing.T, key *rsa.PrivateKey, path string) {
	t.Helper()
	encoded := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, encoded, 0o600); err != nil {
		t.Fatal(err)
	}
}

func replaceRSAKeyAtPath(t *testing.T, path string, key *rsa.PrivateKey) {
	t.Helper()
	next := path + ".next"
	writeRSAKeyToPath(t, key, next)
	if err := os.Rename(next, path); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubAppJWTSourceCreatesBoundedRS256Claims(t *testing.T) {
	key, path := writeRSAKey(t, 2048, 0o600)
	signer, err := NewDevelopmentRSAFileSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, time.August, 14, 12, 0, 0, 0, time.UTC)
	source, err := NewGitHubAppJWTSource("Iv1.example-client", signer, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	token, err := source.JWT(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		t.Fatalf("JWT segments=%d", len(parts))
	}
	header, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || string(header) != `{"alg":"RS256","typ":"JWT"}` {
		t.Fatalf("JWT header=%q error=%v", header, err)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatal(err)
	}
	var claims struct {
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
		Issuer    string `json:"iss"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		t.Fatal(err)
	}
	if claims.Issuer != "Iv1.example-client" || claims.IssuedAt != now.Add(-time.Minute).Unix() || claims.ExpiresAt != now.Add(9*time.Minute).Unix() {
		t.Fatalf("JWT claims=%+v", claims)
	}
	signature, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatal(err)
	}
	digest := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	if err := rsa.VerifyPKCS1v15(&key.PublicKey, crypto.SHA256, digest[:], signature); err != nil {
		t.Fatal(err)
	}
}

func TestGitHubAppJWTSourceRecoversAfterDevelopmentKeyRotation(t *testing.T) {
	key1, path := writeRSAKey(t, 2048, 0o600)
	signer, err := NewDevelopmentRSAFileSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewGitHubAppJWTSource("Iv1.example-client", signer, func() time.Time { return time.Date(2026, time.August, 14, 12, 10, 0, 0, time.UTC) })
	if err != nil {
		t.Fatal(err)
	}

	token, err := source.JWT(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	firstParts := strings.Split(token, ".")
	if len(firstParts) != 3 {
		t.Fatalf("JWT segments=%d", len(firstParts))
	}
	firstSig, err := base64.RawURLEncoding.DecodeString(firstParts[2])
	if err != nil {
		t.Fatal(err)
	}
	firstDigest := sha256.Sum256([]byte(firstParts[0] + "." + firstParts[1]))
	if err := rsa.VerifyPKCS1v15(&key1.PublicKey, crypto.SHA256, firstDigest[:], firstSig); err != nil {
		t.Fatal(err)
	}

	key2, _ := writeRSAKey(t, 2048, 0o600)
	replaceRSAKeyAtPath(t, path, key2)
	token2, err := source.JWT(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	secondParts := strings.Split(token2, ".")
	if len(secondParts) != 3 {
		t.Fatalf("JWT segments=%d", len(secondParts))
	}
	secondSig, err := base64.RawURLEncoding.DecodeString(secondParts[2])
	if err != nil {
		t.Fatal(err)
	}
	secondDigest := sha256.Sum256([]byte(secondParts[0] + "." + secondParts[1]))
	if err := rsa.VerifyPKCS1v15(&key2.PublicKey, crypto.SHA256, secondDigest[:], secondSig); err != nil {
		t.Fatal(err)
	}
	if err := rsa.VerifyPKCS1v15(&key1.PublicKey, crypto.SHA256, secondDigest[:], secondSig); err == nil {
		t.Fatal("rotated signature validated under stale key")
	}
}

func TestGitHubAppJWTSourceRecoversAfterDevelopmentKeyUnavailable(t *testing.T) {
	_, path := writeRSAKey(t, 2048, 0o600)
	signer, err := NewDevelopmentRSAFileSigner(path)
	if err != nil {
		t.Fatal(err)
	}
	source, err := NewGitHubAppJWTSource("Iv1.example-client", signer, func() time.Time { return time.Now().UTC() })
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.JWT(t.Context()); err != nil {
		t.Fatal(err)
	}
	if err := os.Remove(path); err != nil {
		t.Fatal(err)
	}
	if _, err := source.JWT(context.Background()); err == nil {
		t.Fatal("JWT succeeded with missing development key")
	}

	recoveryKey, _ := writeRSAKey(t, 2048, 0o600)
	replaceRSAKeyAtPath(t, path, recoveryKey)
	if _, err := source.JWT(t.Context()); err != nil {
		t.Fatal(err)
	}
}

func TestDevelopmentRSAFileSignerRejectsUnsafeOrWeakKeys(t *testing.T) {
	_, public := writeRSAKey(t, 2048, 0o644)
	if _, err := NewDevelopmentRSAFileSigner(public); err == nil {
		t.Fatal("publicly readable private key accepted")
	}
	_, weak := writeRSAKey(t, 1024, 0o600)
	if _, err := NewDevelopmentRSAFileSigner(weak); err == nil {
		t.Fatal("weak RSA key accepted")
	}
	_, target := writeRSAKey(t, 2048, 0o600)
	symlink := filepath.Join(t.TempDir(), "key.pem")
	if err := os.Symlink(target, symlink); err != nil {
		t.Fatal(err)
	}
	if _, err := NewDevelopmentRSAFileSigner(symlink); err == nil {
		t.Fatal("symlink private key accepted")
	}
}

type failingDigestSigner struct {
	secret string
	public *rsa.PublicKey
}

func (signer failingDigestSigner) RS256PublicKey() *rsa.PublicKey { return signer.public }

func (signer failingDigestSigner) SignRS256Digest(_ context.Context, _ [sha256.Size]byte) ([]byte, error) {
	return nil, errors.New("signing error " + signer.secret)
}

func TestGitHubAppJWTSourceDoesNotExposeSignerErrors(t *testing.T) {
	secret := "PRIVATE-KEY-CANARY"
	key, _ := writeRSAKey(t, 2048, 0o600)
	source, err := NewGitHubAppJWTSource("Iv1.example", failingDigestSigner{secret: secret, public: &key.PublicKey}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	_, err = source.JWT(t.Context())
	if err == nil || strings.Contains(err.Error(), secret) {
		t.Fatalf("signer error leaked: %v", err)
	}
}

type invalidDigestSigner struct{ public *rsa.PublicKey }

func (signer invalidDigestSigner) RS256PublicKey() *rsa.PublicKey { return signer.public }
func (signer invalidDigestSigner) SignRS256Digest(context.Context, [sha256.Size]byte) ([]byte, error) {
	return make([]byte, signer.public.Size()), nil
}

func TestGitHubAppJWTSourceVerifiesCustodySignatureBeforeUse(t *testing.T) {
	key, _ := writeRSAKey(t, 2048, 0o600)
	source, err := NewGitHubAppJWTSource("Iv1.example", invalidDigestSigner{public: &key.PublicKey}, time.Now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.JWT(t.Context()); err == nil || !strings.Contains(err.Error(), "invalid signature") {
		t.Fatalf("unverifiable provider signature accepted: %v", err)
	}
}
