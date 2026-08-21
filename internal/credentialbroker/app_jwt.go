package credentialbroker

import (
	"bytes"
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
	"io"
	"math/big"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

const maxGitHubAppPrivateKeyBytes int64 = 64 << 10

var githubAppIssuerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// AppDigestSigner is the replaceable custody boundary. Production adapters
// should delegate RS256 digest signing to non-exportable KMS/HSM/Vault keys.
type AppDigestSigner interface {
	RS256PublicKey() *rsa.PublicKey
	SignRS256Digest(context.Context, [sha256.Size]byte) ([]byte, error)
}

type GitHubAppJWTSource struct {
	issuer string
	signer AppDigestSigner
	now    func() time.Time
}

func NewGitHubAppJWTSource(issuer string, signer AppDigestSigner, now func() time.Time) (*GitHubAppJWTSource, error) {
	issuer = strings.TrimSpace(issuer)
	if !githubAppIssuerPattern.MatchString(issuer) || signer == nil || now == nil {
		return nil, errors.New("credential broker JWT: valid issuer, signer, and clock are required")
	}
	public := signer.RS256PublicKey()
	if public == nil || public.N == nil || public.N.BitLen() < 2048 || public.N.BitLen() > 8192 || public.E != 65537 {
		return nil, errors.New("credential broker JWT: signer has an invalid RS256 public key")
	}
	_ = public
	return &GitHubAppJWTSource{issuer: issuer, signer: signer, now: now}, nil
}

func (source *GitHubAppJWTSource) JWT(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	now := source.now().UTC()
	header := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"RS256","typ":"JWT"}`))
	payloadJSON, err := json.Marshal(struct {
		IssuedAt  int64  `json:"iat"`
		ExpiresAt int64  `json:"exp"`
		Issuer    string `json:"iss"`
	}{IssuedAt: now.Add(-60 * time.Second).Unix(), ExpiresAt: now.Add(9 * time.Minute).Unix(), Issuer: source.issuer})
	if err != nil {
		return "", errors.New("credential broker JWT: encode claims")
	}
	payload := base64.RawURLEncoding.EncodeToString(payloadJSON)
	signingInput := header + "." + payload
	digest := sha256.Sum256([]byte(signingInput))

	signature, err := source.signer.SignRS256Digest(ctx, digest)
	if err != nil {
		if ctx.Err() != nil {
			return "", ctx.Err()
		}
		return "", errors.New("credential broker JWT: signing failed")
	}

	public := source.currentRS256PublicKey()
	if public == nil {
		return "", errors.New("credential broker JWT: signer has an invalid RS256 public key")
	}
	if len(signature) != public.Size() || rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) != nil {
		// Handle a key file rotation race between signing and validation.
		public = source.currentRS256PublicKey()
		if public == nil || len(signature) != public.Size() || rsa.VerifyPKCS1v15(public, crypto.SHA256, digest[:], signature) != nil {
			return "", errors.New("credential broker JWT: signer returned an invalid signature")
		}
	}

	return signingInput + "." + base64.RawURLEncoding.EncodeToString(signature), nil
}

func (source *GitHubAppJWTSource) currentRS256PublicKey() *rsa.PublicKey {
	public := source.signer.RS256PublicKey()
	if public == nil || public.N == nil || public.N.BitLen() < 2048 || public.N.BitLen() > 8192 || public.E != 65537 {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).Set(public.N), E: public.E}
}

// DevelopmentRSAFileSigner is an evaluation-only custody adapter. It belongs
// in the broker process, never in the scanner worker. Production images should
// omit it and use a non-exportable signer implementation.
type DevelopmentRSAFileSigner struct {
	path string
}

func NewDevelopmentRSAFileSigner(path string) (*DevelopmentRSAFileSigner, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil {
		return nil, errors.New("credential broker signing: resolve private key file")
	}
	if _, err := developmentRSAFileKey(absolute); err != nil {
		return nil, err
	}
	return &DevelopmentRSAFileSigner{path: absolute}, nil
}

func (signer *DevelopmentRSAFileSigner) SignRS256Digest(ctx context.Context, digest [sha256.Size]byte) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if signer == nil {
		return nil, errors.New("credential broker signing: unavailable signer")
	}
	key, err := signer.currentPrivateKey()
	if err != nil {
		return nil, err
	}
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest[:])
}

func (signer *DevelopmentRSAFileSigner) currentPrivateKey() (*rsa.PrivateKey, error) {
	if signer == nil {
		return nil, errors.New("credential broker signing: unavailable signer")
	}
	return developmentRSAFileKey(signer.path)
}

func (signer *DevelopmentRSAFileSigner) RS256PublicKey() *rsa.PublicKey {
	key, err := signer.currentPrivateKey()
	if err != nil || key == nil || key.N == nil {
		return nil
	}
	return &rsa.PublicKey{N: new(big.Int).Set(key.N), E: key.E}
}

func developmentRSAFileKey(path string) (*rsa.PrivateKey, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || info.Size() < 1 || info.Size() > maxGitHubAppPrivateKeyBytes {
		return nil, errors.New("credential broker signing: development private key must be a bounded 0600 non-symlink regular file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, errors.New("credential broker signing: open development private key")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maxGitHubAppPrivateKeyBytes+1))
	openedInfo, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maxGitHubAppPrivateKeyBytes ||
		!openedInfo.Mode().IsRegular() || openedInfo.Mode().Perm() != 0o600 || openedInfo.Size() < 1 || openedInfo.Size() > maxGitHubAppPrivateKeyBytes {
		zero(body)
		return nil, errors.New("credential broker signing: development private key changed during validation")
	}
	block, trailing := pem.Decode(body)
	zero(body)
	if block == nil || len(bytes.TrimSpace(trailing)) != 0 || x509.IsEncryptedPEMBlock(block) {
		if block != nil {
			zero(block.Bytes)
		}
		return nil, errors.New("credential broker signing: expected one unencrypted RSA private key PEM block")
	}
	der := block.Bytes
	defer zero(der)
	var key *rsa.PrivateKey
	var parseErr error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, parseErr = x509.ParsePKCS1PrivateKey(der)
	case "PRIVATE KEY":
		parsed, parseErr := x509.ParsePKCS8PrivateKey(der)
		if parseErr == nil {
			key, _ = parsed.(*rsa.PrivateKey)
		}
		_ = parsed
	default:
		parseErr = errors.New("unsupported PEM type")
	}
	if parseErr != nil || key == nil || key.N.BitLen() < 2048 || key.N.BitLen() > 8192 || key.E != 65537 || key.Validate() != nil {
		return nil, errors.New("credential broker signing: invalid RSA private key")
	}
	return key, nil
}

func zero(value []byte) {
	for index := range value {
		value[index] = 0
	}
}

var _ AppDigestSigner = (*DevelopmentRSAFileSigner)(nil)
