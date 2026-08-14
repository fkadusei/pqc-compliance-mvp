package worker

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
)

const (
	maxTokenFileBytes  int64 = 4096
	maxSignerFileBytes int64 = 64 << 10
)

var signingKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)

// NewFileTokenSource returns a rotating bearer-token source backed by a
// private regular file. The file is re-read for each request so a deployment
// can rotate the token without restarting the worker.
func NewFileTokenSource(path string) (TokenSource, error) {
	absolute, err := privateFilePath(path, maxTokenFileBytes)
	if err != nil {
		return nil, errors.New("worker credentials: token file must be a private bounded regular file")
	}
	if _, err := readTokenFile(absolute); err != nil {
		return nil, err
	}
	return func(ctx context.Context) (string, error) {
		if err := ctx.Err(); err != nil {
			return "", err
		}
		return readTokenFile(absolute)
	}, nil
}

func readTokenFile(path string) (string, error) {
	body, err := readPrivateRegularFile(path, maxTokenFileBytes)
	if err != nil {
		return "", errors.New("worker credentials: read private token file")
	}
	defer zeroBytes(body)
	token := string(body)
	token = strings.TrimSuffix(token, "\n")
	token = strings.TrimSuffix(token, "\r")
	if len(token) < 32 || len(token) > int(maxTokenFileBytes) || strings.TrimSpace(token) != token || strings.ContainsAny(token, " \t\r\n") {
		return "", errors.New("worker credentials: token file contains an invalid token")
	}
	return token, nil
}

type developmentSigningFile struct {
	SchemaVersion string                 `json:"schema_version"`
	MLDSA65       developmentSigningSeed `json:"ml_dsa_65"`
	Ed25519       developmentSigningSeed `json:"ed25519"`
}

type developmentSigningSeed struct {
	KeyID      string `json:"key_id"`
	SeedBase64 string `json:"seed_base64"`
}

// NewDevelopmentFileHybridSigner loads an explicitly local development key
// pair. Production deployments must replace this adapter with non-exportable
// KMS, HSM, Vault, or platform-keystore keys.
func NewDevelopmentFileHybridSigner(path string) (HybridSigner, error) {
	absolute, err := privateFilePath(path, maxSignerFileBytes)
	if err != nil {
		return nil, errors.New("worker credentials: development signing file must be a private bounded regular file")
	}
	body, err := readPrivateRegularFile(absolute, maxSignerFileBytes)
	if err != nil {
		return nil, errors.New("worker credentials: read development signing file")
	}
	defer zeroBytes(body)
	var document developmentSigningFile
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&document); err != nil {
		return nil, errors.New("worker credentials: invalid development signing file")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) {
		return nil, errors.New("worker credentials: development signing file must contain one JSON value")
	}
	if document.SchemaVersion != "1.0.0" || !signingKeyIDPattern.MatchString(document.MLDSA65.KeyID) || !signingKeyIDPattern.MatchString(document.Ed25519.KeyID) {
		return nil, errors.New("worker credentials: invalid development signing schema or key ID")
	}
	mlSeedBytes, err := base64.StdEncoding.Strict().DecodeString(document.MLDSA65.SeedBase64)
	if err != nil || len(mlSeedBytes) != mldsa65.SeedSize {
		zeroBytes(mlSeedBytes)
		return nil, errors.New("worker credentials: invalid ML-DSA-65 development seed")
	}
	defer zeroBytes(mlSeedBytes)
	edSeed, err := base64.StdEncoding.Strict().DecodeString(document.Ed25519.SeedBase64)
	if err != nil || len(edSeed) != ed25519.SeedSize {
		zeroBytes(edSeed)
		return nil, errors.New("worker credentials: invalid Ed25519 development seed")
	}
	defer zeroBytes(edSeed)
	var mlSeed [mldsa65.SeedSize]byte
	copy(mlSeed[:], mlSeedBytes)
	defer zeroBytes(mlSeed[:])
	_, mlPrivate := mldsa65.NewKeyFromSeed(&mlSeed)
	signer := MemoryHybridSigner{
		MLKeyID: document.MLDSA65.KeyID, EdKeyID: document.Ed25519.KeyID,
		MLPrivate: mlPrivate, EdPrivate: ed25519.NewKeyFromSeed(edSeed),
	}
	refs := signer.Signers()
	if err := execution.ValidateHybridSignatureKeyRefs(execution.HybridSignatureProfile, refs[:]); err != nil {
		return nil, errors.New("worker credentials: invalid development signer pair")
	}
	return signer, nil
}

func privateFilePath(value string, limit int64) (string, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(value))
	if err != nil || strings.TrimSpace(value) == "" {
		return "", errors.New("invalid private file path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm()&0o077 != 0 || info.Size() < 1 || info.Size() > limit {
		return "", errors.New("unsafe private file")
	}
	canonical, err := filepath.EvalSymlinks(absolute)
	if err != nil {
		return "", errors.New("resolve private file")
	}
	canonicalInfo, err := os.Stat(canonical)
	if err != nil || !canonicalInfo.Mode().IsRegular() || canonicalInfo.Mode().Perm()&0o077 != 0 || canonicalInfo.Size() < 1 || canonicalInfo.Size() > limit {
		return "", errors.New("unsafe canonical private file")
	}
	return filepath.Clean(canonical), nil
}

func readPrivateRegularFile(path string, limit int64) ([]byte, error) {
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Mode()&os.ModeSymlink != 0 || before.Mode().Perm()&0o077 != 0 || before.Size() < 1 || before.Size() > limit {
		return nil, errors.New("unsafe private file")
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	after, err := file.Stat()
	if err != nil || !os.SameFile(before, after) || !after.Mode().IsRegular() || after.Mode().Perm()&0o077 != 0 || after.Size() < 1 || after.Size() > limit {
		return nil, errors.New("private file changed during validation")
	}
	body, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(body)) > limit {
		zeroBytes(body)
		return nil, errors.New("read private file")
	}
	return body, nil
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
