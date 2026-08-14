// Package contentdigest provides the closed, algorithm-labelled digest
// registry used by immutable control-plane content. It deliberately does not
// accept caller-invented algorithms or silently fall back between algorithms.
package contentdigest

import (
	"crypto/sha256"
	"crypto/sha3"
	"crypto/sha512"
	"encoding/hex"
	"errors"
	"fmt"
	"strings"
)

type Algorithm string

const (
	SHA256   Algorithm = "sha256"
	SHA384   Algorithm = "sha384"
	SHA3_384 Algorithm = "sha3-384"
	SHA3_512 Algorithm = "sha3-512"

	DefaultAlgorithm Algorithm = SHA3_384
)

func Compute(data []byte, algorithm Algorithm) (string, error) {
	var sum []byte
	switch algorithm {
	case SHA256:
		value := sha256.Sum256(data)
		sum = value[:]
	case SHA384:
		value := sha512.Sum384(data)
		sum = value[:]
	case SHA3_384:
		value := sha3.Sum384(data)
		sum = value[:]
	case SHA3_512:
		value := sha3.Sum512(data)
		sum = value[:]
	default:
		return "", fmt.Errorf("unsupported digest algorithm %q", algorithm)
	}
	return string(algorithm) + ":" + hex.EncodeToString(sum), nil
}

func Parse(encoded string) (Algorithm, []byte, error) {
	algorithmText, value, found := strings.Cut(encoded, ":")
	if !found || algorithmText == "" || value == "" {
		return "", nil, errors.New("invalid digest encoding")
	}
	algorithm := Algorithm(algorithmText)
	expectedBytes := 0
	switch algorithm {
	case SHA256:
		expectedBytes = sha256.Size
	case SHA384, SHA3_384:
		expectedBytes = sha512.Size384
	case SHA3_512:
		expectedBytes = sha512.Size
	default:
		return "", nil, fmt.Errorf("unsupported digest algorithm %q", algorithm)
	}
	if len(value) != expectedBytes*2 || value != strings.ToLower(value) {
		return "", nil, fmt.Errorf("invalid %s digest length or encoding", algorithm)
	}
	decoded, err := hex.DecodeString(value)
	if err != nil || len(decoded) != expectedBytes {
		return "", nil, fmt.Errorf("invalid %s digest value", algorithm)
	}
	return algorithm, decoded, nil
}

func Validate(encoded string) error {
	_, _, err := Parse(encoded)
	return err
}

func Verify(data []byte, encoded string) error {
	algorithm, _, err := Parse(encoded)
	if err != nil {
		return err
	}
	actual, err := Compute(data, algorithm)
	if err != nil {
		return err
	}
	if actual != encoded {
		return errors.New("digest does not match content")
	}
	return nil
}
