package localmanaged

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	"errors"
	"io"
	"unicode"
	"unicode/utf8"

	"golang.org/x/crypto/argon2"
	"golang.org/x/text/unicode/norm"
)

type Service struct {
	blocklist *BlocklistSnapshot
	random    io.Reader
	slots     chan struct{}
}

func NewService(blocklist *BlocklistSnapshot, maximumConcurrent int) (*Service, error) {
	return newService(blocklist, maximumConcurrent, rand.Reader)
}

func newService(blocklist *BlocklistSnapshot, maximumConcurrent int, random io.Reader) (*Service, error) {
	if blocklist == nil || random == nil || maximumConcurrent < 1 || maximumConcurrent > MaximumConcurrentVerifications {
		return nil, ErrInvalidContract
	}
	if _, err := blocklist.Descriptor(); err != nil {
		return nil, ErrInvalidContract
	}
	return &Service{blocklist: blocklist, random: random, slots: make(chan struct{}, maximumConcurrent)}, nil
}

func (service *Service) Create(ctx context.Context, password *Password, username string) (VerifierRecord, error) {
	if service == nil || ctx == nil || validateUsername(username) != nil {
		return VerifierRecord{}, ErrInvalidContract
	}
	if err := service.acquire(ctx); err != nil {
		return VerifierRecord{}, err
	}
	defer service.release()
	normalized, err := service.validateAndScreen(password, username)
	if err != nil {
		return VerifierRecord{}, err
	}
	defer zero(normalized)
	salt := make([]byte, VerifierSaltBytes)
	if _, err := io.ReadFull(service.random, salt); err != nil {
		zero(salt)
		return VerifierRecord{}, ErrUnavailable
	}
	digest := argon2.IDKey(normalized, salt, VerifierIterations, VerifierMemoryKiB, VerifierParallelism, VerifierKeyBytes)
	descriptor, _ := service.blocklist.Descriptor()
	record := VerifierRecord{SchemaVersion: SchemaVersion, ProfileVersion: VerifierProfileVersion,
		PasswordPolicyVersion: PasswordPolicyVersion, BlocklistProfileVersion: BlocklistProfileVersion, BlocklistVersion: descriptor.Version,
		BlocklistContentDigest: descriptor.ContentDigest, Salt: salt, Digest: digest,
		MemoryKiB: VerifierMemoryKiB, Iterations: VerifierIterations,
		Parallelism: VerifierParallelism, KeyBytes: VerifierKeyBytes}
	if ValidateVerifierRecord(record) != nil {
		zero(record.Salt)
		zero(record.Digest)
		return VerifierRecord{}, ErrUnavailable
	}
	return record, nil
}

func (service *Service) Verify(ctx context.Context, password *Password, record VerifierRecord) (bool, error) {
	if service == nil || ctx == nil || ValidateVerifierRecord(record) != nil {
		return false, ErrInvalidContract
	}
	if err := service.acquire(ctx); err != nil {
		return false, err
	}
	defer service.release()
	normalized, err := normalizePassword(password)
	if err != nil {
		return false, nil
	}
	defer zero(normalized)
	candidate := argon2.IDKey(normalized, record.Salt, record.Iterations, record.MemoryKiB, record.Parallelism, record.KeyBytes)
	defer zero(candidate)
	return subtle.ConstantTimeCompare(candidate, record.Digest) == 1, nil
}

func (service *Service) validateAndScreen(password *Password, username string) ([]byte, error) {
	normalized, err := normalizePassword(password)
	if err != nil {
		return nil, err
	}
	if service.blocklist.blocked(normalized, username) {
		zero(normalized)
		return nil, ErrPasswordBlocked
	}
	return normalized, nil
}

func normalizePassword(password *Password) ([]byte, error) {
	if password == nil || len(password.bytes()) == 0 || len(password.bytes()) > MaximumPasswordBytes || !utf8.Valid(password.bytes()) {
		return nil, ErrInvalidContract
	}
	normalized := norm.NFC.Bytes(append([]byte(nil), password.bytes()...))
	count := utf8.RuneCount(normalized)
	if count < MinimumPasswordRunes || count > MaximumPasswordRunes {
		zero(normalized)
		return nil, ErrInvalidContract
	}
	for _, value := range string(normalized) {
		if unicode.IsControl(value) {
			zero(normalized)
			return nil, ErrInvalidContract
		}
	}
	return normalized, nil
}

func (service *Service) acquire(ctx context.Context) error {
	select {
	case service.slots <- struct{}{}:
		return nil
	case <-ctx.Done():
		return errors.Join(ErrUnavailable, ctx.Err())
	}
}

func (service *Service) release() { <-service.slots }
