// Package gcpkms adapts Google Cloud KMS asymmetric signing key versions to
// PQCScan's closed result-custody contract. Private key material never enters
// this process.
package gcpkms

import (
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"hash/crc32"
	"math"
	"regexp"
	"strings"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/keyprovider/fips204"
	"github.com/example/pqcscan/internal/worker"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	providerID       = "google-cloud-kms"
	maxRawMessage    = 4096
	maxMLDSAMessage  = 1 << 20
	maxPublicKeySize = 16 << 10
)

var (
	registeredKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	keyVersionPattern      = regexp.MustCompile(`^projects/[A-Za-z0-9][A-Za-z0-9._:-]{0,127}/locations/[A-Za-z0-9][A-Za-z0-9._-]{0,62}/keyRings/[A-Za-z0-9][A-Za-z0-9_-]{0,62}/cryptoKeys/[A-Za-z0-9][A-Za-z0-9_-]{0,62}/cryptoKeyVersions/[1-9][0-9]{0,18}$`)
	crc32cTable            = crc32.MakeTable(crc32.Castagnoli)
)

// API is the exact Google Cloud KMS surface used by this adapter. The official
// SDK client implements it directly; tests use a local fake with no cloud calls.
type API interface {
	GetCryptoKey(context.Context, *kmspb.GetCryptoKeyRequest, ...gax.CallOption) (*kmspb.CryptoKey, error)
	GetCryptoKeyVersion(context.Context, *kmspb.GetCryptoKeyVersionRequest, ...gax.CallOption) (*kmspb.CryptoKeyVersion, error)
	GetPublicKey(context.Context, *kmspb.GetPublicKeyRequest, ...gax.CallOption) (*kmspb.PublicKey, error)
	AsymmetricSign(context.Context, *kmspb.AsymmetricSignRequest, ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error)
}

// KeyConfig binds one registered runner key ID to one immutable Google Cloud
// KMS CryptoKeyVersion and its explicitly approved protection level.
type KeyConfig struct {
	RegisteredKeyID  string
	KeyVersionName   string
	Algorithm        string
	ProtectionLevel  string
	OperationTimeout time.Duration
}

// Key is one pinned, provider-generated Google Cloud KMS signing key version.
type Key struct {
	client          API
	keyVersionName  string
	algorithm       string
	protectionLevel kmspb.ProtectionLevel
	timeout         time.Duration
	descriptor      worker.CustodyKeyDescriptor
}

// NewKey resolves and validates the parent key, exact version, public key, and
// integrity metadata before the worker can lease a job.
func NewKey(ctx context.Context, client API, config KeyConfig) (*Key, error) {
	if ctx == nil || client == nil || config.OperationTimeout < time.Second || config.OperationTimeout > time.Minute {
		return nil, errors.New("Google Cloud KMS custody: client and a 1-60 second operation timeout are required")
	}
	if !registeredKeyIDPattern.MatchString(config.RegisteredKeyID) || !ValidKeyVersionName(config.KeyVersionName) {
		return nil, errors.New("Google Cloud KMS custody: a bounded registered key ID and immutable key version name are required")
	}
	expectedAlgorithm, expectedFormat, ok := algorithmContract(config.Algorithm)
	if !ok {
		return nil, errors.New("Google Cloud KMS custody: unsupported signing algorithm")
	}
	expectedProtection, ok := protectionContract(config.ProtectionLevel)
	if !ok {
		return nil, errors.New("Google Cloud KMS custody: unsupported protection level")
	}
	parentName := strings.Split(config.KeyVersionName, "/cryptoKeyVersions/")[0]
	operationContext, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	parent, err := client.GetCryptoKey(operationContext, &kmspb.GetCryptoKeyRequest{Name: parentName})
	if err != nil || parent == nil || parent.GetName() != parentName || parent.GetPurpose() != kmspb.CryptoKey_ASYMMETRIC_SIGN || parent.GetImportOnly() {
		return nil, errors.New("Google Cloud KMS custody: parent key does not satisfy the pinned signing contract")
	}
	version, err := client.GetCryptoKeyVersion(operationContext, &kmspb.GetCryptoKeyVersionRequest{Name: config.KeyVersionName})
	if err != nil || version == nil || version.GetName() != config.KeyVersionName || version.GetState() != kmspb.CryptoKeyVersion_ENABLED ||
		version.GetAlgorithm() != expectedAlgorithm || version.GetProtectionLevel() != expectedProtection ||
		version.GetImportJob() != "" || version.GetImportTime() != nil || version.GetReimportEligible() {
		return nil, errors.New("Google Cloud KMS custody: key version does not satisfy the pinned signing contract")
	}
	publicResult, err := client.GetPublicKey(operationContext, &kmspb.GetPublicKeyRequest{Name: config.KeyVersionName, PublicKeyFormat: expectedFormat})
	if err != nil || publicResult == nil || publicResult.GetName() != config.KeyVersionName || publicResult.GetAlgorithm() != expectedAlgorithm ||
		publicResult.GetProtectionLevel() != expectedProtection || publicResult.GetPublicKeyFormat() != expectedFormat || publicResult.GetPem() != "" {
		return nil, errors.New("Google Cloud KMS custody: public key response substituted pinned metadata")
	}
	publicKey, err := parseChecksummedPublicKey(publicResult.GetPublicKey(), config.Algorithm)
	if err != nil || execution.ValidateRunnerPublicKey(config.Algorithm, publicKey) != nil {
		return nil, errors.New("Google Cloud KMS custody: invalid algorithm-bound public key")
	}
	descriptor := worker.CustodyKeyDescriptor{
		KeyID: config.RegisteredKeyID, Algorithm: config.Algorithm, Provider: providerID,
		Protection: worker.CustodyProviderAssertedNonExportable, PublicKey: publicKey,
	}
	return &Key{client: client, keyVersionName: config.KeyVersionName, algorithm: config.Algorithm,
		protectionLevel: expectedProtection, timeout: config.OperationTimeout, descriptor: descriptor}, nil
}

func (key *Key) Descriptor() worker.CustodyKeyDescriptor {
	if key == nil {
		return worker.CustodyKeyDescriptor{}
	}
	descriptor := key.descriptor
	descriptor.PublicKey = append([]byte(nil), descriptor.PublicKey...)
	return descriptor
}

// Sign sends either the FIPS 204 external-mu representative or the exact raw
// Ed25519 message and requires request and response CRC32C verification.
func (key *Key) Sign(ctx context.Context, request worker.ResultSigningRequest) ([]byte, error) {
	if key == nil || ctx == nil || ctx.Err() != nil || request.Purpose() != worker.ResultSigningPurpose || request.Algorithm() != key.algorithm {
		return nil, errors.New("Google Cloud KMS custody: invalid signing request")
	}
	message := request.Message()
	var data []byte
	switch key.algorithm {
	case execution.SignatureMLDSA65:
		if len(message) == 0 || len(message) > maxMLDSAMessage {
			return nil, errors.New("Google Cloud KMS custody: ML-DSA message is outside the reviewed bound")
		}
		mu, err := fips204.ExternalMu(key.descriptor.PublicKey, request.Context(), message)
		if err != nil {
			return nil, errors.New("Google Cloud KMS custody: invalid ML-DSA external-mu input")
		}
		data = mu
	case execution.SignatureEd25519:
		if len(request.Context()) != 0 || len(message) == 0 || len(message) > maxRawMessage {
			return nil, errors.New("Google Cloud KMS custody: Ed25519 request is outside the pure-signing contract")
		}
		data = message
	default:
		return nil, errors.New("Google Cloud KMS custody: unsupported signing algorithm")
	}
	requestCRC := crc32.Checksum(data, crc32cTable)
	input := &kmspb.AsymmetricSignRequest{Name: key.keyVersionName, Data: append([]byte(nil), data...), DataCrc32C: wrapperspb.Int64(int64(requestCRC))}
	operationContext, cancel := context.WithTimeout(ctx, key.timeout)
	defer cancel()
	result, err := key.client.AsymmetricSign(operationContext, input)
	if err != nil || result == nil {
		if operationContext.Err() != nil {
			return nil, operationContext.Err()
		}
		return nil, errors.New("Google Cloud KMS custody: signing operation failed")
	}
	expectedSize := ed25519.SignatureSize
	if key.algorithm == execution.SignatureMLDSA65 {
		expectedSize = mldsa65.SignatureSize
	}
	if result.GetName() != key.keyVersionName || result.GetProtectionLevel() != key.protectionLevel || !result.GetVerifiedDataCrc32C() ||
		result.GetVerifiedDigestCrc32C() || len(result.GetSignature()) != expectedSize || result.GetSignatureCrc32C() == nil ||
		!validCRC32C(result.GetSignatureCrc32C(), result.GetSignature()) {
		return nil, errors.New("Google Cloud KMS custody: signing response failed integrity or authority checks")
	}
	return append([]byte(nil), result.GetSignature()...), nil
}

// ValidKeyVersionName accepts only an exact, bounded CryptoKeyVersion resource
// name. Versionless keys and mutable aliases therefore cannot enter config.
func ValidKeyVersionName(value string) bool {
	return value == strings.TrimSpace(value) && len(value) <= 512 && keyVersionPattern.MatchString(value)
}

func algorithmContract(algorithm string) (kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, kmspb.PublicKey_PublicKeyFormat, bool) {
	switch algorithm {
	case execution.SignatureMLDSA65:
		return kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, kmspb.PublicKey_NIST_PQC, true
	case execution.SignatureEd25519:
		return kmspb.CryptoKeyVersion_EC_SIGN_ED25519, kmspb.PublicKey_DER, true
	default:
		return kmspb.CryptoKeyVersion_CRYPTO_KEY_VERSION_ALGORITHM_UNSPECIFIED, kmspb.PublicKey_PUBLIC_KEY_FORMAT_UNSPECIFIED, false
	}
}

func protectionContract(value string) (kmspb.ProtectionLevel, bool) {
	switch value {
	case "SOFTWARE":
		return kmspb.ProtectionLevel_SOFTWARE, true
	case "HSM":
		return kmspb.ProtectionLevel_HSM, true
	case "HSM_SINGLE_TENANT":
		return kmspb.ProtectionLevel_HSM_SINGLE_TENANT, true
	default:
		return kmspb.ProtectionLevel_PROTECTION_LEVEL_UNSPECIFIED, false
	}
}

func parseChecksummedPublicKey(value *kmspb.ChecksummedData, algorithm string) ([]byte, error) {
	if value == nil || value.GetCrc32CChecksum() == nil || len(value.GetData()) == 0 || len(value.GetData()) > maxPublicKeySize ||
		!validCRC32C(value.GetCrc32CChecksum(), value.GetData()) {
		return nil, errors.New("public key response failed CRC32C validation")
	}
	if algorithm == execution.SignatureMLDSA65 {
		return append([]byte(nil), value.GetData()...), nil
	}
	parsed, err := x509.ParsePKIXPublicKey(value.GetData())
	if err != nil {
		return nil, errors.New("public key DER is invalid")
	}
	publicKey, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, errors.New("public key DER is not Ed25519")
	}
	return append([]byte(nil), publicKey...), nil
}

func validCRC32C(value *wrapperspb.Int64Value, data []byte) bool {
	if value == nil || value.GetValue() < 0 || value.GetValue() > math.MaxUint32 {
		return false
	}
	return uint32(value.GetValue()) == crc32.Checksum(data, crc32cTable)
}

var _ worker.ResultCustodyKey = (*Key)(nil)
