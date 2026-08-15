// Package awskms adapts AWS KMS asymmetric signing keys to PQCScan's closed
// result-custody contract. Private key material never enters this process.
package awskms

import (
	"context"
	"crypto/sha3"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/arn"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/worker"
)

const (
	providerID       = "aws-kms"
	maxPublicKeyDER  = 16 << 10
	maxRawMessage    = 4096
	maxMLDSAMessage  = 1 << 20
	maxSignatureSize = 6144
)

var (
	mlDSA65OID             = asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3, 18}
	ed25519OID             = asn1.ObjectIdentifier{1, 3, 101, 112}
	registeredKeyIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
)

// API is the exact AWS KMS surface used by this adapter. The AWS SDK client
// implements it directly, while tests use a local fake with no AWS account.
type API interface {
	DescribeKey(context.Context, *kms.DescribeKeyInput, ...func(*kms.Options)) (*kms.DescribeKeyOutput, error)
	GetPublicKey(context.Context, *kms.GetPublicKeyInput, ...func(*kms.Options)) (*kms.GetPublicKeyOutput, error)
	Sign(context.Context, *kms.SignInput, ...func(*kms.Options)) (*kms.SignOutput, error)
}

// KeyConfig binds one immutable PQCScan runner key ID to one concrete AWS KMS
// key ARN. Aliases are forbidden because their target can change without a
// corresponding runner-key registration event.
type KeyConfig struct {
	RegisteredKeyID  string
	KMSKeyARN        string
	Algorithm        string
	OperationTimeout time.Duration
}

// Key is one pinned, non-exportable AWS KMS result-signing key.
type Key struct {
	client     API
	keyARN     string
	algorithm  string
	timeout    time.Duration
	descriptor worker.CustodyKeyDescriptor
}

// NewKey resolves and validates the KMS key once, pins its public verification
// bytes, and rejects aliases, imported material, disabled keys, wrong usage,
// and algorithm substitution before the worker can lease a job.
func NewKey(ctx context.Context, client API, config KeyConfig) (*Key, error) {
	if ctx == nil || client == nil || config.OperationTimeout < time.Second || config.OperationTimeout > time.Minute {
		return nil, errors.New("AWS KMS custody: client and a 1-60 second operation timeout are required")
	}
	if !registeredKeyIDPattern.MatchString(config.RegisteredKeyID) || !validKeyARN(config.KMSKeyARN) {
		return nil, errors.New("AWS KMS custody: a bounded registered key ID and immutable KMS key ARN are required")
	}
	expectedSpec, expectedSigning, expectedOID, ok := algorithmContract(config.Algorithm)
	if !ok {
		return nil, errors.New("AWS KMS custody: unsupported signing algorithm")
	}
	operationContext, cancel := context.WithTimeout(ctx, config.OperationTimeout)
	defer cancel()
	description, err := client.DescribeKey(operationContext, &kms.DescribeKeyInput{KeyId: aws.String(config.KMSKeyARN)})
	if err != nil || description == nil || description.KeyMetadata == nil {
		return nil, errors.New("AWS KMS custody: describe key failed")
	}
	metadata := description.KeyMetadata
	if aws.ToString(metadata.Arn) != config.KMSKeyARN || metadata.KeySpec != expectedSpec ||
		metadata.KeyUsage != types.KeyUsageTypeSignVerify || metadata.KeyState != types.KeyStateEnabled ||
		!metadata.Enabled || metadata.KeyManager != types.KeyManagerTypeCustomer || metadata.Origin != types.OriginTypeAwsKms ||
		!containsSigningAlgorithm(metadata.SigningAlgorithms, expectedSigning) {
		return nil, errors.New("AWS KMS custody: key metadata does not satisfy the pinned signing contract")
	}
	publicResult, err := client.GetPublicKey(operationContext, &kms.GetPublicKeyInput{KeyId: aws.String(config.KMSKeyARN)})
	if err != nil || publicResult == nil || aws.ToString(publicResult.KeyId) != config.KMSKeyARN ||
		publicResult.KeySpec != expectedSpec || publicResult.KeyUsage != types.KeyUsageTypeSignVerify ||
		!containsSigningAlgorithm(publicResult.SigningAlgorithms, expectedSigning) {
		return nil, errors.New("AWS KMS custody: get public key failed or returned substituted metadata")
	}
	publicKey, err := parseSubjectPublicKey(publicResult.PublicKey, expectedOID)
	if err != nil || execution.ValidateRunnerPublicKey(config.Algorithm, publicKey) != nil {
		return nil, errors.New("AWS KMS custody: invalid algorithm-bound public key")
	}
	descriptor := worker.CustodyKeyDescriptor{
		KeyID: config.RegisteredKeyID, Algorithm: config.Algorithm, Provider: providerID,
		Protection: worker.CustodyProviderAssertedNonExportable, PublicKey: publicKey,
	}
	return &Key{client: client, keyARN: config.KMSKeyARN, algorithm: config.Algorithm,
		timeout: config.OperationTimeout, descriptor: descriptor}, nil
}

func (key *Key) Descriptor() worker.CustodyKeyDescriptor {
	if key == nil {
		return worker.CustodyKeyDescriptor{}
	}
	descriptor := key.descriptor
	descriptor.PublicKey = append([]byte(nil), descriptor.PublicKey...)
	return descriptor
}

// Sign translates only the two profile-authorized primitives. ML-DSA uses
// EXTERNAL_MU so the FIPS 204 context remains identical to local verification;
// Ed25519 uses RAW and therefore retains the existing pure-Ed25519 profile.
func (key *Key) Sign(ctx context.Context, request worker.ResultSigningRequest) ([]byte, error) {
	if key == nil || ctx == nil || ctx.Err() != nil || request.Purpose() != worker.ResultSigningPurpose || request.Algorithm() != key.algorithm {
		return nil, errors.New("AWS KMS custody: invalid signing request")
	}
	message := request.Message()
	signInput := &kms.SignInput{KeyId: aws.String(key.keyARN)}
	switch key.algorithm {
	case execution.SignatureMLDSA65:
		if len(message) == 0 || len(message) > maxMLDSAMessage {
			return nil, errors.New("AWS KMS custody: ML-DSA message is outside the reviewed bound")
		}
		mu, err := externalMu(key.descriptor.PublicKey, request.Context(), message)
		if err != nil {
			return nil, err
		}
		signInput.Message = mu
		signInput.MessageType = types.MessageTypeExternalMu
		signInput.SigningAlgorithm = types.SigningAlgorithmSpecMlDsaShake256
	case execution.SignatureEd25519:
		if len(request.Context()) != 0 || len(message) == 0 || len(message) > maxRawMessage {
			return nil, errors.New("AWS KMS custody: Ed25519 request is outside the pure-signing contract")
		}
		signInput.Message = message
		signInput.MessageType = types.MessageTypeRaw
		signInput.SigningAlgorithm = types.SigningAlgorithmSpecEd25519Sha512
	default:
		return nil, errors.New("AWS KMS custody: unsupported signing algorithm")
	}
	operationContext, cancel := context.WithTimeout(ctx, key.timeout)
	defer cancel()
	result, err := key.client.Sign(operationContext, signInput)
	if err != nil || result == nil || aws.ToString(result.KeyId) != key.keyARN ||
		result.SigningAlgorithm != signInput.SigningAlgorithm || len(result.Signature) == 0 || len(result.Signature) > maxSignatureSize {
		if operationContext.Err() != nil {
			return nil, operationContext.Err()
		}
		return nil, errors.New("AWS KMS custody: signing operation failed")
	}
	return append([]byte(nil), result.Signature...), nil
}

func algorithmContract(algorithm string) (types.KeySpec, types.SigningAlgorithmSpec, asn1.ObjectIdentifier, bool) {
	switch algorithm {
	case execution.SignatureMLDSA65:
		return types.KeySpecMlDsa65, types.SigningAlgorithmSpecMlDsaShake256, mlDSA65OID, true
	case execution.SignatureEd25519:
		return types.KeySpecEccNistEdwards25519, types.SigningAlgorithmSpecEd25519Sha512, ed25519OID, true
	default:
		return "", "", nil, false
	}
}

func validKeyARN(value string) bool {
	if value != strings.TrimSpace(value) || len(value) > 2048 {
		return false
	}
	parsed, err := arn.Parse(value)
	return err == nil && parsed.Service == "kms" && parsed.Region != "" && parsed.AccountID != "" && strings.HasPrefix(parsed.Resource, "key/") && len(strings.TrimPrefix(parsed.Resource, "key/")) > 0
}

func containsSigningAlgorithm(values []types.SigningAlgorithmSpec, expected types.SigningAlgorithmSpec) bool {
	for _, value := range values {
		if value == expected {
			return true
		}
	}
	return false
}

type subjectPublicKeyInfo struct {
	Algorithm        pkix.AlgorithmIdentifier
	SubjectPublicKey asn1.BitString
}

func parseSubjectPublicKey(der []byte, expectedOID asn1.ObjectIdentifier) ([]byte, error) {
	if len(der) == 0 || len(der) > maxPublicKeyDER {
		return nil, errors.New("public key DER is outside the reviewed bound")
	}
	var info subjectPublicKeyInfo
	rest, err := asn1.Unmarshal(der, &info)
	if err != nil || len(rest) != 0 || !info.Algorithm.Algorithm.Equal(expectedOID) ||
		len(info.Algorithm.Parameters.FullBytes) != 0 || info.SubjectPublicKey.BitLength != len(info.SubjectPublicKey.Bytes)*8 {
		return nil, errors.New("public key DER does not match the expected algorithm")
	}
	return append([]byte(nil), info.SubjectPublicKey.Bytes...), nil
}

// externalMu implements the pure ML-DSA message representative from FIPS 204:
// mu = SHAKE256(SHAKE256(pk, 64) || 0 || len(ctx) || ctx || message, 64).
func externalMu(publicKey, signatureContext, message []byte) ([]byte, error) {
	if len(signatureContext) > 255 {
		return nil, errors.New("AWS KMS custody: ML-DSA context exceeds the FIPS 204 bound")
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

var _ worker.ResultCustodyKey = (*Key)(nil)
