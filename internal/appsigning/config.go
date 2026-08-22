// Package appsigning owns the closed broker configuration and construction of
// GitHub App RS256 custody adapters. It never accepts credentials or private-key
// bodies in AWS KMS mode and never falls back between adapters.
package appsigning

import (
	"context"
	"errors"
	"strings"
	"time"

	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	"github.com/example/pqcscan/internal/credentialbroker"
	"github.com/example/pqcscan/internal/keyprovider/awskmsapp"
)

const (
	AdapterDevelopmentRSAFile = "development_rsa_file"
	AdapterAWSKMSImportedRSA  = "aws_kms_imported_rsa"
)

type Config struct {
	Adapter            string        `json:"adapter"`
	DevelopmentKeyFile string        `json:"development_key_file,omitempty"`
	AWSKMS             *AWSKMSConfig `json:"aws_kms,omitempty"`
}

type AWSKMSConfig struct {
	Region                  string `json:"region"`
	KeyARN                  string `json:"key_arn"`
	PublicKeySHA256         string `json:"public_key_sha256"`
	OperationTimeoutSeconds int    `json:"operation_timeout_seconds"`
}

type AWSClientLoader func(context.Context, string) (awskmsapp.API, error)

func Build(ctx context.Context, config Config) (credentialbroker.AppDigestSigner, error) {
	return BuildWithAWSClientLoader(ctx, config, loadAWSClient)
}

func BuildWithAWSClientLoader(ctx context.Context, config Config,
	loader AWSClientLoader) (credentialbroker.AppDigestSigner, error) {
	if ctx == nil {
		return nil, errors.New("App signing: context is required")
	}
	switch config.Adapter {
	case AdapterDevelopmentRSAFile:
		if config.AWSKMS != nil || strings.TrimSpace(config.DevelopmentKeyFile) == "" {
			return nil, errors.New("App signing: development adapter requires only its private key file")
		}
		return credentialbroker.NewDevelopmentRSAFileSigner(config.DevelopmentKeyFile)
	case AdapterAWSKMSImportedRSA:
		if strings.TrimSpace(config.DevelopmentKeyFile) != "" || config.AWSKMS == nil || loader == nil {
			return nil, errors.New("App signing: AWS KMS adapter forbids development key material")
		}
		region := strings.TrimSpace(config.AWSKMS.Region)
		keyARN := strings.TrimSpace(config.AWSKMS.KeyARN)
		fingerprint := strings.TrimSpace(config.AWSKMS.PublicKeySHA256)
		if region == "" || region != config.AWSKMS.Region || keyARN == "" || keyARN != config.AWSKMS.KeyARN ||
			fingerprint == "" || fingerprint != config.AWSKMS.PublicKeySHA256 ||
			config.AWSKMS.OperationTimeoutSeconds < 1 || config.AWSKMS.OperationTimeoutSeconds > 60 {
			return nil, errors.New("App signing: AWS KMS configuration is outside reviewed bounds")
		}
		client, err := loader(ctx, region)
		if err != nil {
			return nil, errors.New("App signing: AWS workload configuration unavailable")
		}
		return awskmsapp.NewSigner(ctx, client, awskmsapp.Config{Region: region, KMSKeyARN: keyARN,
			ExpectedPublicKeySHA256: fingerprint,
			OperationTimeout:        time.Duration(config.AWSKMS.OperationTimeoutSeconds) * time.Second})
	default:
		return nil, errors.New("App signing: unsupported custody adapter")
	}
}

func loadAWSClient(ctx context.Context, region string) (awskmsapp.API, error) {
	configuration, err := awsconfig.LoadDefaultConfig(ctx, awsconfig.WithRegion(region))
	if err != nil {
		return nil, err
	}
	return kms.NewFromConfig(configuration), nil
}
