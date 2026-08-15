package gcpkms

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/x509"
	"errors"
	"hash/crc32"
	"strings"
	"testing"
	"time"

	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/cloudflare/circl/sign/mldsa/mldsa65"
	"github.com/example/pqcscan/internal/execution"
	"github.com/example/pqcscan/internal/keyprovider/fips204"
	"github.com/example/pqcscan/internal/model"
	"github.com/example/pqcscan/internal/worker"
	"github.com/googleapis/gax-go/v2"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const (
	testMLVersion = "projects/example-prod/locations/us-east1/keyRings/pqcscan/cryptoKeys/result-ml-dsa-65/cryptoKeyVersions/1"
	testEdVersion = "projects/example-prod/locations/us-east1/keyRings/pqcscan/cryptoKeys/result-ed25519/cryptoKeyVersions/2"
)

type fakeAPI struct {
	parents    map[string]*kmspb.CryptoKey
	versions   map[string]*kmspb.CryptoKeyVersion
	publicKeys map[string]*kmspb.PublicKey
	sign       func(*kmspb.AsymmetricSignRequest) ([]byte, error)
	mutateSign func(*kmspb.AsymmetricSignResponse)
	signInputs []*kmspb.AsymmetricSignRequest
}

func (client *fakeAPI) GetCryptoKey(_ context.Context, request *kmspb.GetCryptoKeyRequest, _ ...gax.CallOption) (*kmspb.CryptoKey, error) {
	value, ok := client.parents[request.GetName()]
	if !ok {
		return nil, errors.New("not found")
	}
	return value, nil
}

func (client *fakeAPI) GetCryptoKeyVersion(_ context.Context, request *kmspb.GetCryptoKeyVersionRequest, _ ...gax.CallOption) (*kmspb.CryptoKeyVersion, error) {
	value, ok := client.versions[request.GetName()]
	if !ok {
		return nil, errors.New("not found")
	}
	return value, nil
}

func (client *fakeAPI) GetPublicKey(_ context.Context, request *kmspb.GetPublicKeyRequest, _ ...gax.CallOption) (*kmspb.PublicKey, error) {
	value, ok := client.publicKeys[request.GetName()]
	if !ok || value.GetPublicKeyFormat() != request.GetPublicKeyFormat() {
		return nil, errors.New("not found")
	}
	return value, nil
}

func (client *fakeAPI) AsymmetricSign(_ context.Context, request *kmspb.AsymmetricSignRequest, _ ...gax.CallOption) (*kmspb.AsymmetricSignResponse, error) {
	owned := &kmspb.AsymmetricSignRequest{Name: request.GetName(), Data: append([]byte(nil), request.GetData()...)}
	if request.GetDataCrc32C() != nil {
		owned.DataCrc32C = wrapperspb.Int64(request.GetDataCrc32C().GetValue())
	}
	client.signInputs = append(client.signInputs, owned)
	signature, err := client.sign(request)
	if err != nil {
		return nil, err
	}
	version := client.versions[request.GetName()]
	response := &kmspb.AsymmetricSignResponse{Name: request.GetName(), ProtectionLevel: version.GetProtectionLevel(),
		VerifiedDataCrc32C: true, Signature: append([]byte(nil), signature...),
		SignatureCrc32C: wrapperspb.Int64(int64(crc32.Checksum(signature, crc32cTable)))}
	if client.mutateSign != nil {
		client.mutateSign(response)
	}
	return response, nil
}

func TestGoogleCloudKMSKeysPreserveHybridProfileAndIntegrity(t *testing.T) {
	mlPublic, mlPrivate := deterministicMLKey()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	edPublic := edPrivate.Public().(ed25519.PublicKey)
	client := validFake(t, mlPublic.Bytes(), edPublic, kmspb.ProtectionLevel_HSM)
	mlKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ml-gcp-001", KeyVersionName: testMLVersion,
		Algorithm: execution.SignatureMLDSA65, ProtectionLevel: "HSM", OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	edKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ed-gcp-001", KeyVersionName: testEdVersion,
		Algorithm: execution.SignatureEd25519, ProtectionLevel: "HSM", OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	signer, err := worker.NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatal(err)
	}
	envelope := validEnvelope()
	signedAt := time.Date(2026, time.August, 15, 12, 0, 0, 0, time.UTC)
	plan, err := execution.PrepareHybridResultSigning("lease-001", 1, "12345678901234567890123456789012",
		"ml-gcp-001", "ed-gcp-001", signedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	mlMessage, mlContext := plan.MLDSA65Input()
	expectedMu, err := fips204.ExternalMu(mlPublic.Bytes(), mlContext, mlMessage)
	if err != nil {
		t.Fatal(err)
	}
	mlSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPrivate, mlMessage, mlContext, true, mlSignature); err != nil {
		t.Fatal(err)
	}
	client.sign = func(input *kmspb.AsymmetricSignRequest) ([]byte, error) {
		if input.GetDataCrc32C() == nil || uint32(input.GetDataCrc32C().GetValue()) != crc32.Checksum(input.GetData(), crc32cTable) {
			t.Fatal("signing request omitted valid CRC32C")
		}
		switch input.GetName() {
		case testMLVersion:
			if !bytes.Equal(input.GetData(), expectedMu) {
				t.Fatal("ML-DSA request did not preserve external-mu profile")
			}
			return mlSignature, nil
		case testEdVersion:
			if !bytes.Equal(input.GetData(), plan.Ed25519Input()) {
				t.Fatal("Ed25519 request did not preserve pure signing")
			}
			return ed25519.Sign(edPrivate, input.GetData()), nil
		default:
			return nil, errors.New("unexpected key")
		}
	}
	submission, err := signer.Sign(t.Context(), "lease-001", 1, "12345678901234567890123456789012", signedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	if len(client.signInputs) != 2 {
		t.Fatalf("sign calls=%d", len(client.signInputs))
	}
	if err := execution.VerifyHybridResultSubmission(submission, mlPublic, edPublic); err != nil {
		t.Fatalf("Google Cloud KMS-backed submission did not verify locally: %v", err)
	}
}

func TestGoogleCloudKMSRejectsMutableImportedOrSubstitutedAuthority(t *testing.T) {
	mlPublic, _ := deterministicMLKey()
	edPublic := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x11}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	tests := []struct {
		name       string
		version    string
		protection string
		mutate     func(*fakeAPI)
	}{
		{name: "versionless", version: stringsBeforeVersion(testMLVersion), protection: "HSM"},
		{name: "unsupported protection", version: testMLVersion, protection: "EXTERNAL"},
		{name: "imported material", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.versions[testMLVersion].ImportJob = "projects/p/locations/l/keyRings/r/importJobs/i"
		}},
		{name: "reimportable material", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.versions[testMLVersion].ReimportEligible = true
		}},
		{name: "import-only parent", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.parents[stringsBeforeVersion(testMLVersion)].ImportOnly = true
		}},
		{name: "disabled version", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.versions[testMLVersion].State = kmspb.CryptoKeyVersion_DISABLED
		}},
		{name: "wrong algorithm", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.versions[testMLVersion].Algorithm = kmspb.CryptoKeyVersion_EC_SIGN_ED25519
		}},
		{name: "wrong protection", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.versions[testMLVersion].ProtectionLevel = kmspb.ProtectionLevel_SOFTWARE
		}},
		{name: "wrong public format", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.publicKeys[testMLVersion].PublicKeyFormat = kmspb.PublicKey_DER
		}},
		{name: "legacy PEM field", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) {
			client.publicKeys[testMLVersion].Pem = "forbidden"
		}},
		{name: "public checksum", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) { client.publicKeys[testMLVersion].PublicKey.Crc32CChecksum.Value++ }},
		{name: "negative public checksum", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) { client.publicKeys[testMLVersion].PublicKey.Crc32CChecksum.Value = -1 }},
		{name: "wrong response name", version: testMLVersion, protection: "HSM", mutate: func(client *fakeAPI) { client.publicKeys[testMLVersion].Name = testEdVersion }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client := validFake(t, mlPublic.Bytes(), edPublic, kmspb.ProtectionLevel_HSM)
			if test.mutate != nil {
				test.mutate(client)
			}
			if _, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ml-gcp-001", KeyVersionName: test.version,
				Algorithm: execution.SignatureMLDSA65, ProtectionLevel: test.protection, OperationTimeout: 5 * time.Second}); err == nil {
				t.Fatal("unsafe Google Cloud KMS configuration accepted")
			}
		})
	}
}

func TestGoogleCloudKMSSignatureResponseChecksFailClosed(t *testing.T) {
	mlPublic, mlPrivate := deterministicMLKey()
	edPrivate := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x33}, ed25519.SeedSize))
	client := validFake(t, mlPublic.Bytes(), edPrivate.Public().(ed25519.PublicKey), kmspb.ProtectionLevel_SOFTWARE)
	mlKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ml-gcp-001", KeyVersionName: testMLVersion,
		Algorithm: execution.SignatureMLDSA65, ProtectionLevel: "SOFTWARE", OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	edKey, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ed-gcp-001", KeyVersionName: testEdVersion,
		Algorithm: execution.SignatureEd25519, ProtectionLevel: "SOFTWARE", OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	envelope := validEnvelope()
	signedAt := time.Date(2026, time.August, 15, 13, 0, 0, 0, time.UTC)
	plan, err := execution.PrepareHybridResultSigning("lease-001", 1, "12345678901234567890123456789012",
		"ml-gcp-001", "ed-gcp-001", signedAt, envelope)
	if err != nil {
		t.Fatal(err)
	}
	mlMessage, mlContext := plan.MLDSA65Input()
	mlSignature := make([]byte, mldsa65.SignatureSize)
	if err := mldsa65.SignTo(mlPrivate, mlMessage, mlContext, true, mlSignature); err != nil {
		t.Fatal(err)
	}
	client.sign = func(input *kmspb.AsymmetricSignRequest) ([]byte, error) {
		if input.GetName() == testEdVersion {
			return ed25519.Sign(edPrivate, input.GetData()), nil
		}
		return mlSignature, nil
	}
	signer, err := worker.NewCustodyHybridSigner(mlKey, edKey)
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name   string
		mutate func(*kmspb.AsymmetricSignResponse)
	}{
		{name: "wrong size", mutate: func(response *kmspb.AsymmetricSignResponse) {
			response.Signature = response.Signature[:len(response.Signature)-1]
			response.SignatureCrc32C = wrapperspb.Int64(int64(crc32.Checksum(response.Signature, crc32cTable)))
		}},
		{name: "unverified request checksum", mutate: func(response *kmspb.AsymmetricSignResponse) { response.VerifiedDataCrc32C = false }},
		{name: "digest checksum confusion", mutate: func(response *kmspb.AsymmetricSignResponse) { response.VerifiedDigestCrc32C = true }},
		{name: "wrong key version", mutate: func(response *kmspb.AsymmetricSignResponse) { response.Name = testMLVersion }},
		{name: "wrong protection", mutate: func(response *kmspb.AsymmetricSignResponse) { response.ProtectionLevel = kmspb.ProtectionLevel_HSM }},
		{name: "missing signature checksum", mutate: func(response *kmspb.AsymmetricSignResponse) { response.SignatureCrc32C = nil }},
		{name: "corrupt signature checksum", mutate: func(response *kmspb.AsymmetricSignResponse) { response.SignatureCrc32C.Value++ }},
		{name: "negative signature checksum", mutate: func(response *kmspb.AsymmetricSignResponse) { response.SignatureCrc32C.Value = -1 }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			client.mutateSign = func(response *kmspb.AsymmetricSignResponse) {
				if response.GetName() == testEdVersion {
					test.mutate(response)
				}
			}
			if _, err := signer.Sign(t.Context(), "lease-001", 1, "12345678901234567890123456789012", signedAt, envelope); err == nil {
				t.Fatal("untrusted provider signature response accepted")
			}
		})
	}
}

func TestGoogleCloudKMSDescriptorAndResourceNamesAreDefensive(t *testing.T) {
	mlPublic, _ := deterministicMLKey()
	edPublic := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x55}, ed25519.SeedSize)).Public().(ed25519.PublicKey)
	client := validFake(t, mlPublic.Bytes(), edPublic, kmspb.ProtectionLevel_SOFTWARE)
	key, err := NewKey(t.Context(), client, KeyConfig{RegisteredKeyID: "ed-gcp-001", KeyVersionName: testEdVersion,
		Algorithm: execution.SignatureEd25519, ProtectionLevel: "SOFTWARE", OperationTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	first := key.Descriptor()
	first.PublicKey[0] ^= 1
	second := key.Descriptor()
	if bytes.Equal(first.PublicKey, second.PublicKey) || second.Provider != providerID || second.Protection != worker.CustodyProviderAssertedNonExportable {
		t.Fatal("descriptor exposed mutable state or lost custody metadata")
	}
	for _, invalid := range []string{"", stringsBeforeVersion(testEdVersion), testEdVersion + "/extra", " " + testEdVersion, strings.Replace(testEdVersion, "/2", "/0", 1)} {
		if ValidKeyVersionName(invalid) {
			t.Fatalf("unsafe key version name accepted: %q", invalid)
		}
	}
	if !ValidKeyVersionName(testEdVersion) {
		t.Fatal("valid exact key version name rejected")
	}
}

func validFake(t *testing.T, mlPublic []byte, edPublic ed25519.PublicKey, protection kmspb.ProtectionLevel) *fakeAPI {
	t.Helper()
	edDER, err := x509.MarshalPKIXPublicKey(edPublic)
	if err != nil {
		t.Fatal(err)
	}
	client := &fakeAPI{parents: map[string]*kmspb.CryptoKey{}, versions: map[string]*kmspb.CryptoKeyVersion{}, publicKeys: map[string]*kmspb.PublicKey{}}
	add := func(name string, algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, format kmspb.PublicKey_PublicKeyFormat, public []byte) {
		parent := stringsBeforeVersion(name)
		client.parents[parent] = &kmspb.CryptoKey{Name: parent, Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN}
		client.versions[name] = &kmspb.CryptoKeyVersion{Name: name, State: kmspb.CryptoKeyVersion_ENABLED, Algorithm: algorithm, ProtectionLevel: protection}
		client.publicKeys[name] = &kmspb.PublicKey{Name: name, Algorithm: algorithm, ProtectionLevel: protection, PublicKeyFormat: format,
			PublicKey: &kmspb.ChecksummedData{Data: append([]byte(nil), public...), Crc32CChecksum: wrapperspb.Int64(int64(crc32.Checksum(public, crc32cTable)))}}
	}
	add(testMLVersion, kmspb.CryptoKeyVersion_PQ_SIGN_ML_DSA_65_EXTERNAL_MU, kmspb.PublicKey_NIST_PQC, mlPublic)
	add(testEdVersion, kmspb.CryptoKeyVersion_EC_SIGN_ED25519, kmspb.PublicKey_DER, edDER)
	return client
}

func stringsBeforeVersion(value string) string {
	index := strings.LastIndex(value, "/cryptoKeyVersions/")
	if index >= 0 {
		return value[:index]
	}
	return ""
}

func deterministicMLKey() (*mldsa65.PublicKey, *mldsa65.PrivateKey) {
	var seed [mldsa65.SeedSize]byte
	for index := range seed {
		seed[index] = byte(index + 1)
	}
	return mldsa65.NewKeyFromSeed(&seed)
}

func validEnvelope() execution.ScanResultEnvelope {
	started := time.Date(2026, time.August, 15, 11, 58, 0, 0, time.UTC)
	completed := started.Add(time.Minute)
	digest := "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	report := model.Report{SchemaVersion: "1.4.0", ToolVersion: "0.24.0", GeneratedAt: completed,
		Target: "example/service@0123456789abcdef0123456789abcdef01234567",
		Asset: model.Asset{ID: "service", Name: "Service", Type: "repository", Platform: "Kubernetes", LastScanned: completed,
			Owner: &model.Owner{Name: "Alex Morgan", Email: "alex@example.com", Team: "Platform"}},
		Status: model.Gray, Summary: map[model.Status]int{model.Gray: 0}, Findings: []model.Finding{}, CBOM: []model.Component{},
		Coverage: model.Coverage{FilesDiscovered: 1, FilesScanned: 1}}
	return execution.ScanResultEnvelope{SchemaVersion: execution.ResultSchemaVersion, JobID: "job-001", OrganizationID: "organization-001",
		AssetID: "service", Outcome: execution.OutcomeCompleted,
		Runner:    execution.RunnerIdentity{ID: "runner-001", Version: "0.24.0", Mode: execution.ExecutionManaged},
		StartedAt: started, CompletedAt: completed,
		Target:   execution.TargetIdentity{Kind: "repository", RepositoryID: "example/service", CommitSHA: "0123456789abcdef0123456789abcdef01234567"},
		Ruleset:  execution.RulesetRef{Name: "pqcscan-default", Version: "1.0.0", Digest: digest},
		Policy:   execution.PolicyRef{Name: "pqc-readiness", Version: "1.0.0", Digest: digest},
		Evidence: execution.EvidencePolicy{Mode: execution.EvidenceMetadataOnly}, Report: report}
}
