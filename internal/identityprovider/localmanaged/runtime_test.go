package localmanaged

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

type runtimeTestStore struct{}

func (runtimeTestStore) StageManagedAccount(context.Context, StageAccountRequest, VerifierRecord) (Principal, error) {
	return Principal{}, errors.New("unused")
}
func (runtimeTestStore) AuthenticateManagedAccount(context.Context, AuthenticationRequest, VerifierRecord, func(context.Context, VerifierRecord) (bool, error)) (Principal, error) {
	return Principal{}, errors.New("unused")
}
func (runtimeTestStore) ProveStagedManagedAccount(context.Context, StagedAuthenticationRequest, VerifierRecord, func(context.Context, VerifierRecord) (bool, error)) (Principal, error) {
	return Principal{}, errors.New("unused")
}
func (runtimeTestStore) ResolveManagedSession(context.Context, string, string) (webaccess.GovernedPrincipal, error) {
	return webaccess.GovernedPrincipal{}, errors.New("unused")
}
func (runtimeTestStore) ValidateManagedSession(context.Context, webaccess.CustodyAuthority, webaccess.CustodyReference) error {
	return errors.New("unused")
}
func (runtimeTestStore) ApplyManagedLifecycle(context.Context, LifecycleRequest) (LifecycleResult, error) {
	return LifecycleResult{}, errors.New("unused")
}
func (runtimeTestStore) ChangeManagedPassword(context.Context, PasswordChangeRequest, VerifierRecord, VerifierRecord, func(context.Context, VerifierRecord) (bool, error), func(context.Context, VerifierRecord) (bool, error)) (LifecycleResult, error) {
	return LifecycleResult{}, errors.New("unused")
}
func (runtimeTestStore) LookupManagedPasswordChange(context.Context, PasswordChangeRequest) (LifecycleResult, bool, error) {
	return LifecycleResult{}, false, errors.New("unused")
}
func (runtimeTestStore) BeginManagedRecovery(context.Context, RecoveryProvisionRequest) (LifecycleResult, error) {
	return LifecycleResult{}, errors.New("unused")
}
func (runtimeTestStore) CompleteManagedRecovery(context.Context, RecoveryCompletionRequest, VerifierRecord, func(context.Context, VerifierRecord) (bool, error)) (LifecycleResult, error) {
	return LifecycleResult{}, errors.New("unused")
}
func (runtimeTestStore) LookupManagedRecoveryCompletion(context.Context, RecoveryCompletionRequest) (LifecycleResult, bool, error) {
	return LifecycleResult{}, false, errors.New("unused")
}
func (runtimeTestStore) ManagedRecoveryStatus(context.Context, RecoveryStatusRequest) (RecoveryActivationStatus, error) {
	return RecoveryNotActive, errors.New("unused")
}
func (runtimeTestStore) CancelManagedRecovery(context.Context, RecoveryCancellationRequest) error {
	return errors.New("unused")
}

func runtimeFixture(t *testing.T) (RuntimeConfig, []byte) {
	t.Helper()
	entries := []string{"password password password", "correct horse battery staple"}
	digest, _ := CanonicalBlocklistDigest(entries)
	descriptor := BlocklistDescriptor{SchemaVersion: SchemaVersion, ProfileVersion: BlocklistProfileVersion,
		Adapter: "reviewed-file-v1", Version: "2026-08-30", ContentDigest: digest, EntryCount: len(entries)}
	body, _ := json.Marshal(blocklistFile{SchemaVersion: descriptor.SchemaVersion, ProfileVersion: descriptor.ProfileVersion,
		Adapter: descriptor.Adapter, Version: descriptor.Version, ContentDigest: descriptor.ContentDigest, Entries: entries})
	path := filepath.Join(t.TempDir(), "production-blocklist.json")
	if err := os.WriteFile(path, body, 0o600); err != nil {
		t.Fatal(err)
	}
	config := RuntimeConfig{SchemaVersion: RuntimeSchemaVersion, IdentityProfile: identityprofile.Contract{
		SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive},
		BlocklistPath: path, Blocklist: descriptor, MaximumConcurrent: 1}
	return config, body
}

func TestRuntimeCompositionBindsProductionManagedLocalBlocklistAndRoutes(t *testing.T) {
	config, _ := runtimeFixture(t)
	body, _ := json.Marshal(config)
	parsed, err := ParseRuntimeConfig(body)
	if err != nil {
		t.Fatal(err)
	}
	composition, err := ComposeRuntime(parsed, runtimeTestStore{})
	if err != nil || composition.Provider == nil || composition.Provider.Descriptor().Class != webaccess.ClassProduction ||
		composition.Blocklist != config.Blocklist || len(composition.RouteClasses) != 2 ||
		composition.RouteClasses[0] != identityprofile.RouteAdminMutation || composition.RouteClasses[1] != identityprofile.RouteAdminRead {
		t.Fatalf("composition=%+v error=%v", composition, err)
	}
	composition.RouteClasses[0] = identityprofile.RouteSetup
	routes, _ := identityprofile.AllowedRouteClasses(config.IdentityProfile)
	if routes[0] == identityprofile.RouteSetup {
		t.Fatal("composition shares route authority")
	}
}

func TestRuntimeCompositionRejectsFallbackSubstitutionAndUnsafeFiles(t *testing.T) {
	base, body := runtimeFixture(t)
	tests := map[string]func(*RuntimeConfig){
		"evaluation deployment": func(value *RuntimeConfig) {
			value.IdentityProfile.Deployment = identityprofile.DeploymentLocalEvaluation
			value.IdentityProfile.PrimaryIdentity = identityprofile.IdentityLocalPasswordEvaluation
			value.IdentityProfile.Activation = identityprofile.ActivationEvaluationActive
		},
		"oidc substitution":  func(value *RuntimeConfig) { value.IdentityProfile.PrimaryIdentity = identityprofile.IdentityOIDC },
		"relative path":      func(value *RuntimeConfig) { value.BlocklistPath = "blocklist.json" },
		"changed digest":     func(value *RuntimeConfig) { value.Blocklist.ContentDigest = "sha3-384:" + string(make([]byte, 96)) },
		"unsafe concurrency": func(value *RuntimeConfig) { value.MaximumConcurrent = MaximumConcurrentVerifications + 1 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			value := base
			mutate(&value)
			if _, err := ComposeRuntime(value, runtimeTestStore{}); err == nil {
				t.Fatal("unsafe runtime composition accepted")
			}
		})
	}
	if err := os.Chmod(base.BlocklistPath, 0o666); err != nil {
		t.Fatal(err)
	}
	if _, err := ComposeRuntime(base, runtimeTestStore{}); err == nil {
		t.Fatal("group/world writable blocklist accepted")
	}
	if err := os.Chmod(base.BlocklistPath, 0o600); err != nil {
		t.Fatal(err)
	}
	symlink := filepath.Join(t.TempDir(), "blocklist-link.json")
	if err := os.Symlink(base.BlocklistPath, symlink); err != nil {
		t.Fatal(err)
	}
	linked := base
	linked.BlocklistPath = symlink
	if _, err := ComposeRuntime(linked, runtimeTestStore{}); err == nil {
		t.Fatal("symlink blocklist accepted")
	}
	_ = body
}

func TestRuntimeConfigParserIsStrictAndBounded(t *testing.T) {
	config, _ := runtimeFixture(t)
	body, _ := json.Marshal(config)
	if _, err := ParseRuntimeConfig(append(body, []byte(` {}`)...)); err == nil {
		t.Fatal("trailing runtime configuration accepted")
	}
	var object map[string]any
	_ = json.Unmarshal(body, &object)
	object["secret"] = "password-canary"
	unknown, _ := json.Marshal(object)
	if _, err := ParseRuntimeConfig(unknown); err == nil {
		t.Fatal("unknown secret-bearing field accepted")
	}
	if _, err := ParseRuntimeConfig(make([]byte, MaximumRuntimeConfigBytes+1)); err == nil {
		t.Fatal("oversized runtime configuration accepted")
	}
}
