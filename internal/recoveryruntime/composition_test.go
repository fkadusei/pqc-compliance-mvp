package recoveryruntime

import (
	"database/sql"
	"os"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/capabilityhandoff"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestCompositionRequiresExactPrivateProductionAuthority(t *testing.T) {
	db := &sql.DB{}
	store, _ := postgres.New(db)
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "test", Version: "v1", ContentDigest: digest, EntryCount: 1}, entries)
	service, _ := localmanaged.NewService(blocklist, 1)
	provider, _ := localmanaged.NewProvider(store, service)
	root := t.TempDir()
	if err := os.Chmod(root, 0o700); err != nil {
		t.Fatal(err)
	}
	handoff, _ := capabilityhandoff.New(root)
	binding := identityprofile.PlaneBinding{Plane: identityprofile.PlaneAdministration, Profile: identityprofile.Contract{
		SchemaVersion: identityprofile.SchemaVersion, Deployment: identityprofile.DeploymentProductionAdmin,
		PrimaryIdentity: identityprofile.IdentityLocalManaged, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, Activation: identityprofile.ActivationProductionActive}}
	config := Config{OrganizationID: "org-001", PublicOrigin: "https://admin.example.test", Binding: binding,
		FormTTL: 5 * time.Minute, MaximumPendingForms: 10, MaximumConcurrent: 1,
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour},
		PollInterval:  time.Second, InitialErrorBackoff: 100 * time.Millisecond, MaximumErrorBackoff: time.Second,
		ShutdownGrace: 100 * time.Millisecond, ShutdownAbortWait: 100 * time.Millisecond, ReadinessFailureThreshold: 2}
	composition, err := New(config, Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return time.Now().UTC() }})
	if err != nil || composition.Handler == nil || composition.Issuer == nil || composition.Supervisor == nil {
		t.Fatalf("composition=%+v error=%v", composition, err)
	}
	config.Binding.Plane = identityprofile.PlaneUser
	config.Binding.Profile.Deployment = identityprofile.DeploymentProductionUser
	if _, err := New(config, Dependencies{Store: store, Provider: provider, Handoff: handoff, Now: func() time.Time { return time.Now().UTC() }}); err == nil {
		t.Fatal("public user-plane composition accepted")
	}
}
