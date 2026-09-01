package manageduserruntime

import (
	"database/sql"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/storage/postgres"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestCompositionRegistersOnlyExactProductionUserPlane(t *testing.T) {
	store, _ := postgres.New(&sql.DB{})
	entries := []string{"password password password"}
	digest, _ := localmanaged.CanonicalBlocklistDigest(entries)
	blocklist, _ := localmanaged.NewBlocklistSnapshot(localmanaged.BlocklistDescriptor{SchemaVersion: localmanaged.SchemaVersion,
		ProfileVersion: localmanaged.BlocklistProfileVersion, Adapter: "managed-user-runtime-test", Version: "v1",
		ContentDigest: digest, EntryCount: len(entries)}, entries)
	passwords, _ := localmanaged.NewService(blocklist, 1)
	provider, _ := localmanaged.NewProvider(store, passwords)
	config := validManagedUserRuntimeConfig()
	composition, err := New(config, Dependencies{Store: store, Provider: provider, Passwords: passwords,
		Now: func() time.Time { return time.Now().UTC().Truncate(time.Microsecond) }})
	if err != nil || composition.Handler == nil {
		t.Fatalf("composition=%+v error=%v", composition, err)
	}
	response := httptest.NewRecorder()
	composition.Handler.ServeHTTP(response, httptest.NewRequest(http.MethodPost,
		"https://users.example.test/admin/local-managed/recovery/begin", nil))
	if response.Code != http.StatusNotFound {
		t.Fatalf("administration route registered: %d", response.Code)
	}
	config.Binding.Plane = identityprofile.PlaneAdministration
	config.Binding.Profile.Deployment = identityprofile.DeploymentProductionAdmin
	if _, err := New(config, Dependencies{Store: store, Provider: provider, Passwords: passwords, Now: time.Now}); err == nil {
		t.Fatal("administration binding accepted by public composition")
	}
}

func TestCompositionRejectsInactiveExternalAndIncompleteDependencies(t *testing.T) {
	config := validManagedUserRuntimeConfig()
	if _, err := New(config, Dependencies{}); err == nil {
		t.Fatal("incomplete dependencies accepted")
	}
	config.Binding.Profile.PrimaryIdentity = identityprofile.IdentityOIDC
	if _, err := New(config, Dependencies{}); err == nil {
		t.Fatal("external provider accepted")
	}
	config = validManagedUserRuntimeConfig()
	config.Binding.Profile.Activation = identityprofile.ActivationIdentityProven
	if _, err := New(config, Dependencies{}); err == nil {
		t.Fatal("inactive binding accepted")
	}
}

func validManagedUserRuntimeConfig() Config {
	return Config{OrganizationID: "org-001", PublicOrigin: "https://users.example.test",
		Binding: identityprofile.PlaneBinding{Plane: identityprofile.PlaneUser,
			Profile: identityprofile.Contract{SchemaVersion: identityprofile.SchemaVersion,
				Deployment: identityprofile.DeploymentProductionUser, PrimaryIdentity: identityprofile.IdentityLocalManaged,
				MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline,
				Activation: identityprofile.ActivationProductionActive}}, FormTTL: 5 * time.Minute,
		MaximumPendingForms: 20, MaximumConcurrent: 1,
		SessionPolicy: webaccess.SessionPolicy{IdleTTL: 30 * time.Minute, AbsoluteTTL: 8 * time.Hour}, ReturnRoute: "/app"}
}
