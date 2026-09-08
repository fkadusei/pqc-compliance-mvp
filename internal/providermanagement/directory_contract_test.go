package providermanagement

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/example/pqcscan/internal/identityprofile"
	directoryidentity "github.com/example/pqcscan/internal/identityprovider/directory"
)

func TestLDAPCandidateConfigurationIsStrictAndSecretFree(t *testing.T) {
	configuration := ldapProviderConfiguration()
	if err := ValidateConfiguration(configuration); err != nil {
		t.Fatalf("valid LDAP configuration rejected: %v", err)
	}
	digest, err := ConfigurationDigest(configuration)
	if err != nil || !strings.HasPrefix(digest, "sha3-384:") {
		t.Fatalf("digest=%q error=%v", digest, err)
	}
	copy := configuration.DefensiveCopy()
	copy.Directory.ServerName = "changed.example.test"
	if configuration.Directory.ServerName != "ldap.example.test" {
		t.Fatal("directory configuration was not defensively copied")
	}

	for name, mutate := range map[string]func(*Configuration){
		"active directory unavailable": func(value *Configuration) { value.IdentityProfile = identityprofile.IdentityActiveDirectory },
		"federated field":              func(value *Configuration) { value.AuthorityURL = "https://idp.example.test" },
		"MFA":                          func(value *Configuration) { value.MFA = identityprofile.MFAIdentityProvider },
		"assurance":                    func(value *Configuration) { value.Assurance = identityprofile.AssuranceEnhanced },
		"missing custody":              func(value *Configuration) { value.CredentialReference = "" },
		"mutable group name":           func(value *Configuration) { value.ExternalGroupID = "portfolio-viewers" },
		"wrong transport":              func(value *Configuration) { value.Directory.Transport = directoryidentity.TransportStartTLS },
		"wrong stable ID":              func(value *Configuration) { value.Directory.StableIDKind = directoryidentity.StableObjectGUID },
		"wrong TLS profile":            func(value *Configuration) { value.Directory.TLSProfile = "tenant-selected" },
		"wrong directory schema":       func(value *Configuration) { value.Directory.SchemaVersion = "0.9.0" },
		"missing settings":             func(value *Configuration) { value.Directory = nil },
	} {
		t.Run(name, func(t *testing.T) {
			value := configuration.DefensiveCopy()
			mutate(&value)
			if ValidateConfiguration(value) == nil {
				t.Fatal("unsafe directory configuration accepted")
			}
		})
	}
}

func TestLDAPCreateJSONIsProfileSpecificAndPasswordFree(t *testing.T) {
	request := CreateRequest{SchemaVersion: SchemaVersion, RequestID: "create-directory-json", ProviderID: "corporate-ldap",
		DisplayName: "Corporate LDAP", Plane: identityprofile.PlaneAdministration, Configuration: ldapProviderConfiguration()}
	body, err := json.Marshal(request)
	if err != nil {
		t.Fatal(err)
	}
	encoded := string(body)
	for _, forbidden := range []string{"authority_url", "callback_url", "required_amr", "bind_password", "user_password", "private_key"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("LDAP create JSON contains %q", forbidden)
		}
	}
	parsed, err := ParseCreateRequest(body)
	if err != nil || parsed.Configuration.Directory == nil || parsed.Configuration.Directory.SchemaVersion != directoryidentity.SchemaVersion {
		t.Fatalf("parsed=%+v error=%v body=%s", parsed, err, encoded)
	}
	federated, err := json.Marshal(testCreateRequest().Configuration)
	if err != nil || strings.Contains(string(federated), "directory") {
		t.Fatalf("existing federated JSON changed shape: %s error=%v", federated, err)
	}
}

func ldapProviderConfiguration() Configuration {
	return Configuration{IdentityProfile: identityprofile.IdentityLDAP, MFA: identityprofile.MFANone,
		Assurance: identityprofile.AssuranceBaseline, ExternalGroupID: "550e8400-e29b-41d4-a716-446655440000",
		PublicTrustReference: "trust:corporate-ldap:v1", CredentialReference: "custody:corporate-ldap:v1",
		Directory: &DirectoryConfiguration{SchemaVersion: directoryidentity.SchemaVersion, Endpoint: "ldaps://ldap.example.test:636", Transport: directoryidentity.TransportLDAPS,
			TLSProfile: directoryidentity.TLSProfileVersion, ServerName: "ldap.example.test", BaseDN: "dc=example,dc=test",
			LoginAttribute: "uid", UserObjectClass: "inetOrgPerson", StableIDAttribute: "entryUUID",
			StableIDKind: directoryidentity.StableEntryUUID, GroupStrategy: directoryidentity.GroupsLDAPEntryUUID,
			MaximumGroups: 64, OperationTimeoutSeconds: 5}}
}
