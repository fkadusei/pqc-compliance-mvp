package identityactivation

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/identityproof"
	"github.com/example/pqcscan/internal/identityprovider/localmanaged"
	"github.com/example/pqcscan/internal/webaccess"
)

func TestBootstrapAndActivationContractsAreClosed(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	capability, digest, err := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	if err != nil {
		t.Fatal(err)
	}
	provision := ProvisionRequest{SchemaVersion: SchemaVersion, RequestID: "provision-bootstrap-v1",
		OrganizationID: "org-001", BootstrapID: "bootstrap-v1", ActorID: "installer-console",
		Capability: digest, RequestedAt: now, ExpiresAt: now.Add(20 * time.Minute)}
	if ValidateProvisionRequest(provision) != nil {
		t.Fatal("valid bootstrap provision rejected")
	}
	request := ActivationRequest{SchemaVersion: SchemaVersion, RequestID: "activate-production-v1",
		OrganizationID: provision.OrganizationID, BootstrapID: provision.BootstrapID, ExpectedBootstrapVersion: 1,
		Capability: capability, Proof: validExpectation(), RequestedAt: now.Add(time.Minute)}
	request.Proof.OrganizationID = request.OrganizationID
	if ValidateActivationRequest(request) != nil {
		t.Fatal("valid activation request rejected")
	}
	result := Result{SchemaVersion: SchemaVersion, RequestID: request.RequestID, OrganizationID: request.OrganizationID,
		ProviderConfigVersion: 2, ProofSetID: request.Proof.ProofSetID, GroupID: adminauthority.BuiltInGroupID,
		GroupVersion: 4, PrimaryAccountID: request.Proof.AccountID, PrimaryLifecycleVersion: 2,
		PrimaryRevocationVersion: 2, RecoveryAccountID: request.Proof.RecoveryAccountID,
		RecoveryLifecycleVersion: 2, RecoveryRevocationVersion: 3, BootstrapID: request.BootstrapID,
		BootstrapVersion: 2, ActivatedAt: request.RequestedAt}
	if ValidateResult(result) != nil {
		t.Fatal("valid activation result rejected")
	}
}

func TestPrivateBrowserAuthorityBindsOnlyCapabilityAndTime(t *testing.T) {
	authority := PrivateBrowserAuthority{SchemaVersion: SchemaVersion, RequestID: "activate-browser-v1",
		OrganizationID: "org-001", BootstrapID: "bootstrap-v1", ExpectedBootstrapVersion: 1,
		Proof: validExpectation()}
	capability, _, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	at := time.Date(2026, 8, 31, 15, 4, 5, 0, time.UTC)
	request, err := authority.Bind(capability, at)
	if err != nil || request.OrganizationID != authority.OrganizationID || request.Proof != authority.Proof ||
		request.Capability.Reveal() != capability.Reveal() || !request.RequestedAt.Equal(at) {
		t.Fatalf("request=%+v error=%v", request, err)
	}
	changed := authority
	changed.Proof.OrganizationID = "other-org"
	if _, err := changed.Bind(capability, at); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("substituted authority error=%v", err)
	}
	if _, err := authority.Bind(webaccess.OpaqueValue{}, at); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("missing capability error=%v", err)
	}
	if _, err := authority.Bind(capability, at.In(time.FixedZone("other", 3600))); !errors.Is(err, ErrInvalidContract) {
		t.Fatalf("non-canonical time error=%v", err)
	}
}

func TestBootstrapAndActivationRejectSubstitution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	capability, digest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalActivation)
	provision := ProvisionRequest{SchemaVersion: SchemaVersion, RequestID: "provision-bootstrap-v1",
		OrganizationID: "org-001", BootstrapID: "bootstrap-v1", ActorID: "installer-console",
		Capability: digest, RequestedAt: now, ExpiresAt: now.Add(20 * time.Minute)}
	wrongPurpose := provision
	_, wrongDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeLocalRecovery)
	wrongPurpose.Capability = wrongDigest
	if ValidateProvisionRequest(wrongPurpose) == nil {
		t.Fatal("wrong bootstrap purpose accepted")
	}
	request := ActivationRequest{SchemaVersion: SchemaVersion, RequestID: "activate-production-v1",
		OrganizationID: provision.OrganizationID, BootstrapID: provision.BootstrapID, ExpectedBootstrapVersion: 1,
		Capability: capability, Proof: validExpectation(), RequestedAt: now.Add(time.Minute)}
	request.Proof.OrganizationID = request.OrganizationID
	for name, change := range map[string]func(*ActivationRequest){
		"tenant":    func(value *ActivationRequest) { value.Proof.OrganizationID = "other-org" },
		"bootstrap": func(value *ActivationRequest) { value.BootstrapID = "" },
		"version":   func(value *ActivationRequest) { value.ExpectedBootstrapVersion = 0 },
		"proof":     func(value *ActivationRequest) { value.Proof.ProviderConfigDigest = "sha3-384:bad" },
		"same peer": func(value *ActivationRequest) { value.Proof.RecoveryAccountID = value.Proof.AccountID },
		"non utc": func(value *ActivationRequest) {
			value.RequestedAt = value.RequestedAt.In(time.FixedZone("other", 3600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := request
			change(&candidate)
			if ValidateActivationRequest(candidate) == nil {
				t.Fatal("substituted activation request accepted")
			}
		})
	}
}

func validExpectation() identityproof.ActivationExpectation {
	return identityproof.ActivationExpectation{OrganizationID: "org-001", ProofSetID: "proof-v1",
		ProviderID: localmanaged.AdapterName, ProviderConfigVersion: 2,
		ProviderConfigDigest: "sha3-384:" + strings.Repeat("a", 96), GroupID: adminauthority.BuiltInGroupID,
		GroupVersion: 3, MembershipVersion: 3, AccountID: "employee-104982", Subject: "employee-104982",
		CredentialVersion: 1, LifecycleVersion: 1, RevocationVersion: 1,
		RecoveryAccountID: "employee-205781", RecoverySubject: "employee-205781",
		RecoveryCredentialVersion: 1, RecoveryLifecycleVersion: 1, RecoveryRevocationVersion: 2,
		MFA: identityprofile.MFANone, Assurance: identityprofile.AssuranceBaseline}
}
