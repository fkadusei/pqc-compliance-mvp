package federatedproof

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

type proofConfigurationReader struct{ configuration Configuration }

func (reader proofConfigurationReader) ResolveFederatedConfiguration(_ context.Context,
	expectation ConfigurationExpectation) (Configuration, error) {
	if !configurationMatches(expectation, reader.configuration) {
		return Configuration{}, ErrConflict
	}
	return reader.configuration.DefensiveCopy(), nil
}

type proofGroupReader struct{ group adminauthority.Group }

func (reader proofGroupReader) ResolveFederatedAdministratorGroup(_ context.Context, organizationID, groupID string,
	version uint64) (adminauthority.Group, error) {
	if reader.group.OrganizationID != organizationID || reader.group.GroupID != groupID || reader.group.Version != version {
		return adminauthority.Group{}, ErrConflict
	}
	return reader.group.DefensiveCopy(), nil
}

type proofAuthenticator struct {
	descriptor webaccess.IdentityProviderDescriptor
	assertions map[string]Assertion
	calls      atomic.Int32
	mu         sync.Mutex
}

type proofRecorderStub struct {
	lookup Result
	found  bool
	record Result
}

func (recorder proofRecorderStub) LookupFederatedProof(context.Context, Authority) (Result, bool, error) {
	return recorder.lookup, recorder.found, nil
}
func (recorder proofRecorderStub) RecordFederatedProof(context.Context, Authority, Set) (Result, error) {
	return recorder.record, nil
}

func (authenticator *proofAuthenticator) Descriptor() webaccess.IdentityProviderDescriptor {
	return authenticator.descriptor
}
func (*proofAuthenticator) ProofClientID() string { return "pqcscan-admin" }
func (authenticator *proofAuthenticator) CompleteProof(_ context.Context, intent webaccess.AuthenticationIntent,
	_ webaccess.AuthenticationCallback, groupClaim string) (Assertion, error) {
	authenticator.calls.Add(1)
	if groupClaim != "groups" {
		return Assertion{}, webaccess.ErrUnauthenticated
	}
	authenticator.mu.Lock()
	defer authenticator.mu.Unlock()
	assertion, found := authenticator.assertions[intent.RequestID]
	if !found {
		return Assertion{}, webaccess.ErrUnauthenticated
	}
	return assertion.DefensiveCopy(), nil
}

func TestFederatedProofRequiresTwoExactGovernedIdentities(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	configuration := proofConfiguration(now)
	authenticator := proofAuthenticatorFor(configuration, now)
	recorder, _ := NewMemoryRecorder(8)
	service, err := NewService(webaccess.ModeEvaluation, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, recorder)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(webaccess.ModeProduction, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, recorder); err == nil {
		t.Fatal("production mode accepted disposable OIDC authenticator")
	}
	request := proofRequest(t, configuration, now)
	result, err := service.Prove(t.Context(), request)
	if err != nil || result.Replayed || result.Set.PrimarySubject != "oidc-primary-001" ||
		result.Set.RecoverySubject != "oidc-recovery-002" || result.Set.Strength != webaccess.StrengthAAL2 ||
		result.Set.MFA != identityprofile.MFAIdentityProvider || len(result.Set.Receipts) != 5 {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	if replay, err := service.Prove(t.Context(), request); err != nil || !replay.Replayed ||
		authenticator.calls.Load() != 2 {
		t.Fatalf("replay=%+v calls=%d error=%v", replay, authenticator.calls.Load(), err)
	}
	changed := request
	changed.ExpectedGroupVersion++
	if _, err := service.Prove(t.Context(), changed); !errors.Is(err, ErrConflict) {
		t.Fatalf("changed replay error=%v", err)
	}
	body, _ := json.Marshal(request)
	for _, canary := range []string{request.Primary.Callback.Payload.Reveal(), request.Primary.Intent.State.Reveal(),
		request.Recovery.Callback.Payload.Reveal(), request.Recovery.Intent.Nonce.Reveal()} {
		if strings.Contains(string(body), canary) {
			t.Fatal("federated proof request serialized browser/provider secret")
		}
	}
}

func TestFederatedProofRejectsProviderGroupAssuranceAndIdentitySubstitution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	base := proofConfiguration(now)
	for name, mutate := range map[string]func(*Configuration, *proofAuthenticator, *adminauthority.Group){
		"production adapter in evaluation": func(configuration *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			configuration.AdapterClass, authenticator.descriptor.Class = webaccess.ClassProduction, webaccess.ClassProduction
		},
		"issuer": func(_ *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			authenticator.descriptor.Issuer = "https://substituted.example"
		},
		"provider": func(_ *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			authenticator.descriptor.Name = "substituted-provider"
		},
		"client": func(configuration *Configuration, _ *proofAuthenticator, _ *adminauthority.Group) {
			configuration.ClientID = "substituted-client"
		},
		"local group": func(_ *Configuration, _ *proofAuthenticator, group *adminauthority.Group) {
			group.Source = adminauthority.Source{Kind: adminauthority.SourceLocalMembership,
				ProviderID: adminauthority.LocalProviderID}
			group.MembershipVersion = 1
		},
		"group identifier": func(_ *Configuration, _ *proofAuthenticator, group *adminauthority.Group) {
			group.Source.ExternalGroupID = "other-admin-group"
		},
		"acr": func(_ *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			value := authenticator.assertions["primary-login"]
			value.ACR = "urn:example:baseline"
			authenticator.assertions["primary-login"] = value
		},
		"amr": func(_ *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			value := authenticator.assertions["primary-login"]
			value.AMR = []string{"pwd"}
			authenticator.assertions["primary-login"] = value
		},
		"group absent": func(_ *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			value := authenticator.assertions["primary-login"]
			value.Groups = []string{"other-group"}
			authenticator.assertions["primary-login"] = value
		},
		"stale authentication": func(configuration *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			value := authenticator.assertions["primary-login"]
			value.AuthenticatedAt = now.Add(-configuration.MaximumAuthAge - time.Microsecond)
			authenticator.assertions["primary-login"] = value
		},
		"same subject": func(_ *Configuration, authenticator *proofAuthenticator, _ *adminauthority.Group) {
			value := authenticator.assertions["recovery-login"]
			value.Subject = authenticator.assertions["primary-login"].Subject
			authenticator.assertions["recovery-login"] = value
		},
	} {
		t.Run(name, func(t *testing.T) {
			configuration := base.DefensiveCopy()
			authenticator := proofAuthenticatorFor(configuration, now)
			group := proofGroup(configuration, now)
			mutate(&configuration, authenticator, &group)
			recorder, _ := NewMemoryRecorder(8)
			service, err := NewService(webaccess.ModeEvaluation, authenticator,
				proofConfigurationReader{configuration}, proofGroupReader{group}, recorder)
			if err != nil {
				return
			}
			if _, err := service.Prove(t.Context(), proofRequest(t, configuration, now)); err == nil {
				t.Fatal("substituted federated proof accepted")
			}
		})
	}
}

func TestFederatedProofSupportsBrokeredSAMLContractWithoutDirectSAMLParser(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	configuration := proofConfiguration(now)
	configuration.IdentityProfile = identityprofile.IdentitySAMLBrokered
	authenticator := proofAuthenticatorFor(configuration, now)
	authenticator.descriptor.Protocol = webaccess.ProtocolSAMLBrokered
	for key, assertion := range authenticator.assertions {
		assertion.IdentityProfile = identityprofile.IdentitySAMLBrokered
		authenticator.assertions[key] = assertion
	}
	recorder, _ := NewMemoryRecorder(8)
	service, err := NewService(webaccess.ModeEvaluation, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, recorder)
	if err != nil {
		t.Fatal(err)
	}
	request := proofRequest(t, configuration, now)
	if result, err := service.Prove(t.Context(), request); err != nil ||
		result.Set.IdentityProfile != identityprofile.IdentitySAMLBrokered {
		t.Fatalf("result=%+v error=%v", result, err)
	}
}

func TestFederatedProofConcurrentExactRequestHasOneFirstAndOneReplay(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	configuration := proofConfiguration(now)
	authenticator := proofAuthenticatorFor(configuration, now)
	recorder, _ := NewMemoryRecorder(8)
	service, _ := NewService(webaccess.ModeEvaluation, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, recorder)
	request := proofRequest(t, configuration, now)
	type outcome struct {
		result Result
		err    error
	}
	outcomes := make(chan outcome, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			result, err := service.Prove(t.Context(), request)
			outcomes <- outcome{result: result, err: err}
		}()
	}
	wait.Wait()
	close(outcomes)
	first, replay := 0, 0
	for outcome := range outcomes {
		if outcome.err != nil {
			t.Fatal(outcome.err)
		}
		if outcome.result.Replayed {
			replay++
		} else {
			first++
		}
	}
	if first != 1 || replay != 1 {
		t.Fatalf("concurrent proof first=%d replay=%d", first, replay)
	}
}

func TestFederatedProofContractsRejectAmbiguousOrOversizedClaims(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	configuration := proofConfiguration(now)
	if ValidateConfiguration(configuration) != nil {
		t.Fatal("valid configuration rejected")
	}
	assertion := proofAuthenticatorFor(configuration, now).assertions["primary-login"]
	for name, mutate := range map[string]func(*Assertion){
		"duplicate group": func(value *Assertion) {
			value.Groups = []string{configuration.ExternalGroupID, configuration.ExternalGroupID}
		},
		"duplicate amr":   func(value *Assertion) { value.AMR = []string{"mfa", "mfa"} },
		"oversized group": func(value *Assertion) { value.Groups = []string{strings.Repeat("g", 513)} },
		"unsorted groups": func(value *Assertion) { value.Groups = []string{"z-group", "a-group"} },
		"non utc authentication": func(value *Assertion) {
			value.AuthenticatedAt = now.In(time.FixedZone("offset", 3600))
		},
	} {
		t.Run(name, func(t *testing.T) {
			candidate := assertion.DefensiveCopy()
			mutate(&candidate)
			if ValidateAssertion(candidate) == nil {
				t.Fatal("ambiguous federated assertion accepted")
			}
		})
	}
	configuration.GroupClaim = "groups.nested"
	if ValidateConfiguration(configuration) == nil || ValidateGroupClaimName(configuration.GroupClaim) == nil {
		t.Fatal("ambiguous nested group claim accepted")
	}
	configuration = proofConfiguration(now)
	configuration.RequiredAMR = []string{"pwd"}
	if ValidateConfiguration(configuration) == nil {
		t.Fatal("enhanced assurance accepted without normalized mfa method")
	}
	configuration = proofConfiguration(now)
	configuration.MFA, configuration.Assurance = identityprofile.MFAIdentityProviderPhishingResistant, identityprofile.AssuranceHigh
	configuration.RequiredAMR = []string{"hwk", "mfa"}
	if ValidateConfiguration(configuration) != nil {
		t.Fatal("normalized phishing-resistant assurance rejected")
	}
	configuration.RequiredAMR = []string{"mfa"}
	if ValidateConfiguration(configuration) == nil {
		t.Fatal("high assurance accepted without normalized hardware-key method")
	}
}

func TestFederatedProofRejectsRecorderAuthoritySubstitution(t *testing.T) {
	now := time.Now().UTC().Truncate(time.Microsecond)
	configuration := proofConfiguration(now)
	authenticator := proofAuthenticatorFor(configuration, now)
	request := proofRequest(t, configuration, now)
	baseRecorder, _ := NewMemoryRecorder(8)
	baseService, _ := NewService(webaccess.ModeEvaluation, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, baseRecorder)
	valid, err := baseService.Prove(t.Context(), request)
	if err != nil {
		t.Fatal(err)
	}
	substituted := valid.Set.DefensiveCopy()
	substituted.ProviderID = "substituted-provider"
	lookupService, _ := NewService(webaccess.ModeEvaluation, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, proofRecorderStub{
			lookup: Result{Set: substituted, Replayed: true}, found: true})
	if _, err := lookupService.Prove(t.Context(), request); !errors.Is(err, ErrConflict) {
		t.Fatalf("substituted lookup error=%v", err)
	}
	recordService, _ := NewService(webaccess.ModeEvaluation, authenticator, proofConfigurationReader{configuration},
		proofGroupReader{proofGroup(configuration, now)}, proofRecorderStub{record: Result{Set: substituted}})
	if _, err := recordService.Prove(t.Context(), request); !errors.Is(err, ErrConflict) {
		t.Fatalf("substituted record error=%v", err)
	}
}

func proofConfiguration(now time.Time) Configuration {
	return Configuration{SchemaVersion: SchemaVersion, OrganizationID: "org-001",
		IdentityProfile: identityprofile.IdentityOIDC, ProviderID: "enterprise-oidc",
		AdapterClass: webaccess.ClassEvaluation, ProviderConfigVersion: 1,
		ProviderConfigDigest: "sha3-384:" + strings.Repeat("a", 96), Issuer: "https://id.example.test/tenant",
		ClientID: "pqcscan-admin", GroupClaim: "groups", ExternalGroupID: "immutable-admin-group-001",
		RequiredACR: "urn:example:mfa", RequiredAMR: []string{"mfa", "pwd"},
		MFA: identityprofile.MFAIdentityProvider, Assurance: identityprofile.AssuranceEnhanced,
		MaximumAuthAge: 5 * time.Minute, CreatedAt: now.Add(-time.Minute)}
}

func proofGroup(configuration Configuration, now time.Time) adminauthority.Group {
	return adminauthority.Group{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: configuration.OrganizationID,
		GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		Source: adminauthority.Source{Kind: adminauthority.SourceExternalProviderGroup,
			ProviderID: configuration.ProviderID, ExternalGroupID: configuration.ExternalGroupID},
		Role: webaccess.RoleOrganizationAdministrator, State: adminauthority.GroupStaged, Version: 1,
		CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
}

func proofAuthenticatorFor(configuration Configuration, now time.Time) *proofAuthenticator {
	descriptor := webaccess.IdentityProviderDescriptor{Name: configuration.ProviderID, Class: configuration.AdapterClass,
		Protocol: webaccess.ProtocolOIDC, Issuer: configuration.Issuer, AuthorizationOrigin: "https://id.example.test"}
	assertion := func(subject string) Assertion {
		return Assertion{SchemaVersion: SchemaVersion, ProviderID: configuration.ProviderID,
			IdentityProfile: configuration.IdentityProfile, Issuer: configuration.Issuer, Subject: subject,
			Groups: []string{configuration.ExternalGroupID}, ACR: configuration.RequiredACR,
			AMR: append([]string(nil), configuration.RequiredAMR...), AuthenticatedAt: now.Add(-time.Minute),
			Strength: expectedStrength(configuration.Assurance)}
	}
	return &proofAuthenticator{descriptor: descriptor, assertions: map[string]Assertion{
		"primary-login": assertion("oidc-primary-001"), "recovery-login": assertion("oidc-recovery-002")}}
}

func proofRequest(t *testing.T, configuration Configuration, now time.Time) Request {
	t.Helper()
	return Request{SchemaVersion: SchemaVersion, RequestID: "federated-proof-request", ProofSetID: "federated-proof-set",
		OrganizationID: configuration.OrganizationID, IdentityProfile: configuration.IdentityProfile,
		ProviderID: configuration.ProviderID, ProviderConfigVersion: configuration.ProviderConfigVersion,
		ProviderConfigDigest: configuration.ProviderConfigDigest, GroupID: adminauthority.BuiltInGroupID,
		ExpectedGroupVersion: 1, Primary: proofCeremony(t, configuration.ProviderID, "primary-login", now),
		Recovery:    proofCeremony(t, configuration.ProviderID, "recovery-login", now),
		RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}

func proofCeremony(t *testing.T, providerID, requestID string, now time.Time) Ceremony {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, binding, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	intent := webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: providerID,
		RequestID: requestID, CallbackID: "federated-proof-callback", ReturnRouteID: "setup",
		State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: binding,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now.Add(-time.Minute), ExpiresAt: now.Add(time.Minute)}
	code, _ := webaccess.NewCallbackPayload("code-" + requestID)
	callback := webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: requestID,
		Kind: webaccess.CallbackOIDCCode, Payload: code, State: state, ReceivedAt: now}
	return Ceremony{Intent: intent, Callback: callback}
}
