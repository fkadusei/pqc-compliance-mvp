package samlbroker

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"errors"
	"math/big"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/beevik/etree"
	"github.com/crewjam/saml"
	"github.com/example/pqcscan/internal/adminauthority"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/russellhaering/goxmldsig"
)

const (
	testIDPEntity = "https://idp.example.test/metadata"
	testSPEntity  = "https://broker.example.test/metadata"
	testACS       = "https://broker.example.test/saml/acs"
	testIssuer    = "https://broker.example.test"
	testClientID  = "pqcscan-saml-broker-client"
	testGroup     = "pqcscan-admins-stable-id"
	testACR       = "urn:pqcscan:test:aal2"
)

type fixture struct {
	broker *Broker
	config Config
	now    time.Time
	key    *rsa.PrivateKey
	cert   *x509.Certificate
}

type samlOptions struct {
	subject       string
	responseID    string
	assertionID   string
	responseTo    string
	issuer        string
	audience      string
	recipient     string
	groups        []string
	amr           []string
	acr           string
	unknownCanary string
	unsigned      bool
	sha1          bool
	stale         bool
}

func TestBrokerProjectsValidatedSAMLThroughOneUseOIDCCode(t *testing.T) {
	fx := newFixture(t, 8)
	intent := testIntent(t, fx.config.Name, "saml-primary-request", fx.now)
	encoded := signedResponse(t, fx, intent, samlOptions{subject: "immutable-primary-001", groups: []string{testGroup},
		amr: []string{"mfa", "pwd"}, acr: testACR, unknownCanary: "SECRET-SAML-CANARY-MUST-NOT-SURVIVE"})
	encoded = withXMLDeclaration(t, encoded)
	code, err := fx.broker.AcceptResponse(t.Context(), intent, samlCallback(t, intent, encoded, fx.now))
	if err != nil {
		t.Fatal(err)
	}
	changedIntent := intent
	changedIntent.ReturnRouteID = "different-route"
	if _, err := fx.broker.CompleteProof(t.Context(), changedIntent, codeCallback(t, changedIntent, code, fx.now), "groups"); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("changed broker-code authority error=%v", err)
	}
	assertion, err := fx.broker.CompleteProof(t.Context(), intent, codeCallback(t, intent, code, fx.now), "groups")
	if err != nil {
		t.Fatal(err)
	}
	if assertion.IdentityProfile != identityprofile.IdentitySAMLBrokered || assertion.Issuer != testIssuer ||
		assertion.Subject != "immutable-primary-001" || !equalStrings(assertion.Groups, []string{testGroup}) ||
		!equalStrings(assertion.AMR, []string{"mfa", "pwd"}) || assertion.ACR != testACR ||
		assertion.Strength != webaccess.StrengthAAL2 {
		t.Fatalf("unexpected projection: %+v", assertion)
	}
	body, _ := json.Marshal(assertion)
	for _, forbidden := range []string{"SECRET-SAML-CANARY", "SAMLResponse", "SignatureValue", code.Reveal()} {
		if strings.Contains(string(body), forbidden) {
			t.Fatalf("projection leaked %q", forbidden)
		}
	}
	if _, err := fx.broker.CompleteProof(t.Context(), intent, codeCallback(t, intent, code, fx.now), "groups"); !errors.Is(err, webaccess.ErrUnauthenticated) {
		t.Fatalf("broker code replay error=%v", err)
	}
}

func TestBrokerIsEvaluationOnlyAndConfigurationFailsClosed(t *testing.T) {
	fx := newFixture(t, 8)
	configuration := federatedConfiguration(t, fx)
	recorder, _ := federatedproof.NewMemoryRecorder(8)
	if _, err := federatedproof.NewService(webaccess.ModeProduction, fx.broker,
		configurationReader{configuration}, groupReader{federatedGroup(configuration, fx.now)}, recorder); err == nil {
		t.Fatal("evaluation SAML broker selected for production")
	}
	tests := map[string]func(*testing.T, *Config){
		"missing certificate": func(_ *testing.T, config *Config) { config.IDPCertificate = nil },
		"expired certificate": func(t *testing.T, config *Config) {
			config.IDPCertificate = makeCertificate(t, fx.key, fx.now, x509.KeyUsageDigitalSignature, fx.now.Add(-time.Second))
		},
		"wrong key usage": func(t *testing.T, config *Config) {
			config.IDPCertificate = makeCertificate(t, fx.key, fx.now, x509.KeyUsageKeyEncipherment, fx.now.Add(time.Hour))
		},
		"plaintext ACS":         func(_ *testing.T, config *Config) { config.ACSURL = "http://broker.example.test/acs" },
		"same attributes":       func(_ *testing.T, config *Config) { config.AMRAttribute = config.GroupAttribute },
		"unbounded response":    func(_ *testing.T, config *Config) { config.MaximumResponseBytes = 2 << 20 },
		"unbounded concurrency": func(_ *testing.T, config *Config) { config.MaximumConcurrency = 33 },
		"unbounded outstanding": func(_ *testing.T, config *Config) { config.MaximumOutstanding = 4097 },
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			candidate := fx.config
			certificateCopy := *fx.cert
			candidate.IDPCertificate = &certificateCopy
			mutate(t, &candidate)
			if _, err := New(candidate, func() time.Time { return fx.now }); err == nil {
				t.Fatal("unsafe configuration accepted")
			}
		})
	}
}

func TestBrokerComposesTheExistingFiveFactFederatedProof(t *testing.T) {
	fx := newFixture(t, 8)
	configuration := federatedConfiguration(t, fx)
	primaryIntent := testIntent(t, fx.config.Name, "saml-primary-request", fx.now)
	recoveryIntent := testIntent(t, fx.config.Name, "saml-recovery-request", fx.now)
	primaryCode := acceptSubject(t, fx, primaryIntent, "immutable-primary-001", []string{"mfa", "pwd"})
	recoveryCode := acceptSubject(t, fx, recoveryIntent, "immutable-recovery-002", []string{"mfa", "pwd"})
	recorder, _ := federatedproof.NewMemoryRecorder(8)
	service, err := federatedproof.NewService(webaccess.ModeEvaluation, fx.broker,
		configurationReader{configuration}, groupReader{federatedGroup(configuration, fx.now)}, recorder)
	if err != nil {
		t.Fatal(err)
	}
	request := federatedproof.Request{SchemaVersion: federatedproof.SchemaVersion,
		RequestID: "saml-federated-request", ProofSetID: "saml-federated-set",
		OrganizationID: configuration.OrganizationID, IdentityProfile: identityprofile.IdentitySAMLBrokered,
		ProviderID: configuration.ProviderID, ProviderConfigVersion: configuration.ProviderConfigVersion,
		ProviderConfigDigest: configuration.ProviderConfigDigest, GroupID: adminauthority.BuiltInGroupID,
		ExpectedGroupVersion: 1,
		Primary:              federatedproof.Ceremony{Intent: primaryIntent, Callback: codeCallback(t, primaryIntent, primaryCode, fx.now)},
		Recovery:             federatedproof.Ceremony{Intent: recoveryIntent, Callback: codeCallback(t, recoveryIntent, recoveryCode, fx.now)},
		RequestedAt:          fx.now, ExpiresAt: fx.now.Add(5 * time.Minute)}
	result, err := service.Prove(t.Context(), request)
	if err != nil || federatedproof.ValidateSet(result.Set) != nil || result.Set.PrimarySubject == result.Set.RecoverySubject ||
		len(result.Set.Receipts) != 5 || result.Set.IdentityProfile != identityprofile.IdentitySAMLBrokered {
		t.Fatalf("result=%+v error=%v", result, err)
	}
	replayed, err := service.Prove(t.Context(), request)
	if err != nil || !replayed.Replayed {
		t.Fatalf("replay result=%+v error=%v", replayed, err)
	}
}

func TestBrokerRejectsAssertionAndAuthoritySubstitution(t *testing.T) {
	tests := map[string]func(*fixture, webaccess.AuthenticationIntent, *samlOptions){
		"unsigned": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) { options.unsigned = true },
		"sha1":     func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) { options.sha1 = true },
		"wrong issuer": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) {
			options.issuer = "https://other-idp.example.test"
		},
		"wrong audience": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) {
			options.audience = "https://other-sp.example.test"
		},
		"wrong recipient": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) {
			options.recipient = "https://other-broker.example.test/acs"
		},
		"wrong response correlation": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) {
			options.responseTo = "different-request"
		},
		"stale": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) { options.stale = true },
		"duplicate group": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) {
			options.groups = []string{testGroup, testGroup}
		},
		"duplicate amr": func(_ *fixture, _ webaccess.AuthenticationIntent, options *samlOptions) {
			options.amr = []string{"mfa", "mfa"}
		},
	}
	for name, mutate := range tests {
		t.Run(name, func(t *testing.T) {
			fx := newFixture(t, 8)
			intent := testIntent(t, fx.config.Name, "saml-denial-request", fx.now)
			options := samlOptions{subject: "immutable-primary-001", groups: []string{testGroup}, amr: []string{"mfa", "pwd"}, acr: testACR}
			mutate(&fx, intent, &options)
			encoded := signedResponse(t, fx, intent, options)
			if _, err := fx.broker.AcceptResponse(t.Context(), intent, samlCallback(t, intent, encoded, fx.now)); err == nil {
				t.Fatal("substituted assertion accepted")
			}
		})
	}
}

func TestBrokerRejectsMalformedDuplicateAndOversizedXML(t *testing.T) {
	fx := newFixture(t, 8)
	intent := testIntent(t, fx.config.Name, "saml-xml-request", fx.now)
	valid := signedResponse(t, fx, intent, samlOptions{subject: "immutable-primary-001", groups: []string{testGroup},
		amr: []string{"mfa", "pwd"}, acr: testACR})
	raw, _ := base64.StdEncoding.DecodeString(valid)
	assertionStart := strings.Index(string(raw), "<saml:Assertion")
	assertionEnd := strings.Index(string(raw), "</saml:Assertion>") + len("</saml:Assertion>")
	duplicate := append([]byte(nil), raw...)
	if assertionStart > 0 && assertionEnd > assertionStart {
		duplicate = append(duplicate[:assertionEnd], append(raw[assertionStart:assertionEnd], duplicate[assertionEnd:]...)...)
	}
	tampered := []byte(strings.Replace(string(raw), "immutable-primary-001", "immutable-primary-999", 1))
	duplicateID := []byte(strings.Replace(string(raw), "assertion-"+intent.RequestID, "response-"+intent.RequestID, 1))
	inputs := []string{
		base64.StdEncoding.EncodeToString([]byte("<!DOCTYPE x [<!ENTITY y SYSTEM 'file:///etc/passwd'>]><x>&y;</x>")),
		base64.StdEncoding.EncodeToString([]byte("<?xml version='1.0'?><!--ambiguous--><x/>")),
		base64.StdEncoding.EncodeToString(duplicate),
		base64.StdEncoding.EncodeToString(duplicateID),
		base64.StdEncoding.EncodeToString(tampered),
		base64.StdEncoding.EncodeToString(make([]byte, fx.config.MaximumResponseBytes+1)),
		valid + "=",
	}
	for index, encoded := range inputs {
		if _, err := fx.broker.AcceptResponse(t.Context(), intent, samlCallback(t, intent, encoded, fx.now)); err == nil {
			t.Fatalf("malformed input %d accepted", index)
		}
	}
}

func TestBrokerReplayCapacityCancellationAndConcurrentIntake(t *testing.T) {
	fx := newFixture(t, 1)
	intent := testIntent(t, fx.config.Name, "saml-first-request", fx.now)
	encoded := signedResponse(t, fx, intent, samlOptions{subject: "immutable-primary-001", groups: []string{testGroup},
		amr: []string{"mfa", "pwd"}, acr: testACR})
	callback := samlCallback(t, intent, encoded, fx.now)
	type outcome struct {
		code webaccess.OpaqueValue
		err  error
	}
	outcomes := make(chan outcome, 2)
	var wait sync.WaitGroup
	for range 2 {
		wait.Add(1)
		go func() {
			defer wait.Done()
			code, err := fx.broker.AcceptResponse(t.Context(), intent, callback)
			outcomes <- outcome{code: code, err: err}
		}()
	}
	wait.Wait()
	close(outcomes)
	successes, conflicts := 0, 0
	for result := range outcomes {
		switch {
		case result.err == nil:
			successes++
		case errors.Is(result.err, ErrConflict):
			conflicts++
		default:
			t.Fatalf("unexpected concurrent error %v", result.err)
		}
	}
	if successes != 1 || conflicts != 1 {
		t.Fatalf("success=%d conflict=%d", successes, conflicts)
	}
	secondIntent := testIntent(t, fx.config.Name, "saml-second-request", fx.now)
	second := signedResponse(t, fx, secondIntent, samlOptions{subject: "immutable-secondary-002", groups: []string{testGroup},
		amr: []string{"mfa", "pwd"}, acr: testACR})
	if _, err := fx.broker.AcceptResponse(t.Context(), secondIntent, samlCallback(t, secondIntent, second, fx.now)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("capacity error=%v", err)
	}
	cancelled, cancel := context.WithCancel(t.Context())
	cancel()
	if _, err := fx.broker.AcceptResponse(cancelled, secondIntent, samlCallback(t, secondIntent, second, fx.now)); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("cancellation error=%v", err)
	}
}

func TestBrokeredSAMLGroupAndAssuranceSubstitutionCannotProduceProof(t *testing.T) {
	for name, testCase := range map[string]struct {
		groups []string
		amr    []string
	}{
		"wrong group": {groups: []string{"other-group"}, amr: []string{"mfa", "pwd"}},
		"missing mfa": {groups: []string{testGroup}, amr: []string{"pwd"}},
	} {
		t.Run(name, func(t *testing.T) {
			fx := newFixture(t, 8)
			configuration := federatedConfiguration(t, fx)
			primaryIntent := testIntent(t, fx.config.Name, "saml-primary-request", fx.now)
			recoveryIntent := testIntent(t, fx.config.Name, "saml-recovery-request", fx.now)
			encoded := signedResponse(t, fx, primaryIntent, samlOptions{subject: "immutable-primary-001",
				groups: testCase.groups, amr: testCase.amr, acr: testACR})
			primaryCode, err := fx.broker.AcceptResponse(t.Context(), primaryIntent, samlCallback(t, primaryIntent, encoded, fx.now))
			if err != nil {
				t.Fatal(err)
			}
			recoveryCode := acceptSubject(t, fx, recoveryIntent, "immutable-recovery-002", []string{"mfa", "pwd"})
			recorder, _ := federatedproof.NewMemoryRecorder(8)
			service, _ := federatedproof.NewService(webaccess.ModeEvaluation, fx.broker,
				configurationReader{configuration}, groupReader{federatedGroup(configuration, fx.now)}, recorder)
			request := proofRequest(configuration, primaryIntent, recoveryIntent, primaryCode, recoveryCode, fx.now)
			if _, err := service.Prove(t.Context(), request); !errors.Is(err, webaccess.ErrUnauthenticated) {
				t.Fatalf("substitution error=%v", err)
			}
		})
	}
}

func newFixture(t *testing.T, outstanding int) fixture {
	t.Helper()
	now := time.Now().UTC().Truncate(time.Microsecond)
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	certificate := makeCertificate(t, key, now, x509.KeyUsageDigitalSignature, now.Add(time.Hour))
	config := Config{Name: AdapterName, BrokerIssuer: testIssuer, ClientID: testClientID,
		IDPEntityID: testIDPEntity, SPEntityID: testSPEntity, ACSURL: testACS,
		GroupAttribute: "groups", AMRAttribute: "amr", IDPCertificate: certificate,
		Strength: webaccess.StrengthAAL2, MaximumAssertionAge: 5 * time.Minute,
		MaximumResponseBytes: 256 << 10, MaximumOutstanding: outstanding, MaximumConcurrency: 4}
	broker, err := New(config, func() time.Time { return now })
	if err != nil {
		t.Fatal(err)
	}
	return fixture{broker: broker, config: config, now: now, key: key, cert: certificate}
}

func makeCertificate(t *testing.T, key *rsa.PrivateKey, now time.Time, usage x509.KeyUsage, notAfter time.Time) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{SerialNumber: big.NewInt(now.UnixNano()), Subject: pkix.Name{CommonName: "Disposable SAML IdP"},
		NotBefore: now.Add(-time.Hour), NotAfter: notAfter, KeyUsage: usage, BasicConstraintsValid: true}
	raw, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certificate, err := x509.ParseCertificate(raw)
	if err != nil {
		t.Fatal(err)
	}
	return certificate
}

func testIntent(t *testing.T, providerID, requestID string, now time.Time) webaccess.AuthenticationIntent {
	t.Helper()
	state, stateDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOAuthState)
	nonce, nonceDigest, _ := webaccess.IssueCorrelation(webaccess.PurposeOIDCNonce)
	_, binding, _ := webaccess.IssueCorrelation(webaccess.PurposeLoginBinding)
	verifier, challenge, _ := webaccess.IssuePKCE()
	return webaccess.AuthenticationIntent{SchemaVersion: webaccess.SchemaVersion, ProviderID: providerID,
		RequestID: requestID, CallbackID: "saml-broker-callback", ReturnRouteID: "setup",
		State: state, StateDigest: stateDigest, Nonce: nonce, NonceDigest: nonceDigest, LoginBinding: binding,
		CodeVerifier: verifier, CodeChallenge: challenge, RequestedAt: now.Add(-time.Minute), ExpiresAt: now.Add(5 * time.Minute)}
}

func samlCallback(t *testing.T, intent webaccess.AuthenticationIntent, encoded string, now time.Time) webaccess.AuthenticationCallback {
	t.Helper()
	payload, err := webaccess.NewCallbackPayload(encoded)
	if err != nil {
		t.Fatal(err)
	}
	return webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: intent.RequestID,
		Kind: webaccess.CallbackSAMLResponse, Payload: payload, State: intent.State, ReceivedAt: now}
}

func codeCallback(t *testing.T, intent webaccess.AuthenticationIntent, code webaccess.OpaqueValue, now time.Time) webaccess.AuthenticationCallback {
	t.Helper()
	payload, err := webaccess.NewCallbackPayload(code.Reveal())
	if err != nil {
		t.Fatal(err)
	}
	return webaccess.AuthenticationCallback{SchemaVersion: webaccess.SchemaVersion, RequestID: intent.RequestID,
		Kind: webaccess.CallbackOIDCCode, Payload: payload, State: intent.State, ReceivedAt: now}
}

func signedResponse(t *testing.T, fx fixture, intent webaccess.AuthenticationIntent, options samlOptions) string {
	t.Helper()
	if options.responseID == "" {
		options.responseID = "response-" + intent.RequestID
	}
	if options.assertionID == "" {
		options.assertionID = "assertion-" + intent.RequestID
	}
	if options.responseTo == "" {
		options.responseTo = intent.RequestID
	}
	if options.issuer == "" {
		options.issuer = testIDPEntity
	}
	if options.audience == "" {
		options.audience = testSPEntity
	}
	if options.recipient == "" {
		options.recipient = testACS
	}
	if options.acr == "" {
		options.acr = testACR
	}
	issuedAt, authnAt := fx.now.Add(-30*time.Second), fx.now.Add(-time.Minute)
	if options.stale {
		issuedAt, authnAt = fx.now.Add(-10*time.Minute), fx.now.Add(-10*time.Minute)
	}
	expiry := fx.now.Add(2 * time.Minute)
	attributes := []saml.Attribute{
		{Name: "groups", NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic", Values: attributeValues(options.groups)},
		{Name: "amr", NameFormat: "urn:oasis:names:tc:SAML:2.0:attrname-format:basic", Values: attributeValues(options.amr)},
	}
	if options.unknownCanary != "" {
		attributes = append(attributes, saml.Attribute{Name: "unrelated", Values: attributeValues([]string{options.unknownCanary})})
	}
	assertion := &saml.Assertion{ID: options.assertionID, IssueInstant: issuedAt, Version: "2.0",
		Issuer: saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: options.issuer},
		Subject: &saml.Subject{NameID: &saml.NameID{Format: PersistentNameID, NameQualifier: options.issuer,
			SPNameQualifier: testSPEntity, Value: options.subject}, SubjectConfirmations: []saml.SubjectConfirmation{{Method: BearerConfirmation,
			SubjectConfirmationData: &saml.SubjectConfirmationData{Recipient: options.recipient, InResponseTo: options.responseTo,
				NotOnOrAfter: expiry}}}},
		Conditions: &saml.Conditions{NotBefore: issuedAt, NotOnOrAfter: expiry,
			AudienceRestrictions: []saml.AudienceRestriction{{Audience: saml.Audience{Value: options.audience}}}},
		AuthnStatements: []saml.AuthnStatement{{AuthnInstant: authnAt, SessionIndex: "session-" + intent.RequestID,
			AuthnContext: saml.AuthnContext{AuthnContextClassRef: &saml.AuthnContextClassRef{Value: options.acr}}}},
		AttributeStatements: []saml.AttributeStatement{{Attributes: attributes}}}
	response := &saml.Response{ID: options.responseID, InResponseTo: options.responseTo, Version: "2.0",
		IssueInstant: issuedAt, Destination: options.recipient,
		Issuer: &saml.Issuer{Format: "urn:oasis:names:tc:SAML:2.0:nameid-format:entity", Value: options.issuer},
		Status: saml.Status{StatusCode: saml.StatusCode{Value: saml.StatusSuccess}}, Assertion: assertion}
	if !options.unsigned {
		method := dsig.RSASHA256SignatureMethod
		if options.sha1 {
			method = dsig.RSASHA1SignatureMethod
		}
		assertion.Signature = signElement(t, assertion.Element(), fx.key, fx.cert, method)
		response.Signature = signElement(t, response.Element(), fx.key, fx.cert, method)
	}
	document := etree.NewDocument()
	document.SetRoot(response.Element())
	bytes, err := document.WriteToBytes()
	if err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(bytes)
}

func withXMLDeclaration(t *testing.T, encoded string) string {
	t.Helper()
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		t.Fatal(err)
	}
	raw = append([]byte(`<?xml version="1.0" encoding="UTF-8"?>`), raw...)
	return base64.StdEncoding.EncodeToString(raw)
}

func signElement(t *testing.T, element *etree.Element, key *rsa.PrivateKey, certificate *x509.Certificate, method string) *etree.Element {
	t.Helper()
	context, err := dsig.NewSigningContext(key, [][]byte{certificate.Raw})
	if err != nil {
		t.Fatal(err)
	}
	context.Canonicalizer = dsig.MakeC14N10ExclusiveCanonicalizerWithPrefixList("")
	if err := context.SetSignatureMethod(method); err != nil {
		t.Fatal(err)
	}
	signed, err := context.SignEnveloped(element)
	if err != nil {
		t.Fatal(err)
	}
	children := signed.ChildElements()
	return children[len(children)-1]
}

func attributeValues(values []string) []saml.AttributeValue {
	result := make([]saml.AttributeValue, 0, len(values))
	for _, value := range values {
		result = append(result, saml.AttributeValue{Type: "xs:string", Value: value})
	}
	return result
}

func acceptSubject(t *testing.T, fx fixture, intent webaccess.AuthenticationIntent, subject string, amr []string) webaccess.OpaqueValue {
	t.Helper()
	encoded := signedResponse(t, fx, intent, samlOptions{subject: subject, groups: []string{testGroup}, amr: amr, acr: testACR})
	code, err := fx.broker.AcceptResponse(t.Context(), intent, samlCallback(t, intent, encoded, fx.now))
	if err != nil {
		t.Fatal(err)
	}
	return code
}

func federatedConfiguration(t *testing.T, fx fixture) federatedproof.Configuration {
	t.Helper()
	digest, _ := contentdigest.Compute([]byte("disposable-saml-broker-configuration"), contentdigest.SHA3_384)
	return federatedproof.Configuration{SchemaVersion: federatedproof.SchemaVersion, OrganizationID: "example-org",
		IdentityProfile: identityprofile.IdentitySAMLBrokered, ProviderID: fx.config.Name,
		AdapterClass: webaccess.ClassEvaluation, ProviderConfigVersion: 1, ProviderConfigDigest: digest,
		Issuer: fx.config.BrokerIssuer, ClientID: fx.config.ClientID, GroupClaim: fx.config.GroupAttribute,
		ExternalGroupID: testGroup, RequiredACR: testACR, RequiredAMR: []string{"mfa", "pwd"},
		MFA: identityprofile.MFAIdentityProvider, Assurance: identityprofile.AssuranceEnhanced,
		MaximumAuthAge: 5 * time.Minute, CreatedAt: fx.now.Add(-time.Minute)}
}

func federatedGroup(configuration federatedproof.Configuration, now time.Time) adminauthority.Group {
	return adminauthority.Group{SchemaVersion: adminauthority.SchemaVersion, OrganizationID: configuration.OrganizationID,
		GroupID: adminauthority.BuiltInGroupID, DisplayName: adminauthority.DefaultDisplayName,
		State: adminauthority.GroupStaged, Source: adminauthority.Source{Kind: adminauthority.SourceExternalProviderGroup,
			ProviderID: configuration.ProviderID, ExternalGroupID: configuration.ExternalGroupID},
		Role: webaccess.RoleOrganizationAdministrator, Version: 1, MembershipVersion: 0,
		CreatedAt: now.Add(-time.Minute), UpdatedAt: now.Add(-time.Minute)}
}

type configurationReader struct{ configuration federatedproof.Configuration }

func (reader configurationReader) ResolveFederatedConfiguration(_ context.Context,
	_ federatedproof.ConfigurationExpectation) (federatedproof.Configuration, error) {
	return reader.configuration.DefensiveCopy(), nil
}

type groupReader struct{ group adminauthority.Group }

func (reader groupReader) ResolveFederatedAdministratorGroup(_ context.Context, _, _ string, _ uint64) (adminauthority.Group, error) {
	return reader.group, nil
}

func proofRequest(configuration federatedproof.Configuration, primaryIntent, recoveryIntent webaccess.AuthenticationIntent,
	primaryCode, recoveryCode webaccess.OpaqueValue, now time.Time) federatedproof.Request {
	primaryPayload, _ := webaccess.NewCallbackPayload(primaryCode.Reveal())
	recoveryPayload, _ := webaccess.NewCallbackPayload(recoveryCode.Reveal())
	return federatedproof.Request{SchemaVersion: federatedproof.SchemaVersion, RequestID: "saml-federated-request",
		ProofSetID: "saml-federated-set", OrganizationID: configuration.OrganizationID,
		IdentityProfile: identityprofile.IdentitySAMLBrokered, ProviderID: configuration.ProviderID,
		ProviderConfigVersion: configuration.ProviderConfigVersion, ProviderConfigDigest: configuration.ProviderConfigDigest,
		GroupID: adminauthority.BuiltInGroupID, ExpectedGroupVersion: 1,
		Primary: federatedproof.Ceremony{Intent: primaryIntent, Callback: webaccess.AuthenticationCallback{
			SchemaVersion: webaccess.SchemaVersion, RequestID: primaryIntent.RequestID, Kind: webaccess.CallbackOIDCCode,
			Payload: primaryPayload, State: primaryIntent.State, ReceivedAt: now}},
		Recovery: federatedproof.Ceremony{Intent: recoveryIntent, Callback: webaccess.AuthenticationCallback{
			SchemaVersion: webaccess.SchemaVersion, RequestID: recoveryIntent.RequestID, Kind: webaccess.CallbackOIDCCode,
			Payload: recoveryPayload, State: recoveryIntent.State, ReceivedAt: now}},
		RequestedAt: now, ExpiresAt: now.Add(5 * time.Minute)}
}

func equalStrings(left, right []string) bool {
	if len(left) != len(right) {
		return false
	}
	for index := range left {
		if left[index] != right[index] {
			return false
		}
	}
	return true
}
