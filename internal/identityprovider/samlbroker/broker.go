// Package samlbroker implements an evaluation-only SAML 2.0 service-provider
// boundary that exchanges one validated assertion for one broker authorization
// code and projects the existing federated proof contract. Raw SAML and bearer
// codes are transient and never enter proof results, storage, logs, or audit.
package samlbroker

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"io"
	"net/url"
	"reflect"
	"sort"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/crewjam/saml"
	"github.com/example/pqcscan/internal/contentdigest"
	"github.com/example/pqcscan/internal/federatedproof"
	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	AdapterName          = "evaluation-saml2-oidc-broker"
	PersistentNameID     = "urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"
	BearerConfirmation   = "urn:oasis:names:tc:SAML:2.0:cm:bearer"
	maximumXMLDepth      = 64
	maximumXMLElements   = 4096
	maximumXMLAttributes = 64
	maximumAttributeName = 512
	maximumAttributeText = 512
)

const (
	xmlSignatureNamespace = "http://www.w3.org/2000/09/xmldsig#"
	samlAssertionNS       = "urn:oasis:names:tc:SAML:2.0:assertion"
	samlProtocolNS        = "urn:oasis:names:tc:SAML:2.0:protocol"
	exclusiveC14N         = "http://www.w3.org/2001/10/xml-exc-c14n#"
	envelopedTransform    = "http://www.w3.org/2000/09/xmldsig#enveloped-signature"
	rsaSHA256             = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"
	rsaSHA384             = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha384"
	rsaSHA512             = "http://www.w3.org/2001/04/xmldsig-more#rsa-sha512"
	ecdsaSHA256           = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha256"
	ecdsaSHA384           = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha384"
	ecdsaSHA512           = "http://www.w3.org/2001/04/xmldsig-more#ecdsa-sha512"
	digestSHA256          = "http://www.w3.org/2001/04/xmlenc#sha256"
	digestSHA384          = "http://www.w3.org/2001/04/xmldsig-more#sha384"
	digestSHA512          = "http://www.w3.org/2001/04/xmlenc#sha512"
)

var (
	ErrInvalidContract = errors.New("saml broker: invalid contract")
	ErrConflict        = errors.New("saml broker: conflict")
	ErrUnavailable     = errors.New("saml broker: unavailable")
)

type Config struct {
	Name                 string
	BrokerIssuer         string
	ClientID             string
	IDPEntityID          string
	SPEntityID           string
	ACSURL               string
	GroupAttribute       string
	AMRAttribute         string
	IDPCertificate       *x509.Certificate
	Strength             webaccess.AuthenticationStrength
	MaximumAssertionAge  time.Duration
	MaximumResponseBytes int
	MaximumOutstanding   int
	MaximumConcurrency   int
}

type Broker struct {
	descriptor webaccess.IdentityProviderDescriptor
	config     Config
	sp         *saml.ServiceProvider
	now        func() time.Time
	slots      chan struct{}

	mu     sync.Mutex
	byCode map[string]brokerRecord
	seen   map[string]time.Time
}

type brokerRecord struct {
	intent    webaccess.AuthenticationIntent
	assertion federatedproof.Assertion
	expiresAt time.Time
}

type xmlProfile struct {
	responseID   string
	assertionID  string
	version      string
	destination  string
	inResponseTo string
}

// New constructs an isolated evaluation broker. Production selection is
// deliberately impossible until custody, persistence, listeners, and live IdP
// qualification are implemented separately.
func New(config Config, now func() time.Time) (*Broker, error) {
	if now == nil || config.IDPCertificate == nil || len(config.IDPCertificate.Raw) == 0 {
		return nil, ErrInvalidContract
	}
	parsedCertificate, err := x509.ParseCertificate(config.IDPCertificate.Raw)
	if err != nil {
		return nil, ErrInvalidContract
	}
	config.IDPCertificate = parsedCertificate
	if validateConfig(config, now().UTC()) != nil {
		return nil, ErrInvalidContract
	}
	acs, _ := url.Parse(config.ACSURL)
	spEntity, _ := url.Parse(config.SPEntityID)
	certificate := base64.StdEncoding.EncodeToString(parsedCertificate.Raw)
	sp := &saml.ServiceProvider{
		EntityID:          config.SPEntityID,
		MetadataURL:       *spEntity,
		AcsURL:            *acs,
		IDPMetadata:       &saml.EntityDescriptor{EntityID: config.IDPEntityID},
		IDPCertificate:    &certificate,
		AllowIDPInitiated: false,
	}
	sp.ValidateRequestID = func(response saml.Response, possible []string) error {
		if len(possible) != 1 || possible[0] == "" || response.InResponseTo != possible[0] {
			return ErrInvalidContract
		}
		return nil
	}
	sp.ValidateAudienceRestriction = func(assertion *saml.Assertion) error {
		if assertion == nil || assertion.Conditions == nil || len(assertion.Conditions.AudienceRestrictions) != 1 ||
			assertion.Conditions.AudienceRestrictions[0].Audience.Value != config.SPEntityID {
			return ErrInvalidContract
		}
		return nil
	}
	origin := acs.Scheme + "://" + acs.Host
	storedConfig := config
	storedConfig.IDPCertificate = nil
	return &Broker{
		descriptor: webaccess.IdentityProviderDescriptor{Name: config.Name, Class: webaccess.ClassEvaluation,
			Protocol: webaccess.ProtocolSAMLBrokered, Issuer: config.BrokerIssuer, AuthorizationOrigin: origin},
		config: storedConfig, sp: sp, now: now, slots: make(chan struct{}, config.MaximumConcurrency),
		byCode: make(map[string]brokerRecord), seen: make(map[string]time.Time),
	}, nil
}

func (broker *Broker) Descriptor() webaccess.IdentityProviderDescriptor {
	if broker == nil {
		return webaccess.IdentityProviderDescriptor{}
	}
	return broker.descriptor
}

func (broker *Broker) ProofClientID() string {
	if broker == nil {
		return ""
	}
	return broker.config.ClientID
}

// AcceptResponse validates one SP-initiated SAML POST response and returns a
// one-use opaque broker code. Only the safe projected assertion is retained.
func (broker *Broker) AcceptResponse(ctx context.Context, intent webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback) (webaccess.OpaqueValue, error) {
	if broker == nil || ctx == nil || webaccess.ValidateAuthenticationIntent(intent) != nil ||
		webaccess.ValidateCallbackAgainstIntent(intent, callback) != nil || callback.Kind != webaccess.CallbackSAMLResponse ||
		intent.ProviderID != broker.descriptor.Name || callback.ReceivedAt.After(broker.now().UTC()) {
		return webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return webaccess.OpaqueValue{}, ErrUnavailable
	}
	select {
	case broker.slots <- struct{}{}:
		defer func() { <-broker.slots }()
	default:
		return webaccess.OpaqueValue{}, ErrUnavailable
	}
	raw, profile, err := broker.decodeAndPreflight(callback.Payload.Reveal())
	if err != nil {
		return webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	defer zeroBytes(raw)
	if profile.version != "2.0" || profile.destination != broker.config.ACSURL || profile.inResponseTo != intent.RequestID {
		return webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	acs, _ := url.Parse(broker.config.ACSURL)
	assertion, err := broker.sp.ParseXMLResponse(raw, []string{intent.RequestID}, *acs)
	if err != nil || assertion == nil || assertion.ID != profile.assertionID {
		return webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	projected, err := broker.project(assertion, intent, callback.ReceivedAt)
	if err != nil {
		return webaccess.OpaqueValue{}, webaccess.ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return webaccess.OpaqueValue{}, ErrUnavailable
	}
	responseKey, _ := contentdigest.Compute([]byte("saml-response\x00"+profile.responseID), contentdigest.SHA3_384)
	assertionKey, _ := contentdigest.Compute([]byte("saml-assertion\x00"+profile.assertionID), contentdigest.SHA3_384)
	code, digest, err := webaccess.IssueCorrelation(webaccess.PurposeSAMLBrokerCode)
	if err != nil {
		return webaccess.OpaqueValue{}, ErrUnavailable
	}
	broker.mu.Lock()
	defer broker.mu.Unlock()
	broker.cleanupLocked(callback.ReceivedAt)
	if _, exists := broker.seen[responseKey]; exists {
		return webaccess.OpaqueValue{}, ErrConflict
	}
	if _, exists := broker.seen[assertionKey]; exists {
		return webaccess.OpaqueValue{}, ErrConflict
	}
	if _, exists := broker.byCode[digest.Value]; exists || len(broker.byCode) >= broker.config.MaximumOutstanding ||
		len(broker.seen)+2 > 2*broker.config.MaximumOutstanding {
		return webaccess.OpaqueValue{}, ErrUnavailable
	}
	broker.byCode[digest.Value] = brokerRecord{intent: intent, assertion: projected.DefensiveCopy(), expiresAt: intent.ExpiresAt}
	broker.seen[responseKey], broker.seen[assertionKey] = intent.ExpiresAt, intent.ExpiresAt
	return code, nil
}

// CompleteProof consumes one broker code from the OIDC-facing callback leg and
// emits the same secret-free assertion contract used by native OIDC proof.
func (broker *Broker) CompleteProof(ctx context.Context, intent webaccess.AuthenticationIntent,
	callback webaccess.AuthenticationCallback, groupClaim string) (federatedproof.Assertion, error) {
	if broker == nil || ctx == nil || groupClaim != broker.config.GroupAttribute ||
		webaccess.ValidateCallbackForProvider(broker.descriptor, intent, callback) != nil {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	if err := ctx.Err(); err != nil {
		return federatedproof.Assertion{}, ErrUnavailable
	}
	code, err := webaccess.ParseOpaqueValue(callback.Payload.Reveal())
	if err != nil {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	digest, err := webaccess.DigestOpaque(code, webaccess.PurposeSAMLBrokerCode)
	if err != nil {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	now := broker.now().UTC()
	broker.mu.Lock()
	defer broker.mu.Unlock()
	broker.cleanupLocked(now)
	record, found := broker.byCode[digest.Value]
	if !found || callback.ReceivedAt.After(now) || now.After(record.expiresAt) || callback.ReceivedAt.After(record.expiresAt) ||
		!reflect.DeepEqual(record.intent, intent) {
		return federatedproof.Assertion{}, webaccess.ErrUnauthenticated
	}
	delete(broker.byCode, digest.Value)
	return record.assertion.DefensiveCopy(), nil
}

func (broker *Broker) decodeAndPreflight(encoded string) ([]byte, xmlProfile, error) {
	if encoded == "" || len(encoded) > base64.StdEncoding.EncodedLen(broker.config.MaximumResponseBytes) {
		return nil, xmlProfile{}, ErrInvalidContract
	}
	raw, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil || len(raw) == 0 || len(raw) > broker.config.MaximumResponseBytes ||
		base64.StdEncoding.EncodeToString(raw) != encoded {
		zeroBytes(raw)
		return nil, xmlProfile{}, ErrInvalidContract
	}
	profile, err := inspectXML(raw)
	if err != nil {
		zeroBytes(raw)
		return nil, xmlProfile{}, ErrInvalidContract
	}
	return raw, profile, nil
}

func (broker *Broker) project(assertion *saml.Assertion, intent webaccess.AuthenticationIntent,
	receivedAt time.Time) (federatedproof.Assertion, error) {
	if assertion == nil || assertion.Version != "2.0" || assertion.Issuer.Value != broker.config.IDPEntityID ||
		assertion.Subject == nil || assertion.Subject.NameID == nil || assertion.Subject.NameID.Format != PersistentNameID ||
		assertion.Subject.NameID.NameQualifier != broker.config.IDPEntityID ||
		assertion.Subject.NameID.SPNameQualifier != broker.config.SPEntityID ||
		len(assertion.Subject.SubjectConfirmations) != 1 || assertion.Conditions == nil ||
		len(assertion.Conditions.AudienceRestrictions) != 1 ||
		assertion.Conditions.AudienceRestrictions[0].Audience.Value != broker.config.SPEntityID ||
		assertion.Conditions.NotBefore.After(receivedAt) || !assertion.Conditions.NotOnOrAfter.After(receivedAt) ||
		assertion.IssueInstant.After(receivedAt) || receivedAt.Sub(assertion.IssueInstant) > broker.config.MaximumAssertionAge ||
		len(assertion.AuthnStatements) != 1 {
		return federatedproof.Assertion{}, ErrInvalidContract
	}
	confirmation := assertion.Subject.SubjectConfirmations[0]
	if confirmation.Method != BearerConfirmation || confirmation.SubjectConfirmationData == nil ||
		confirmation.SubjectConfirmationData.Recipient != broker.config.ACSURL ||
		confirmation.SubjectConfirmationData.InResponseTo != intent.RequestID ||
		(!confirmation.SubjectConfirmationData.NotBefore.IsZero() && confirmation.SubjectConfirmationData.NotBefore.After(receivedAt)) ||
		!confirmation.SubjectConfirmationData.NotOnOrAfter.After(receivedAt) || confirmation.SubjectConfirmationData.Address != "" {
		return federatedproof.Assertion{}, ErrInvalidContract
	}
	authn := assertion.AuthnStatements[0]
	if authn.AuthnContext.AuthnContextClassRef == nil || authn.AuthnInstant.After(receivedAt) ||
		receivedAt.Sub(authn.AuthnInstant) > broker.config.MaximumAssertionAge ||
		(authn.SessionNotOnOrAfter != nil && !authn.SessionNotOnOrAfter.After(receivedAt)) {
		return federatedproof.Assertion{}, ErrInvalidContract
	}
	attributes := make(map[string][]string)
	for _, statement := range assertion.AttributeStatements {
		for _, attribute := range statement.Attributes {
			if !boundedText(attribute.Name, 1, maximumAttributeName) || len(attribute.Values) == 0 {
				return federatedproof.Assertion{}, ErrInvalidContract
			}
			if _, duplicate := attributes[attribute.Name]; duplicate {
				return federatedproof.Assertion{}, ErrInvalidContract
			}
			values := make([]string, 0, len(attribute.Values))
			for _, value := range attribute.Values {
				if value.NameID != nil || (value.Type != "" && value.Type != "xs:string") ||
					!boundedText(value.Value, 1, maximumAttributeText) {
					return federatedproof.Assertion{}, ErrInvalidContract
				}
				values = append(values, value.Value)
			}
			sort.Strings(values)
			if duplicateStrings(values) {
				return federatedproof.Assertion{}, ErrInvalidContract
			}
			attributes[attribute.Name] = values
		}
	}
	groups, groupsFound := attributes[broker.config.GroupAttribute]
	amr, amrFound := attributes[broker.config.AMRAttribute]
	if !groupsFound || !amrFound || len(groups) > federatedproof.MaximumGroups || len(amr) > federatedproof.MaximumAMR {
		return federatedproof.Assertion{}, ErrInvalidContract
	}
	projected := federatedproof.Assertion{SchemaVersion: federatedproof.SchemaVersion,
		ProviderID: broker.config.Name, IdentityProfile: identityprofile.IdentitySAMLBrokered,
		Issuer: broker.config.BrokerIssuer, Subject: assertion.Subject.NameID.Value, Groups: groups,
		ACR: authn.AuthnContext.AuthnContextClassRef.Value, AMR: amr,
		AuthenticatedAt: authn.AuthnInstant.UTC().Truncate(time.Microsecond), Strength: broker.config.Strength}
	if federatedproof.ValidateAssertion(projected) != nil {
		return federatedproof.Assertion{}, ErrInvalidContract
	}
	return projected.DefensiveCopy(), nil
}

func (broker *Broker) cleanupLocked(now time.Time) {
	for key, record := range broker.byCode {
		if !record.expiresAt.After(now) {
			delete(broker.byCode, key)
		}
	}
	for key, expiresAt := range broker.seen {
		if !expiresAt.After(now) {
			delete(broker.seen, key)
		}
	}
}

func validateConfig(config Config, now time.Time) error {
	acs, acsErr := exactHTTPSURL(config.ACSURL)
	issuer, issuerErr := exactHTTPSURL(config.BrokerIssuer)
	idp, idpErr := exactHTTPSURL(config.IDPEntityID)
	sp, spErr := exactHTTPSURL(config.SPEntityID)
	descriptor := webaccess.IdentityProviderDescriptor{Name: config.Name, Class: webaccess.ClassEvaluation,
		Protocol: webaccess.ProtocolSAMLBrokered, Issuer: config.BrokerIssuer}
	if acsErr == nil {
		descriptor.AuthorizationOrigin = acs.Scheme + "://" + acs.Host
	}
	if acsErr != nil || issuerErr != nil || idpErr != nil || spErr != nil || issuer == nil || idp == nil || sp == nil ||
		webaccess.ValidateIdentityProviderDescriptor(descriptor) != nil || !boundedText(config.ClientID, 1, 256) ||
		federatedproof.ValidateGroupClaimName(config.GroupAttribute) != nil ||
		federatedproof.ValidateGroupClaimName(config.AMRAttribute) != nil || config.GroupAttribute == config.AMRAttribute ||
		config.IDPCertificate == nil || len(config.IDPCertificate.Raw) == 0 ||
		now.Before(config.IDPCertificate.NotBefore) || !now.Before(config.IDPCertificate.NotAfter) ||
		config.IDPCertificate.KeyUsage&x509.KeyUsageDigitalSignature == 0 || !strongIDPCertificate(config.IDPCertificate) ||
		(config.Strength != webaccess.StrengthAAL1 && config.Strength != webaccess.StrengthAAL2 && config.Strength != webaccess.StrengthAAL3) ||
		config.MaximumAssertionAge < time.Minute || config.MaximumAssertionAge > federatedproof.MaximumProofTTL ||
		config.MaximumResponseBytes < 4096 || config.MaximumResponseBytes > 1<<20 ||
		config.MaximumOutstanding < 1 || config.MaximumOutstanding > 4096 ||
		config.MaximumConcurrency < 1 || config.MaximumConcurrency > 32 {
		return ErrInvalidContract
	}
	return nil
}

func strongIDPCertificate(certificate *x509.Certificate) bool {
	if certificate == nil {
		return false
	}
	switch key := certificate.PublicKey.(type) {
	case *rsa.PublicKey:
		if key == nil || key.N == nil || key.N.BitLen() < 2048 {
			return false
		}
	case *ecdsa.PublicKey:
		if key == nil || key.Curve == nil || key.Curve.Params() == nil || key.Curve.Params().BitSize < 256 {
			return false
		}
	default:
		return false
	}
	switch certificate.SignatureAlgorithm {
	case x509.UnknownSignatureAlgorithm, x509.MD2WithRSA, x509.MD5WithRSA, x509.SHA1WithRSA, x509.DSAWithSHA1, x509.ECDSAWithSHA1:
		return false
	default:
		return true
	}
}

func exactHTTPSURL(value string) (*url.URL, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" ||
		parsed.Fragment != "" || parsed.String() != value {
		return nil, ErrInvalidContract
	}
	return parsed, nil
}

func inspectXML(raw []byte) (xmlProfile, error) {
	decoder := xml.NewDecoder(bytes.NewReader(raw))
	decoder.Strict = true
	stack := make([]xml.Name, 0, 16)
	ids := make(map[string]struct{})
	references := make(map[string]struct{})
	profile := xmlProfile{}
	responseCount, assertionCount, signatureCount, elementCount := 0, 0, 0, 0
	signatureMethods, digestMethods, canonicalizers := 0, 0, 0
	envelopedTransforms, exclusiveTransforms := 0, 0
	xmlDeclarationSeen := false
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return xmlProfile{}, ErrInvalidContract
		}
		switch value := token.(type) {
		case xml.StartElement:
			elementCount++
			if elementCount > maximumXMLElements || len(stack) >= maximumXMLDepth || len(value.Attr) > maximumXMLAttributes {
				return xmlProfile{}, ErrInvalidContract
			}
			parent := xml.Name{}
			if len(stack) > 0 {
				parent = stack[len(stack)-1]
			}
			stack = append(stack, value.Name)
			id := attribute(value.Attr, "ID")
			if id != "" {
				if !boundedText(id, 1, 256) {
					return xmlProfile{}, ErrInvalidContract
				}
				if _, duplicate := ids[id]; duplicate {
					return xmlProfile{}, ErrInvalidContract
				}
				ids[id] = struct{}{}
			}
			switch {
			case value.Name.Space == samlProtocolNS && value.Name.Local == "Response":
				responseCount++
				if len(stack) != 1 || id == "" {
					return xmlProfile{}, ErrInvalidContract
				}
				profile.responseID, profile.version = id, attribute(value.Attr, "Version")
				profile.destination, profile.inResponseTo = attribute(value.Attr, "Destination"), attribute(value.Attr, "InResponseTo")
			case value.Name.Space == samlAssertionNS && value.Name.Local == "Assertion":
				assertionCount++
				if parent.Space != samlProtocolNS || parent.Local != "Response" || id == "" {
					return xmlProfile{}, ErrInvalidContract
				}
				profile.assertionID = id
			case value.Name.Space == samlAssertionNS && value.Name.Local == "EncryptedAssertion":
				return xmlProfile{}, ErrInvalidContract
			case value.Name.Space == xmlSignatureNamespace && value.Name.Local == "Signature":
				if !((parent.Space == samlProtocolNS && parent.Local == "Response") ||
					(parent.Space == samlAssertionNS && parent.Local == "Assertion")) {
					return xmlProfile{}, ErrInvalidContract
				}
				signatureCount++
			case value.Name.Space == xmlSignatureNamespace && value.Name.Local == "SignatureMethod":
				if !allowedSignatureMethod(attribute(value.Attr, "Algorithm")) {
					return xmlProfile{}, ErrInvalidContract
				}
				signatureMethods++
			case value.Name.Space == xmlSignatureNamespace && value.Name.Local == "DigestMethod":
				if !allowedDigestMethod(attribute(value.Attr, "Algorithm")) {
					return xmlProfile{}, ErrInvalidContract
				}
				digestMethods++
			case value.Name.Space == xmlSignatureNamespace && value.Name.Local == "CanonicalizationMethod":
				if attribute(value.Attr, "Algorithm") != exclusiveC14N {
					return xmlProfile{}, ErrInvalidContract
				}
				canonicalizers++
			case value.Name.Space == xmlSignatureNamespace && value.Name.Local == "Transform":
				switch attribute(value.Attr, "Algorithm") {
				case envelopedTransform:
					envelopedTransforms++
				case exclusiveC14N:
					exclusiveTransforms++
				default:
					return xmlProfile{}, ErrInvalidContract
				}
			case value.Name.Space == xmlSignatureNamespace && value.Name.Local == "Reference":
				reference := attribute(value.Attr, "URI")
				if !strings.HasPrefix(reference, "#") || len(reference) < 2 || len(reference) > 257 {
					return xmlProfile{}, ErrInvalidContract
				}
				if _, duplicate := references[reference]; duplicate {
					return xmlProfile{}, ErrInvalidContract
				}
				references[reference] = struct{}{}
			}
		case xml.EndElement:
			if len(stack) == 0 || stack[len(stack)-1] != value.Name {
				return xmlProfile{}, ErrInvalidContract
			}
			stack = stack[:len(stack)-1]
		case xml.ProcInst:
			if xmlDeclarationSeen || elementCount != 0 || value.Target != "xml" || !allowedXMLDeclaration(string(value.Inst)) {
				return xmlProfile{}, ErrInvalidContract
			}
			xmlDeclarationSeen = true
		case xml.Directive, xml.Comment:
			return xmlProfile{}, ErrInvalidContract
		}
	}
	if len(stack) != 0 || responseCount != 1 || assertionCount != 1 || signatureCount < 1 || signatureCount > 2 ||
		signatureMethods != signatureCount || digestMethods != signatureCount || canonicalizers != signatureCount ||
		envelopedTransforms != signatureCount || exclusiveTransforms != signatureCount || len(references) != signatureCount {
		return xmlProfile{}, ErrInvalidContract
	}
	for reference := range references {
		if reference != "#"+profile.responseID && reference != "#"+profile.assertionID {
			return xmlProfile{}, ErrInvalidContract
		}
	}
	return profile, nil
}

func allowedXMLDeclaration(value string) bool {
	switch strings.TrimSpace(value) {
	case `version="1.0"`, `version='1.0'`, `version="1.0" encoding="UTF-8"`,
		`version='1.0' encoding='UTF-8'`, `version="1.0" encoding="utf-8"`,
		`version='1.0' encoding='utf-8'`:
		return true
	default:
		return false
	}
}

func attribute(attributes []xml.Attr, local string) string {
	for _, candidate := range attributes {
		if candidate.Name.Space == "" && candidate.Name.Local == local {
			return candidate.Value
		}
	}
	return ""
}

func allowedSignatureMethod(value string) bool {
	switch value {
	case rsaSHA256, rsaSHA384, rsaSHA512, ecdsaSHA256, ecdsaSHA384, ecdsaSHA512:
		return true
	default:
		return false
	}
}

func allowedDigestMethod(value string) bool {
	return value == digestSHA256 || value == digestSHA384 || value == digestSHA512
}

func duplicateStrings(values []string) bool {
	for index := 1; index < len(values); index++ {
		if values[index-1] == values[index] {
			return true
		}
	}
	return false
}

func boundedText(value string, minimum, maximum int) bool {
	if strings.TrimSpace(value) != value || len(value) < minimum || len(value) > maximum || !utf8.ValidString(value) {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func zeroBytes(value []byte) {
	for index := range value {
		value[index] = 0
	}
}
