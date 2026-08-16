package controlplane

import (
	"context"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"net/url"
	"regexp"
	"strings"
	"time"
)

const WorkloadIdentitySchemaVersion = "1.0.0"

var trustDomainPattern = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?$`)

type WorkloadAuthenticator interface {
	AuthenticateWorkload(context.Context, *tls.ConnectionState) (Principal, error)
}

// WorkloadIdentity enrolls one exact short-lived certificate for one SPIFFE
// identity. Roles are derived from the SPIFFE path and cannot be configured.
type WorkloadIdentity struct {
	SPIFFEID             string `json:"spiffe_id"`
	CertificateSHA384Hex string `json:"certificate_sha384"`
}

type workloadEntry struct {
	fingerprint [sha512.Size384]byte
	spiffeID    string
	principal   Principal
}

type MTLSWorkloadAuthenticator struct {
	entries map[[sha512.Size384]byte]workloadEntry
	now     func() time.Time
}

func NewMTLSWorkloadAuthenticator(trustDomain string, identities []WorkloadIdentity, now func() time.Time) (*MTLSWorkloadAuthenticator, error) {
	if !validWorkloadTrustDomain(trustDomain) || len(identities) > 10000 || now == nil {
		return nil, errors.New("control plane mTLS: valid trust domain, identities, and clock are required")
	}
	entries := make(map[[sha512.Size384]byte]workloadEntry, len(identities))
	for _, identity := range identities {
		principal, canonical, err := principalFromSPIFFE(identity.SPIFFEID, trustDomain)
		if err != nil {
			return nil, err
		}
		if identity.CertificateSHA384Hex != strings.ToLower(identity.CertificateSHA384Hex) || len(identity.CertificateSHA384Hex) != sha512.Size384*2 {
			return nil, errors.New("control plane mTLS: certificate_sha384 must be 96 lowercase hexadecimal characters")
		}
		decoded, err := hex.DecodeString(identity.CertificateSHA384Hex)
		if err != nil || len(decoded) != sha512.Size384 {
			return nil, errors.New("control plane mTLS: invalid certificate SHA-384 fingerprint")
		}
		var fingerprint [sha512.Size384]byte
		copy(fingerprint[:], decoded)
		if _, exists := entries[fingerprint]; exists {
			return nil, errors.New("control plane mTLS: duplicate certificate fingerprint")
		}
		entries[fingerprint] = workloadEntry{fingerprint: fingerprint, spiffeID: canonical, principal: principal}
	}
	return &MTLSWorkloadAuthenticator{entries: entries, now: now}, nil
}

func (a *MTLSWorkloadAuthenticator) AuthenticateWorkload(ctx context.Context, state *tls.ConnectionState) (Principal, error) {
	if ctx == nil || ctx.Err() != nil {
		return Principal{}, ErrUnauthenticated
	}
	if a == nil || state == nil || state.Version != tls.VersionTLS13 || len(state.PeerCertificates) < 1 ||
		len(state.VerifiedChains) < 1 || len(state.VerifiedChains[0]) < 1 {
		return Principal{}, ErrUnauthenticated
	}
	leaf := state.PeerCertificates[0]
	verifiedLeaf := state.VerifiedChains[0][0]
	if leaf == nil || verifiedLeaf == nil || subtle.ConstantTimeCompare(leaf.Raw, verifiedLeaf.Raw) != 1 ||
		len(leaf.URIs) != 1 || len(leaf.DNSNames) != 0 || len(leaf.EmailAddresses) != 0 || len(leaf.IPAddresses) != 0 ||
		!hasClientAuthUsage(leaf.ExtKeyUsage) {
		return Principal{}, ErrUnauthenticated
	}
	now := a.now().UTC()
	if now.Before(leaf.NotBefore.UTC()) || !now.Before(leaf.NotAfter.UTC()) {
		return Principal{}, ErrUnauthenticated
	}
	fingerprint := sha512.Sum384(leaf.Raw)
	entry, exists := a.entries[fingerprint]
	if !exists || leaf.URIs[0].String() != entry.spiffeID {
		return Principal{}, ErrUnauthenticated
	}
	principal := entry.principal
	principal.Roles = append([]string(nil), entry.principal.Roles...)
	return principal, nil
}

func validWorkloadTrustDomain(value string) bool {
	if !trustDomainPattern.MatchString(value) || strings.ToLower(value) != value {
		return false
	}
	for _, label := range strings.Split(value, ".") {
		if len(label) < 1 || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
	}
	return true
}

func principalFromSPIFFE(value, trustDomain string) (Principal, string, error) {
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme != "spiffe" || parsed.Host != trustDomain || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.RawPath != "" {
		return Principal{}, "", errors.New("control plane mTLS: invalid SPIFFE identity")
	}
	segments := strings.Split(strings.TrimPrefix(parsed.Path, "/"), "/")
	if len(segments) != 4 || segments[0] != "organizations" || !organizationPattern.MatchString(segments[1]) || !subjectPattern.MatchString(segments[3]) {
		return Principal{}, "", errors.New("control plane mTLS: invalid SPIFFE identity path")
	}
	principal := Principal{OrganizationID: segments[1], Subject: segments[3]}
	switch segments[2] {
	case "runners":
		principal.Type, principal.Roles = PrincipalRunner, []string{RoleRunner}
	case "credential-brokers":
		principal.Type, principal.Roles = PrincipalCredentialBroker, []string{RoleCredentialBroker}
	case "discovery-controllers":
		principal.Type, principal.Roles = PrincipalDiscoveryController, []string{RoleDiscoveryController}
	case "repository-collectors":
		principal.Type, principal.Roles = PrincipalRepositoryCollector, []string{RoleRepositoryCollector}
	default:
		return Principal{}, "", errors.New("control plane mTLS: SPIFFE identity is not a supported workload type")
	}
	if err := validatePrincipal(principal); err != nil {
		return Principal{}, "", err
	}
	return principal, parsed.String(), nil
}

func hasClientAuthUsage(usages []x509.ExtKeyUsage) bool {
	return len(usages) == 1 && usages[0] == x509.ExtKeyUsageClientAuth
}

var _ WorkloadAuthenticator = (*MTLSWorkloadAuthenticator)(nil)
