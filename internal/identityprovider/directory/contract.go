// Package directory defines the provider-neutral direct LDAP and Active
// Directory authentication boundary. It owns no network implementation,
// persistence, role assignment, or fallback selection.
package directory

import (
	"crypto/sha3"
	"encoding/hex"
	"errors"
	"net"
	"net/netip"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/example/pqcscan/internal/identityprofile"
	"github.com/example/pqcscan/internal/webaccess"
)

const (
	SchemaVersion     = "1.0.0"
	TLSProfileVersion = "directory-tls-server-auth-v1"
	MaximumGroups     = 256
	MaximumPassword   = 1024
	MaximumLogin      = 256
)

type Kind string
type TransportMode string
type TLSVersion string
type StableIDKind string
type GroupStrategy string

const (
	KindLDAP            Kind = "LDAP"
	KindActiveDirectory Kind = "ACTIVE_DIRECTORY"

	TransportLDAPS    TransportMode = "LDAPS"
	TransportStartTLS TransportMode = "STARTTLS"

	TLS12 TLSVersion = "TLS1.2"
	TLS13 TLSVersion = "TLS1.3"

	StableEntryUUID  StableIDKind = "ENTRY_UUID"
	StableObjectGUID StableIDKind = "OBJECT_GUID"
	StableObjectSID  StableIDKind = "OBJECT_SID"

	GroupsLDAPEntryUUID GroupStrategy = "LDAP_MEMBEROF_ENTRY_UUID_V1"
	GroupsADTokenSID    GroupStrategy = "AD_TOKEN_GROUPS_SID_V1"
)

var (
	identifierPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$`)
	attributePattern  = regexp.MustCompile(`^(?:[A-Za-z][A-Za-z0-9-]{0,63}|[0-9]+(?:\.[0-9]+)+)$`)
	referencePattern  = regexp.MustCompile(`^(?:trust|custody):[A-Za-z0-9][A-Za-z0-9._-]{0,127}:v[1-9][0-9]{0,9}$`)
	digestPattern     = regexp.MustCompile(`^[0-9a-f]{96}$`)
	uuidPattern       = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

	ErrInvalidContract   = errors.New("directory identity: invalid contract")
	ErrUnauthenticated   = errors.New("directory identity: unauthenticated")
	ErrUnavailable       = errors.New("directory identity: unavailable")
	ErrInvalidCredential = errors.New("directory identity: invalid credential")
)

type Configuration struct {
	SchemaVersion              string                                 `json:"schema_version"`
	OrganizationID             string                                 `json:"organization_id"`
	ProviderID                 string                                 `json:"provider_id"`
	ConfigurationVersion       uint64                                 `json:"configuration_version"`
	Profile                    identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	Plane                      identityprofile.AccessPlane            `json:"access_plane"`
	Kind                       Kind                                   `json:"directory_kind"`
	Endpoint                   string                                 `json:"endpoint"`
	Transport                  TransportMode                          `json:"transport_mode"`
	TLSProfile                 string                                 `json:"tls_profile"`
	ServerName                 string                                 `json:"server_name"`
	TrustReference             string                                 `json:"trust_reference"`
	ServiceCredentialReference string                                 `json:"service_credential_reference"`
	BaseDN                     string                                 `json:"base_dn"`
	LoginAttribute             string                                 `json:"login_attribute"`
	UserObjectClass            string                                 `json:"user_object_class"`
	StableIDAttribute          string                                 `json:"stable_id_attribute"`
	StableIDKind               StableIDKind                           `json:"stable_id_kind"`
	GroupStrategy              GroupStrategy                          `json:"group_strategy"`
	MaximumGroups              uint16                                 `json:"maximum_groups"`
	OperationTimeoutSeconds    uint8                                  `json:"operation_timeout_seconds"`
}

func ValidateConfiguration(config Configuration) error {
	if config.SchemaVersion != SchemaVersion || webaccess.ValidateOrganizationID(config.OrganizationID) != nil ||
		!identifierPattern.MatchString(config.ProviderID) || config.ConfigurationVersion == 0 ||
		(config.Plane != identityprofile.PlaneAdministration && config.Plane != identityprofile.PlaneUser) ||
		config.TLSProfile != TLSProfileVersion || !referencePattern.MatchString(config.TrustReference) ||
		!strings.HasPrefix(config.TrustReference, "trust:") || !referencePattern.MatchString(config.ServiceCredentialReference) ||
		!strings.HasPrefix(config.ServiceCredentialReference, "custody:") || !validEndpoint(config) || !validDNSName(config.ServerName) ||
		!validDN(config.BaseDN) || !attributePattern.MatchString(config.LoginAttribute) || !attributePattern.MatchString(config.UserObjectClass) ||
		!attributePattern.MatchString(config.StableIDAttribute) || config.MaximumGroups < 1 || config.MaximumGroups > MaximumGroups ||
		config.OperationTimeoutSeconds < 1 || config.OperationTimeoutSeconds > 15 {
		return ErrInvalidContract
	}
	switch config.Kind {
	case KindLDAP:
		if config.Profile != identityprofile.IdentityLDAP || config.StableIDAttribute != "entryUUID" ||
			config.StableIDKind != StableEntryUUID || config.GroupStrategy != GroupsLDAPEntryUUID {
			return ErrInvalidContract
		}
	case KindActiveDirectory:
		if config.Profile != identityprofile.IdentityActiveDirectory || config.StableIDAttribute != "objectGUID" ||
			config.StableIDKind != StableObjectGUID || config.GroupStrategy != GroupsADTokenSID {
			return ErrInvalidContract
		}
	default:
		return ErrInvalidContract
	}
	return nil
}

type Request struct {
	SchemaVersion string    `json:"schema_version"`
	RequestID     string    `json:"request_id"`
	Login         string    `json:"-"`
	Password      *Password `json:"-"`
	SourceDigest  string    `json:"-"`
	RequestedAt   time.Time `json:"requested_at"`
}

func ValidateRequest(request Request) error {
	if request.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(request.RequestID) ||
		!boundedText(request.Login, 1, MaximumLogin) || request.Password == nil || !request.Password.valid() ||
		!digestPattern.MatchString(request.SourceDigest) || !canonicalTime(request.RequestedAt) {
		return ErrInvalidContract
	}
	return nil
}

// Attempt is safe authority for a mandatory pre-bind throttle. It must not be
// logged because Login is an authentication input, not a stable identity.
type Attempt struct {
	OrganizationID string
	ProviderID     string
	RequestID      string
	Login          string
	SourceDigest   string
	RequestedAt    time.Time
}

type Result struct {
	SchemaVersion        string                                 `json:"schema_version"`
	ProviderID           string                                 `json:"provider_id"`
	ConfigurationVersion uint64                                 `json:"configuration_version"`
	Profile              identityprofile.PrimaryIdentityProfile `json:"identity_profile"`
	Plane                identityprofile.AccessPlane            `json:"access_plane"`
	StableIDKind         StableIDKind                           `json:"stable_id_kind"`
	StableID             string                                 `json:"stable_id"`
	GroupIDKind          StableIDKind                           `json:"group_id_kind"`
	GroupStableIDs       []string                               `json:"group_stable_ids"`
	AuthenticatedAt      time.Time                              `json:"authenticated_at"`
	Strength             webaccess.AuthenticationStrength       `json:"authentication_strength"`
}

func ValidateResult(result Result) error {
	if result.SchemaVersion != SchemaVersion || !identifierPattern.MatchString(result.ProviderID) || result.ConfigurationVersion == 0 ||
		(result.Profile != identityprofile.IdentityLDAP && result.Profile != identityprofile.IdentityActiveDirectory) ||
		(result.Plane != identityprofile.PlaneAdministration && result.Plane != identityprofile.PlaneUser) ||
		!validStableID(result.StableIDKind, result.StableID) || len(result.GroupStableIDs) > MaximumGroups ||
		!sort.StringsAreSorted(result.GroupStableIDs) || !canonicalTime(result.AuthenticatedAt) || result.Strength != webaccess.StrengthAAL1 {
		return ErrInvalidContract
	}
	wantGroupKind := StableEntryUUID
	if result.Profile == identityprofile.IdentityActiveDirectory {
		wantGroupKind = StableObjectSID
	}
	if result.GroupIDKind != wantGroupKind {
		return ErrInvalidContract
	}
	for index, value := range result.GroupStableIDs {
		if !validStableID(result.GroupIDKind, value) || (index > 0 && result.GroupStableIDs[index-1] == value) {
			return ErrInvalidContract
		}
	}
	return nil
}

func (result Result) DefensiveCopy() Result {
	result.GroupStableIDs = append([]string(nil), result.GroupStableIDs...)
	return result
}

type SecurityState struct {
	Encrypted          bool
	IntegrityProtected bool
	TLSVersion         TLSVersion
	ServerName         string
	TrustReference     string
}

type BindEvidence struct {
	ChannelBindingVerified bool
}

type ConnectionRequest struct {
	Endpoint       string
	Transport      TransportMode
	TLSProfile     string
	ServerName     string
	TrustReference string
}

type SearchRequest struct {
	BaseDN            string
	Login             string `json:"-"`
	Filter            string
	StableIDAttribute string
	GroupStrategy     GroupStrategy
	SizeLimit         uint8
	FollowReferrals   bool
}

type Entry struct {
	DN             string
	StableID       string
	GroupStableIDs []string
	Enabled        bool
}

func (entry Entry) DefensiveCopy() Entry {
	entry.GroupStableIDs = append([]string(nil), entry.GroupStableIDs...)
	return entry
}

func validEndpoint(config Configuration) bool {
	parsed, err := url.Parse(config.Endpoint)
	if err != nil || parsed.User != nil || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" ||
		parsed.Hostname() != config.ServerName || parsed.Port() == "" {
		return false
	}
	port, err := strconv.Atoi(parsed.Port())
	if err != nil || port < 1 || port > 65535 {
		return false
	}
	return (config.Transport == TransportLDAPS && parsed.Scheme == "ldaps") ||
		(config.Transport == TransportStartTLS && parsed.Scheme == "ldap")
}

func validDNSName(value string) bool {
	if value == "" || len(value) > 253 || value != strings.ToLower(value) || strings.HasSuffix(value, ".") || net.ParseIP(value) != nil {
		return false
	}
	labels := strings.Split(value, ".")
	if len(labels) < 2 {
		return false
	}
	for _, label := range labels {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, character := range label {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '-' {
				return false
			}
		}
	}
	return true
}

func validStableID(kind StableIDKind, value string) bool {
	switch kind {
	case StableEntryUUID, StableObjectGUID:
		return value != "00000000-0000-0000-0000-000000000000" && uuidPattern.MatchString(value)
	case StableObjectSID:
		return validSID(value)
	default:
		return false
	}
}

// ValidateStableIdentifier exposes the closed stable-identifier vocabulary to
// provider-management and governance adapters without exposing parser details.
func ValidateStableIdentifier(kind StableIDKind, value string) error {
	if !validStableID(kind, value) {
		return ErrInvalidContract
	}
	return nil
}

// DigestAuthenticationSource creates a purpose-separated, non-reversible
// correlation for pre-bind source throttling. Raw peer addresses never cross
// the directory admission boundary or enter durable audit.
func DigestAuthenticationSource(address netip.Addr) (string, error) {
	if !address.IsValid() {
		return "", ErrInvalidContract
	}
	hash := sha3.New384()
	_, _ = hash.Write([]byte("pqcscan:directory-authentication-source:v1\x00"))
	_, _ = hash.Write([]byte(address.Unmap().String()))
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func validSID(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) < 4 || len(parts) > 18 || parts[0] != "S" || parts[1] != "1" || !canonicalDecimal(parts[2], 48) {
		return false
	}
	for _, part := range parts[3:] {
		if !canonicalDecimal(part, 32) {
			return false
		}
	}
	return true
}

func canonicalDecimal(value string, bits int) bool {
	if value == "" || len(value) > 1 && value[0] == '0' {
		return false
	}
	_, err := strconv.ParseUint(value, 10, bits)
	return err == nil
}

func boundedText(value string, minimum, maximum int) bool {
	if len(value) < minimum || len(value) > maximum || !utf8.ValidString(value) || strings.TrimSpace(value) != value {
		return false
	}
	for _, character := range value {
		if unicode.IsControl(character) {
			return false
		}
	}
	return true
}

func canonicalTime(value time.Time) bool {
	return !value.IsZero() && value.Location() == time.UTC && value.Nanosecond() == 0
}
