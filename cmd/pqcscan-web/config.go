package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/example/pqcscan/internal/identityprovider/oidc"
	"github.com/example/pqcscan/internal/webaccess"
	"github.com/example/pqcscan/internal/webbff"
)

const (
	webConfigSchemaVersion = "1.1.0"
	maximumWebConfigBytes  = 1 << 20
	oidcIdentityProfile    = "oidc_authorization_code_pkce_v1"
	localIdentityProfile   = "local_password_evaluation_v1"
)

type fileConfig struct {
	SchemaVersion   string                  `json:"schema_version"`
	Mode            string                  `json:"mode"`
	IdentityProfile string                  `json:"identity_profile"`
	ListenAddress   string                  `json:"listen_address"`
	PublicOrigin    string                  `json:"public_origin"`
	Static          staticFileConfig        `json:"static"`
	TLS             serverTLSFileConfig     `json:"tls"`
	OIDC            oidcFileConfig          `json:"oidc"`
	ControlPlane    controlPlaneFileConfig  `json:"control_plane"`
	Governance      governanceFileConfig    `json:"governance"`
	LocalIdentity   localIdentityFileConfig `json:"local_identity"`
	Session         sessionFileConfig       `json:"session"`
}

type staticFileConfig struct {
	Directory         string `json:"directory"`
	MaximumFiles      int    `json:"maximum_files"`
	MaximumFileBytes  int64  `json:"maximum_file_bytes"`
	MaximumTotalBytes int64  `json:"maximum_total_bytes"`
}

type serverTLSFileConfig struct {
	CertificateFile string `json:"certificate_file"`
	PrivateKeyFile  string `json:"private_key_file"`
}

type oidcFileConfig struct {
	Issuer                     string   `json:"issuer,omitempty"`
	AuthorizationEndpoint      string   `json:"authorization_endpoint,omitempty"`
	TokenEndpoint              string   `json:"token_endpoint,omitempty"`
	JWKSURI                    string   `json:"jwks_uri,omitempty"`
	ClientID                   string   `json:"client_id,omitempty"`
	RedirectURI                string   `json:"redirect_uri,omitempty"`
	Scopes                     []string `json:"scopes,omitempty"`
	SupportedSigningAlgorithms []string `json:"supported_signing_algorithms,omitempty"`
	AuthenticationStrength     string   `json:"authentication_strength,omitempty"`
	ServerCAFile               string   `json:"server_ca_file,omitempty"`
	ServerName                 string   `json:"server_name,omitempty"`
	RequestTimeoutSeconds      int      `json:"request_timeout_seconds,omitempty"`
}

type controlPlaneFileConfig struct {
	BaseURL                string `json:"base_url"`
	OrganizationID         string `json:"organization_id"`
	AllowPlaintextLoopback bool   `json:"allow_plaintext_loopback"`
	ServerCAFile           string `json:"server_ca_file,omitempty"`
	ServerName             string `json:"server_name,omitempty"`
	RequestTimeoutSeconds  int    `json:"request_timeout_seconds"`
	MaximumBodyBytes       int64  `json:"maximum_body_bytes"`
}

type governanceFileConfig struct {
	ProviderSubject    string   `json:"provider_subject,omitempty"`
	ApplicationSubject string   `json:"application_subject,omitempty"`
	Roles              []string `json:"roles,omitempty"`
	RevocationVersion  uint64   `json:"revocation_version,omitempty"`
}

type localIdentityFileConfig struct {
	OrganizationID      string `json:"organization_id,omitempty"`
	FormTTLSeconds      int    `json:"form_ttl_seconds,omitempty"`
	MaximumPendingForms int    `json:"maximum_pending_forms,omitempty"`
	MaximumConcurrent   int    `json:"maximum_concurrent,omitempty"`
}

type sessionFileConfig struct {
	IntentTTLSeconds      int `json:"intent_ttl_seconds"`
	IdleTTLSeconds        int `json:"idle_ttl_seconds"`
	AbsoluteTTLSeconds    int `json:"absolute_ttl_seconds"`
	MaximumPendingIntents int `json:"maximum_pending_intents"`
	MaximumCustodyEntries int `json:"maximum_custody_entries"`
}

type runtimeSecrets struct {
	PostgresDSN               string
	OIDCClientSecret          webaccess.SensitiveValue
	ControlPlaneToken         webaccess.SensitiveValue
	PlatformControlPlaneToken webaccess.SensitiveValue
}

func loadConfig(path string) (fileConfig, error) {
	absolute, err := filepath.Abs(strings.TrimSpace(path))
	if err != nil || strings.TrimSpace(path) == "" {
		return fileConfig{}, errors.New("pqcscan-web config: resolve path")
	}
	info, err := os.Lstat(absolute)
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Size() < 1 || info.Size() > maximumWebConfigBytes || (runtime.GOOS != "windows" && info.Mode().Perm()&0o022 != 0) {
		return fileConfig{}, errors.New("pqcscan-web config: file must be bounded, regular, non-symlink and not group/other writable")
	}
	file, err := os.Open(absolute)
	if err != nil {
		return fileConfig{}, errors.New("pqcscan-web config: open file")
	}
	body, readErr := io.ReadAll(io.LimitReader(file, maximumWebConfigBytes+1))
	after, statErr := file.Stat()
	closeErr := file.Close()
	if readErr != nil || statErr != nil || closeErr != nil || int64(len(body)) > maximumWebConfigBytes || !os.SameFile(info, after) || info.Size() != after.Size() {
		return fileConfig{}, errors.New("pqcscan-web config: file changed during validation")
	}
	decoder := json.NewDecoder(bytes.NewReader(body))
	decoder.DisallowUnknownFields()
	var config fileConfig
	if err := decoder.Decode(&config); err != nil {
		return fileConfig{}, errors.New("pqcscan-web config: invalid JSON")
	}
	if err := decoder.Decode(&struct{}{}); !errors.Is(err, io.EOF) || validateFileConfig(config) != nil {
		return fileConfig{}, errors.New("pqcscan-web config: unsupported, unsafe or trailing configuration")
	}
	return config, nil
}

func loadRuntimeSecrets(config fileConfig) (runtimeSecrets, error) {
	dsn := strings.TrimSpace(os.Getenv("PQC_WEB_POSTGRES_DSN"))
	controlToken, controlErr := webaccess.NewSensitiveValue(strings.TrimSpace(os.Getenv("PQC_WEB_CONTROL_PLANE_BEARER")))
	platformToken, platformErr := webaccess.NewSensitiveValue(strings.TrimSpace(os.Getenv("PQC_WEB_PLATFORM_CONTROL_PLANE_BEARER")))
	if dsn == "" || controlErr != nil || platformErr != nil || len(controlToken.Reveal()) < 32 || len(platformToken.Reveal()) < 32 ||
		controlToken.Reveal() == platformToken.Reveal() {
		return runtimeSecrets{}, errors.New("pqcscan-web secrets: required evaluation custody is unavailable")
	}
	secrets := runtimeSecrets{PostgresDSN: dsn, ControlPlaneToken: controlToken, PlatformControlPlaneToken: platformToken}
	if config.IdentityProfile == oidcIdentityProfile {
		oidcSecret, err := webaccess.NewSensitiveValue(strings.TrimSpace(os.Getenv("PQC_WEB_OIDC_CLIENT_SECRET")))
		if err != nil {
			return runtimeSecrets{}, errors.New("pqcscan-web secrets: required evaluation custody is unavailable")
		}
		secrets.OIDCClientSecret = oidcSecret
	} else if config.IdentityProfile != localIdentityProfile {
		return runtimeSecrets{}, errors.New("pqcscan-web secrets: identity profile unavailable")
	}
	return secrets, nil
}

func validateFileConfig(config fileConfig) error {
	if config.SchemaVersion != webConfigSchemaVersion || config.Mode != string(webaccess.ModeEvaluation) || validateLoopbackListener(config.ListenAddress) != nil ||
		(config.IdentityProfile != oidcIdentityProfile && config.IdentityProfile != localIdentityProfile) {
		return webaccess.ErrInvalidContract
	}
	public, err := url.Parse(config.PublicOrigin)
	if err != nil || public.Scheme != "https" || public.Host != config.ListenAddress || public.User != nil || public.Path != "" || public.RawQuery != "" || public.Fragment != "" || public.String() != config.PublicOrigin {
		return webaccess.ErrInvalidContract
	}
	if strings.TrimSpace(config.Static.Directory) == "" || !filepath.IsAbs(config.Static.Directory) || filepath.Clean(config.Static.Directory) != config.Static.Directory ||
		config.Static.MaximumFiles < 1 || config.Static.MaximumFiles > 2048 || config.Static.MaximumFileBytes < 1024 || config.Static.MaximumFileBytes > 16<<20 ||
		config.Static.MaximumTotalBytes < config.Static.MaximumFileBytes || config.Static.MaximumTotalBytes > 64<<20 {
		return webaccess.ErrInvalidContract
	}
	if !allNonEmpty(config.TLS.CertificateFile, config.TLS.PrivateKeyFile) {
		return webaccess.ErrInvalidContract
	}
	if !allCleanAbsolute(config.TLS.CertificateFile, config.TLS.PrivateKeyFile) {
		return webaccess.ErrInvalidContract
	}
	if config.ControlPlane.OrganizationID == "" || config.ControlPlane.RequestTimeoutSeconds < 1 || config.ControlPlane.RequestTimeoutSeconds > 30 ||
		config.ControlPlane.MaximumBodyBytes < 1024 || config.ControlPlane.MaximumBodyBytes > webbff.MaximumDashboardResponseBytes || validateControlPlaneURL(config.ControlPlane) != nil {
		return webaccess.ErrInvalidContract
	}
	policy := webaccess.SessionPolicy{IdleTTL: seconds(config.Session.IdleTTLSeconds), AbsoluteTTL: seconds(config.Session.AbsoluteTTLSeconds)}
	if webaccess.ValidateSessionPolicy(policy) != nil {
		return webaccess.ErrInvalidContract
	}
	if config.IdentityProfile == oidcIdentityProfile {
		if !allNonEmpty(config.OIDC.ServerCAFile, config.OIDC.ServerName) || !allCleanAbsolute(config.OIDC.ServerCAFile) ||
			config.OIDC.RedirectURI != config.PublicOrigin+webbff.CallbackPath || config.OIDC.RequestTimeoutSeconds < 1 || config.OIDC.RequestTimeoutSeconds > 30 ||
			!zeroLocalIdentity(config.LocalIdentity) {
			return webaccess.ErrInvalidContract
		}
		strength, err := authenticationStrength(config.OIDC.AuthenticationStrength)
		if err != nil {
			return err
		}
		dummySecret, _ := webaccess.NewSensitiveValue("validation-only")
		if validateOIDCShape(config.OIDC, dummySecret, strength) != nil {
			return webaccess.ErrInvalidContract
		}
		roles, err := parseRoles(config.Governance.Roles)
		if err != nil || config.Governance.RevocationVersion == 0 || config.Governance.ProviderSubject == "" || config.Governance.ApplicationSubject == "" {
			return webaccess.ErrInvalidContract
		}
		principal := webaccess.GovernedPrincipal{OrganizationID: config.ControlPlane.OrganizationID, Subject: config.Governance.ApplicationSubject, Roles: roles, RevocationVersion: config.Governance.RevocationVersion}
		if webaccess.ValidateGovernedPrincipal(principal) != nil || config.Session.IntentTTLSeconds < 60 || config.Session.IntentTTLSeconds > 600 ||
			config.Session.MaximumPendingIntents < 1 || config.Session.MaximumPendingIntents > 4096 || config.Session.MaximumCustodyEntries < 1 || config.Session.MaximumCustodyEntries > 4096 {
			return webaccess.ErrInvalidContract
		}
	} else {
		if !zeroOIDC(config.OIDC) || !zeroGovernance(config.Governance) || config.LocalIdentity.OrganizationID != config.ControlPlane.OrganizationID ||
			webaccess.ValidateOrganizationID(config.LocalIdentity.OrganizationID) != nil || config.LocalIdentity.FormTTLSeconds < 60 || config.LocalIdentity.FormTTLSeconds > 600 ||
			config.LocalIdentity.MaximumPendingForms < 1 || config.LocalIdentity.MaximumPendingForms > 4096 || config.LocalIdentity.MaximumConcurrent < 1 || config.LocalIdentity.MaximumConcurrent > 64 ||
			config.Session.IntentTTLSeconds != 0 || config.Session.MaximumPendingIntents != 0 || config.Session.MaximumCustodyEntries != 0 {
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

func zeroLocalIdentity(value localIdentityFileConfig) bool {
	return value == (localIdentityFileConfig{})
}

func zeroGovernance(value governanceFileConfig) bool {
	return value.ProviderSubject == "" && value.ApplicationSubject == "" && len(value.Roles) == 0 && value.RevocationVersion == 0
}

func zeroOIDC(value oidcFileConfig) bool {
	return value.Issuer == "" && value.AuthorizationEndpoint == "" && value.TokenEndpoint == "" && value.JWKSURI == "" && value.ClientID == "" &&
		value.RedirectURI == "" && len(value.Scopes) == 0 && len(value.SupportedSigningAlgorithms) == 0 && value.AuthenticationStrength == "" &&
		value.ServerCAFile == "" && value.ServerName == "" && value.RequestTimeoutSeconds == 0
}

func validateOIDCShape(config oidcFileConfig, secret webaccess.SensitiveValue, strength webaccess.AuthenticationStrength) error {
	shape := oidc.Config{Name: oidc.AdapterName, Issuer: config.Issuer, AuthorizationEndpoint: config.AuthorizationEndpoint,
		TokenEndpoint: config.TokenEndpoint, JWKSURI: config.JWKSURI, ClientID: config.ClientID, ClientSecret: secret,
		RedirectURI: config.RedirectURI, Scopes: append([]string(nil), config.Scopes...), SupportedSigningAlgorithms: append([]string(nil), config.SupportedSigningAlgorithms...), Strength: strength}
	// The provider performs the authoritative endpoint validation at construction.
	if shape.Name == "" || !exactHTTPSURL(shape.Issuer, true) || !exactHTTPSURL(shape.AuthorizationEndpoint, false) || !exactHTTPSURL(shape.TokenEndpoint, false) || !exactHTTPSURL(shape.JWKSURI, false) || !exactHTTPSURL(shape.RedirectURI, false) || shape.ClientID == "" ||
		len(shape.Scopes) < 1 || len(shape.Scopes) > 32 || !sort.StringsAreSorted(shape.Scopes) || len(shape.SupportedSigningAlgorithms) < 1 || len(shape.SupportedSigningAlgorithms) > 8 || !sort.StringsAreSorted(shape.SupportedSigningAlgorithms) {
		return webaccess.ErrInvalidContract
	}
	if !containsExact(shape.Scopes, "openid") || duplicates(shape.Scopes) || duplicates(shape.SupportedSigningAlgorithms) {
		return webaccess.ErrInvalidContract
	}
	for _, algorithm := range shape.SupportedSigningAlgorithms {
		switch algorithm {
		case "EdDSA", "ES256", "PS256", "RS256":
		default:
			return webaccess.ErrInvalidContract
		}
	}
	return nil
}

func validateLoopbackListener(value string) error {
	host, rawPort, err := net.SplitHostPort(value)
	port, portErr := strconv.Atoi(rawPort)
	if err != nil || portErr != nil || host != "127.0.0.1" || port < 1 || port > 65535 {
		return webaccess.ErrInvalidContract
	}
	return nil
}

func validateControlPlaneURL(config controlPlaneFileConfig) error {
	parsed, err := url.Parse(config.BaseURL)
	if err != nil || parsed.User != nil || parsed.Host == "" || parsed.Path != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.String() != config.BaseURL {
		return webaccess.ErrInvalidContract
	}
	switch parsed.Scheme {
	case "http":
		if !config.AllowPlaintextLoopback || parsed.Hostname() != "127.0.0.1" || config.ServerCAFile != "" || config.ServerName != "" {
			return webaccess.ErrInvalidContract
		}
	case "https":
		if config.AllowPlaintextLoopback || !allCleanAbsolute(config.ServerCAFile) || config.ServerName == "" {
			return webaccess.ErrInvalidContract
		}
	default:
		return webaccess.ErrInvalidContract
	}
	return nil
}

func authenticationStrength(value string) (webaccess.AuthenticationStrength, error) {
	strength := webaccess.AuthenticationStrength(value)
	switch strength {
	case webaccess.StrengthAAL1, webaccess.StrengthAAL2, webaccess.StrengthAAL3:
		return strength, nil
	default:
		return "", webaccess.ErrInvalidContract
	}
}

func parseRoles(values []string) ([]webaccess.Role, error) {
	if len(values) < 1 || len(values) > 6 || !sort.StringsAreSorted(values) {
		return nil, webaccess.ErrInvalidContract
	}
	roles := make([]webaccess.Role, len(values))
	for index, value := range values {
		roles[index] = webaccess.Role(value)
	}
	if webaccess.ValidateRoles(roles) != nil {
		return nil, webaccess.ErrInvalidContract
	}
	return roles, nil
}

func allNonEmpty(values ...string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == "" {
			return false
		}
	}
	return true
}

func allCleanAbsolute(values ...string) bool {
	for _, value := range values {
		if strings.TrimSpace(value) == "" || !filepath.IsAbs(value) || filepath.Clean(value) != value {
			return false
		}
	}
	return true
}

func exactHTTPSURL(value string, issuer bool) bool {
	parsed, err := url.Parse(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == "" && (!issuer || parsed.RawQuery == "") && parsed.String() == value
}

func containsExact(values []string, value string) bool {
	index := sort.SearchStrings(values, value)
	return index < len(values) && values[index] == value
}

func duplicates(values []string) bool {
	for index := 1; index < len(values); index++ {
		if values[index] == values[index-1] {
			return true
		}
	}
	return false
}

func seconds(value int) time.Duration { return time.Duration(value) * time.Second }
