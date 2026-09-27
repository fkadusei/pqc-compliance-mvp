// Package cryptoagility owns the versioned inventory and replacement contract
// for cryptography used by PQCScan itself. It does not describe algorithms
// merely discovered in customer assets and it never makes algorithms
// tenant-selectable.
package cryptoagility

import (
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

const SchemaVersion = "1.1.0"

type Authority string

const (
	AuthorityProduct    Authority = "product-controlled"
	AuthorityProtocol   Authority = "protocol-required"
	AuthorityDeployment Authority = "deployment-governed"
	AuthorityPlatform   Authority = "platform-provided"
)

type Selection string

const (
	SelectionServer     Selection = "server-profile"
	SelectionProtocol   Selection = "provider-protocol"
	SelectionDeployment Selection = "deployment-profile"
	SelectionPlatform   Selection = "platform-contract"
)

type AlgorithmState string

const (
	StateIssueActive         AlgorithmState = "issue-active"
	StateVerifyCompatibility AlgorithmState = "verify-compatibility"
	StateProviderRequired    AlgorithmState = "provider-required"
	StateDeploymentActive    AlgorithmState = "deployment-active"
	StatePlatformRequired    AlgorithmState = "platform-required"
)

type Algorithm struct {
	ID       string
	State    AlgorithmState
	Standard string
	Role     string
}

type UseCase struct {
	ID                  string
	Purpose             string
	Owner               string
	Authority           Authority
	Selection           Selection
	ProfileVersion      string
	SchemaBinding       string
	ReplacementBoundary string
	MigrationPlan       string
	Algorithms          []Algorithm
	SourceFiles         []string
	OperationalSources  []string
	CryptoImports       []string
	TenantSelectable    bool
	UnknownBehavior     string
	Fallback            string
}

type Catalog struct {
	SchemaVersion string
	UseCases      []UseCase
}

var tokenPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+:/-]{0,127}$`)

var (
	contentDigestImports           = []string{"crypto/sha256", "crypto/sha3", "crypto/sha512", "crypto/subtle"}
	resultImports                  = []string{"crypto/ed25519", "crypto/rand", "crypto/sha256", "crypto/sha3", "crypto/x509", "crypto/x509/pkix", "github.com/cloudflare/circl/sign/mldsa/mldsa65"}
	githubAppImports               = []string{"crypto", "crypto/rand", "crypto/rsa", "crypto/sha256", "crypto/subtle", "crypto/x509"}
	webhookImports                 = []string{"crypto/hmac", "crypto/sha256"}
	transportImports               = []string{"crypto", "crypto/tls", "crypto/x509", "crypto/x509/pkix"}
	fingerprintImports             = []string{"crypto/sha512", "crypto/subtle", "crypto/tls", "crypto/x509"}
	staticAuthImports              = []string{"crypto/sha256", "crypto/subtle"}
	randomImports                  = []string{"crypto/rand"}
	gitObjectImports               = []string{"crypto/sha1", "crypto/sha256"}
	certificateImports             = []string{"crypto/ecdsa", "crypto/ed25519", "crypto/rsa", "crypto/sha256", "crypto/tls", "crypto/x509"}
	credentialFingerprintImports   = []string{"crypto/sha3", "crypto/subtle"}
	browserSessionImports          = []string{"crypto/rand", "crypto/sha3", "crypto/subtle"}
	browserIdentityImports         = []string{"crypto/rand", "crypto/sha256", "crypto/subtle"}
	samlBrokerImports              = []string{"crypto/ecdsa", "crypto/rsa", "crypto/x509", "github.com/crewjam/saml"}
	directoryTransportImports      = []string{"crypto/tls", "crypto/x509"}
	directorySourceImports         = []string{"crypto/sha3"}
	browserTransportImports        = []string{"crypto/sha512", "crypto/tls", "crypto/x509"}
	localPasswordImports           = []string{"crypto/rand", "crypto/sha3", "crypto/subtle", "golang.org/x/crypto/argon2"}
	productionLocalPasswordImports = []string{"crypto/rand", "crypto/sha3", "crypto/subtle", "golang.org/x/crypto/argon2"}
)

// Current returns a defensive copy of the reviewed catalog. New cryptographic
// use cases must be added here before source code importing a cryptographic
// implementation can pass the repository gate.
func Current() Catalog {
	return cloneCatalog(currentCatalog)
}

var currentCatalog = Catalog{SchemaVersion: SchemaVersion, UseCases: []UseCase{
	{
		ID: "immutable-content-digest", Purpose: "Algorithm-labelled identity for immutable control-plane and local content",
		Owner: "internal/contentdigest", Authority: AuthorityProduct, Selection: SelectionServer, ProfileVersion: "digest-registry-v1",
		SchemaBinding: "<algorithm>:<lowercase-hex>", ReplacementBoundary: "internal/contentdigest.Algorithm closed registry",
		MigrationPlan: "register and dual-verify a reviewed successor, activate it server-side for new identities, retain bounded legacy verification, then retire issuance",
		Algorithms: []Algorithm{{ID: "SHA3-384", State: StateIssueActive, Standard: "FIPS 202", Role: "new content identity"},
			{ID: "SHA-256", State: StateVerifyCompatibility, Standard: "FIPS 180-4", Role: "legacy and protocol compatibility"},
			{ID: "SHA-384", State: StateVerifyCompatibility, Standard: "FIPS 180-4", Role: "reviewed migration compatibility"},
			{ID: "SHA3-512", State: StateVerifyCompatibility, Standard: "FIPS 202", Role: "reviewed migration compatibility"}},
		SourceFiles: []string{"internal/contentdigest/digest.go", "internal/scanner/repository/repository.go",
			"internal/enrollment/trust_projection.go",
			"internal/storage/postgres/collector_credential_revocation.go", "internal/storage/postgres/credential_revocation.go",
			"internal/storage/postgres/migrations.go", "internal/storage/postgres/store.go", "internal/storage/sqlite/sqlite.go",
			"internal/worker/file_outbox.go"},
		CryptoImports:   contentDigestImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "runner-result-authentication", Purpose: "Lease-bound all-of authentication of native scan results",
		Owner: "internal/execution and internal/worker", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "ML-DSA-65+Ed25519-v1", SchemaBinding: "hybrid result submission 1.1.0, result envelopes 1.0.0/1.1.0, and lease signer descriptors",
		ReplacementBoundary: "versioned execution signature profile plus ResultCustodyKey adapters",
		MigrationPlan:       "add a new all-of profile and key descriptors, dual-accept under server compatibility, stop new v1 leases, then retire v1 verification after retention bounds",
		Algorithms: []Algorithm{{ID: "ML-DSA-65+Ed25519-v1", State: StateIssueActive, Standard: "FIPS 204 plus RFC 8032", Role: "current hybrid result profile"},
			{ID: "Ed25519-v1", State: StateVerifyCompatibility, Standard: "RFC 8032", Role: "legacy receipt verification only"}},
		SourceFiles: []string{"cmd/pqcscan-worker/main.go", "internal/execution/authentication.go", "internal/execution/hybrid_authentication.go",
			"internal/keyprovider/awskms/key.go", "internal/keyprovider/fips204/external_mu.go", "internal/keyprovider/gcpkms/key.go",
			"internal/worker/custody_signer.go", "internal/worker/file_credentials.go", "internal/worker/signer.go"},
		CryptoImports:   resultImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "github-app-authentication", Purpose: "GitHub App JWT authentication isolated from scan workers and result security",
		Owner: "internal/credentialbroker and internal/keyprovider/awskmsapp", Authority: AuthorityProtocol, Selection: SelectionProtocol, ProfileVersion: "github-app-jwt-v1",
		SchemaBinding: "JWT alg RS256 with bounded iss/iat/exp plus broker custody configuration 4.0.0/2.0.0", ReplacementBoundary: "AppDigestSigner custody interface and provider adapter",
		MigrationPlan: "add a provider-supported successor adapter and explicit profile, qualify dual credentials, switch the governed integration, then remove RS256 when GitHub permits",
		Algorithms:    []Algorithm{{ID: "RSASSA-PKCS1-v1_5-SHA-256", State: StateProviderRequired, Standard: "GitHub App protocol", Role: "provider authentication only"}},
		SourceFiles:   []string{"internal/credentialbroker/app_jwt.go", "internal/keyprovider/awskmsapp/signer.go"}, CryptoImports: githubAppImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "github-webhook-authentication", Purpose: "Authenticate exact GitHub webhook bytes before tenant admission",
		Owner: "internal/discovery", Authority: AuthorityProtocol, Selection: SelectionProtocol, ProfileVersion: "github-webhook-sha256-v1",
		SchemaBinding: "X-Hub-Signature-256 sha256=<hex>", ReplacementBoundary: "provider-neutral discovery adapter selected by governed integration",
		MigrationPlan: "add and qualify a provider-supported successor adapter, overlap versioned secret references only inside the bounded window, then disable the old adapter",
		Algorithms:    []Algorithm{{ID: "HMAC-SHA-256", State: StateProviderRequired, Standard: "GitHub webhook protocol", Role: "provider event authentication"}},
		SourceFiles:   []string{"internal/discovery/github.go"}, CryptoImports: webhookImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "workload-transport", Purpose: "Mutual authentication and encryption between PQCScan workloads",
		Owner: "internal/transporttls", Authority: AuthorityDeployment, Selection: SelectionDeployment, ProfileVersion: "workload-tls13-v1",
		SchemaBinding: "TLS 1.3 plus exact SPIFFE role, client/server identity and certificate lifecycle; worker schema 2.0.0 and broker schema 5.0.0", ReplacementBoundary: "transporttls lifecycle sources and versioned deployment identity profile",
		MigrationPlan: "introduce a reviewed transport profile, overlap trust and enrollment, require both peer directions to qualify, activate per deployment, then retire the prior profile",
		Algorithms: []Algorithm{{ID: "TLS-1.3", State: StateDeploymentActive, Standard: "RFC 8446", Role: "transport protocol"},
			{ID: "ECDSA-P384-SHA384", State: StateDeploymentActive, Standard: "FIPS 186-5 and RFC 8446", Role: "current workload certificate profile"}},
		SourceFiles: []string{"cmd/pqcscan-api/main.go", "cmd/pqcscan-collector-broker/main.go", "cmd/pqcscan-credential-broker/main.go", "internal/controlplane/mtls.go",
			"internal/controlplane/mtls_lifecycle.go", "internal/credentialbroker/collector.go", "internal/credentialbroker/collector_peer.go",
			"internal/credentialbroker/server.go", "internal/credentialbroker/worker_peer.go",
			"internal/transporttls/config.go", "internal/transporttls/lifecycle.go", "internal/transporttls/preflight.go", "internal/transporttls/revocation.go"},
		CryptoImports:   transportImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "workload-enrollment-fingerprint", Purpose: "Exact public-certificate enrollment identity during workload authorization",
		Owner: "internal/controlplane and internal/enrollment", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "certificate-sha384-v1", SchemaBinding: "workload identity schema 1.0.0 certificate_sha384",
		ReplacementBoundary: "versioned workload identity schema and authenticator/projector registry",
		MigrationPlan:       "add an algorithm-labelled schema v2 fingerprint, publish bounded dual fingerprints, dual-read during rollout, stop v1 publication, then retire v1 after fleet convergence",
		Algorithms:          []Algorithm{{ID: "SHA-384", State: StateIssueActive, Standard: "FIPS 180-4", Role: "current certificate DER fingerprint"}},
		SourceFiles:         []string{"internal/controlplane/mtls.go", "internal/enrollment/projector.go", "internal/enrollment/trust_projection.go"}, CryptoImports: fingerprintImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "local-static-credential-digest", Purpose: "Constant-time comparison of evaluation bearer credentials without storing plaintext",
		Owner: "internal/controlplane", Authority: AuthorityProduct, Selection: SelectionServer, ProfileVersion: "static-token-digest-v1",
		SchemaBinding: "in-memory SHA-256 digest", ReplacementBoundary: "static authenticator adapter isolated from production OIDC",
		MigrationPlan: "replace the evaluation adapter with OIDC; if retained for local use, add a versioned digest field and dual-read migration before changing the digest",
		Algorithms:    []Algorithm{{ID: "SHA-256", State: StateIssueActive, Standard: "FIPS 180-4", Role: "evaluation token digest"}},
		SourceFiles:   []string{"internal/controlplane/auth.go"}, CryptoImports: staticAuthImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "provider-credential-fingerprint", Purpose: "One-way correlation of short-lived provider credential issuance and cleanup without retaining bearer material",
		Owner: "internal/providerauth and internal/storage/postgres", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "repository-credential-fingerprint-v1", SchemaBinding: "repository credential lifecycle 1.0.0 and PostgreSQL migration 024",
		ReplacementBoundary: "algorithm-labelled providerauth credential lifecycle profile and append-only ledger",
		MigrationPlan:       "add a reviewed successor-labelled fingerprint field, dual-read unresolved records for at most the provider lifetime, issue only the successor, then retire v1 after every earlier credential expires",
		Algorithms:          []Algorithm{{ID: "SHA3-384", State: StateIssueActive, Standard: "FIPS 202", Role: "secret-free provider credential correlation"}},
		SourceFiles:         []string{"internal/providerauth/lifecycle.go"}, CryptoImports: credentialFingerprintImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "secure-randomness", Purpose: "Unpredictable identifiers, capabilities, jitter, development keys, and browser/server idempotency material",
		Owner: "control-plane, worker, controller, and private frontend runtime", Authority: AuthorityPlatform, Selection: SelectionPlatform,
		ProfileVersion: "os-csprng-v1", SchemaBinding: "fixed-size bounded random values", ReplacementBoundary: "reviewed entropy-source seams per owning package",
		MigrationPlan: "introduce injected approved entropy providers where deterministic qualification or platform policy requires them; never fall back to non-cryptographic randomness",
		Algorithms:    []Algorithm{{ID: "OS-CSPRNG", State: StatePlatformRequired, Standard: "Go crypto/rand and browser Web Crypto platform contracts", Role: "entropy source"}},
		SourceFiles: []string{"cmd/pqcscan-controller/main.go", "cmd/pqcscan-worker/main.go", "internal/controlplane/server.go",
			"internal/storage/postgres/collector_runs.go", "internal/storage/postgres/store.go"},
		OperationalSources: []string{"web/apps/provider-admin/src/api.ts"},
		CryptoImports:      randomImports,
		UnknownBehavior:    "fail-closed", Fallback: "none",
	},
	{
		ID: "browser-session-correlation", Purpose: "Issue domain-separated opaque browser session, login binding, local form/user activation, provider mutation, OAuth state, OIDC nonce, and CSRF correlation values",
		Owner: "internal/webaccess", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "opaque-random-sha3-384-v1", SchemaBinding: "web access contract 1.0.0 CorrelationDigest",
		ReplacementBoundary: "versioned webaccess correlation profile and bounded live-session verification",
		MigrationPlan:       "register and qualify a successor-labelled correlation profile, issue only the successor after activation, dual-verify existing correlations for no longer than their absolute lifetime, then reject v1 without fallback",
		Algorithms: []Algorithm{{ID: "OS-CSPRNG", State: StatePlatformRequired, Standard: "Go crypto/rand platform contract", Role: "256-bit opaque bearer material"},
			{ID: "SHA3-384", State: StateIssueActive, Standard: "FIPS 202", Role: "domain-separated non-bearer correlation digest"}},
		SourceFiles: []string{"internal/webaccess/crypto.go"}, CryptoImports: browserSessionImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "browser-identity-protocol", Purpose: "Authenticate browser users through the server-side OIDC-native identity boundary",
		Owner: "internal/webaccess and future pqcscan-web", Authority: AuthorityProtocol, Selection: SelectionProtocol,
		ProfileVersion: "oidc-code-pkce-s256-v1", SchemaBinding: "web access contract 1.0.0 IdentityProvider",
		ReplacementBoundary: "provider-neutral identity adapter and versioned BFF authentication profile",
		MigrationPlan:       "add and qualify a successor provider protocol/profile, bind it to governed provider configuration, overlap sessions only within their absolute lifetime, revoke the old provider and profile, then remove it without implicit or evaluation fallback",
		Algorithms: []Algorithm{
			{ID: "OIDC-CODE", State: StateProviderRequired, Standard: "OpenID Connect Core authorization code flow", Role: "browser user federation protocol"},
			{ID: "PKCE-S256", State: StateProviderRequired, Standard: "RFC 7636 S256 with 256-bit OS-CSPRNG verifier", Role: "authorization-code request binding"},
			{ID: "OIDC-ID-TOKEN-JWS", State: StateProviderRequired, Standard: "OpenID Connect Core and provider-approved asymmetric JWS algorithm", Role: "issuer/audience/subject/nonce authentication"},
		},
		SourceFiles: []string{"internal/webaccess/pkce.go", "internal/identityprovider/oidc/provider.go"}, CryptoImports: browserIdentityImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "saml-broker-identity-protocol", Purpose: "Validate SAML 2.0 assertions at an isolated service-provider boundary and project the governed federated proof contract",
		Owner: "internal/identityprovider/samlbroker", Authority: AuthorityProtocol, Selection: SelectionProtocol,
		ProfileVersion: "saml2-post-xmlsig-oidc-broker-v1", SchemaBinding: "federated proof 1.0.0 SAML_BROKERED_TO_OIDC adapter",
		ReplacementBoundary: "provider-neutral federatedproof.Authenticator plus separately governed SAML broker adapter",
		MigrationPlan:       "add and qualify a successor SAML/OIDC broker profile with exact metadata and trust, overlap only bounded broker sessions, activate the successor server-side, revoke the old provider configuration and certificate, then remove it without direct-SAML or evaluation fallback",
		Algorithms: []Algorithm{
			{ID: "SAML-2.0-HTTP-POST", State: StateProviderRequired, Standard: "OASIS SAML 2.0 Web Browser SSO Profile", Role: "SP-initiated assertion delivery"},
			{ID: "XMLDSIG-ASYMMETRIC-SHA2", State: StateProviderRequired, Standard: "XML Signature with RSA/ECDSA SHA-256/384/512 and exclusive canonicalization", Role: "IdP response/assertion authentication"},
			{ID: "OPAQUE-BROKER-CODE", State: StateIssueActive, Standard: "PQCScan opaque-random-sha3-384-v1 purpose separation", Role: "one-use SAML-to-broker callback handoff"},
		},
		SourceFiles: []string{"internal/identityprovider/samlbroker/broker.go"}, CryptoImports: samlBrokerImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "directory-identity-protocol", Purpose: "Authenticate direct LDAP and Active Directory identities over a server-authenticated confidential directory channel",
		Owner: "internal/identityprovider/directory and future concrete directory transport adapters", Authority: AuthorityProtocol, Selection: SelectionProtocol,
		ProfileVersion: "directory-tls-server-auth-v1", SchemaBinding: "directory identity contract 1.0.0",
		ReplacementBoundary: "provider-neutral directory Transport and Connection interfaces plus versioned identity profile",
		MigrationPlan:       "qualify a successor directory transport profile, activate it server-side with exact trust and custody references, bound any connection overlap, revoke prior sessions, then remove the old profile without plaintext, endpoint, or provider fallback",
		Algorithms: []Algorithm{
			{ID: "TLS-1.2-OR-NEWER", State: StateProviderRequired, Standard: "RFC 5246/RFC 8446 plus RFC 4513 LDAP TLS establishment", Role: "directory confidentiality, integrity, and server authentication"},
			{ID: "AD-LDAP-CHANNEL-BINDING", State: StateProviderRequired, Standard: "Microsoft LDAP channel binding requirements", Role: "direct Active Directory TLS session binding"},
			{ID: "ECDSA-P384-SHA-384", State: StateIssueActive, Standard: "FIPS 186-5", Role: "disposable OpenLDAP qualification CA and server certificate only"},
			{ID: "SHA-512-CRYPT", State: StateIssueActive, Standard: "evaluation fixture only", Role: "disposable random OpenLDAP test-password verifier only"},
		},
		SourceFiles: []string{
			"internal/identityprovider/directory/ldap_transport.go",
			"internal/thirdparty/go-ldap-v3/conn.go",
		},
		OperationalSources: []string{"scripts/test-local-openldap.sh"}, CryptoImports: directoryTransportImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "directory-authentication-source-correlation", Purpose: "Correlate a direct network peer for pre-bind directory authentication throttling without retaining its raw address",
		Owner: "internal/identityprovider/directory and private directory-test handlers", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "directory-source-sha3-384-v1", SchemaBinding: "directory authentication source digest 1.0.0",
		ReplacementBoundary: "directory.DigestAuthenticationSource and admission-store digest schema",
		MigrationPlan:       "add a labelled successor digest, dual-read only within the bounded throttle window, activate successor issuance server-side, expire v1 throttle rows, then remove v1 without unlabelled fallback",
		Algorithms:          []Algorithm{{ID: "SHA3-384", State: StateIssueActive, Standard: "FIPS 202", Role: "purpose-separated peer correlation for pre-bind throttling"}},
		SourceFiles:         []string{"internal/identityprovider/directory/contract.go"}, CryptoImports: directorySourceImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "browser-authentication-intent-custody", Purpose: "Protect one-use OIDC or SAML nonce and PKCE verifier material outside PostgreSQL metadata",
		Owner: "internal/authintent/production and deployment AuthenticationIntentMaterialCustody adapters", Authority: AuthorityDeployment, Selection: SelectionDeployment,
		ProfileVersion: "auth-intent-custody-v1", SchemaBinding: "web authentication intent custody contract and PostgreSQL migrations 082-083",
		ReplacementBoundary: "provider-neutral AuthenticationIntentMaterialCustody with exact scoped PostgreSQL lifecycle and no-fallback selection",
		MigrationPlan:       "qualify a successor custody profile, drain or expire all READY intents under the prior profile, activate the successor per deployment, reconcile and destroy prior material, then remove prior issuance without accepting legacy or evaluation fallback",
		Algorithms:          []Algorithm{{ID: "APPROVED-SECRET-CUSTODY", State: StateDeploymentActive, Standard: "deployment-approved KMS/HSM/Vault envelope or opaque custody profile", Role: "nonce and PKCE verifier confidentiality, integrity and one-use release"}},
		SourceFiles:         []string{"internal/storage/postgres/authentication_intents.go"},
		CryptoImports:       []string{"crypto/subtle"},
		UnknownBehavior:     "fail-closed", Fallback: "none",
	},
	{
		ID: "browser-session-token-custody", Purpose: "Keep identity-provider access and refresh token bodies outside the browser and session metadata",
		Owner: "internal/sessioncustody/production and deployment SessionTokenMaterialCustody adapters", Authority: AuthorityDeployment, Selection: SelectionDeployment,
		ProfileVersion: "session-token-custody-v1", SchemaBinding: "web access token custody contract and PostgreSQL migrations 084-085",
		ReplacementBoundary: "production TokenCustody coordinator plus provider-neutral SessionTokenMaterialCustody with exact scoped no-fallback selection",
		MigrationPlan:       "add and qualify a successor custody profile, rewrap or reauthenticate bounded active sessions under explicit server authority, activate the successor, revoke and destroy old references, then remove the adapter without plaintext or development fallback",
		Algorithms:          []Algorithm{{ID: "APPROVED-SECRET-CUSTODY", State: StateDeploymentActive, Standard: "deployment-approved KMS/HSM/Vault envelope or opaque custody profile", Role: "identity-provider token confidentiality and integrity"}},
		UnknownBehavior:     "fail-closed", Fallback: "none",
	},
	{
		ID: "vault-web-material-custody", Purpose: "Encrypt and retain browser authentication-intent and identity-provider token material outside PQCScan persistence",
		Owner: "internal/materialcustody/vaulttransitkv", Authority: AuthorityDeployment, Selection: SelectionDeployment,
		ProfileVersion: "vault-transit-aes256-gcm96-kvv2-v1", SchemaBinding: "Vault web material envelope 1.0.0 and D2/D3 material-custody contracts",
		ReplacementBoundary: "provider-neutral AuthenticationIntentMaterialCustody and SessionTokenMaterialCustody interfaces plus one exact deployment adapter",
		MigrationPlan:       "add and qualify a successor algorithm-labelled custody adapter, stop new writes to v1, rewrap bounded live session ciphertext or require reauthentication, drain one-use intents, activate the successor per deployment, verify deletion of v1 KV metadata and revoke the old Vault role/key policy without unlabelled or development fallback",
		Algorithms: []Algorithm{
			{ID: "TLS-1.3", State: StateDeploymentActive, Standard: "RFC 8446", Role: "Vault server authentication, confidentiality and certificate-authenticated workload transport"},
			{ID: "X.509-CERT-AUTH", State: StateProviderRequired, Standard: "Vault certificate auth method", Role: "short-lived Vault token issuance without a configured static token"},
			{ID: "AES-256-GCM-96", State: StateDeploymentActive, Standard: "FIPS 197 and NIST SP 800-38D through Vault Transit aes256-gcm96", Role: "confidentiality and exact-authority AAD integrity"},
			{ID: "VAULT-KV-V2-CAS", State: StateProviderRequired, Standard: "HashiCorp Vault KV v2 API", Role: "create-only ciphertext retention and permanent metadata/version deletion"},
		},
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "browser-transport", Purpose: "Encrypt and authenticate the same-origin browser-to-BFF transport",
		Owner: "cmd/pqcscan-web, internal/webdelivery and internal/transporttls", Authority: AuthorityDeployment, Selection: SelectionDeployment,
		ProfileVersion: "browser-tls13-x509-v1", SchemaBinding: "pqcscan-web configuration 1.1.0 direct TLS plus ADR 0205 gateway peer schema 1.0.0",
		ReplacementBoundary: "transporttls browser server/root-client provider boundary plus versioned deployment profile",
		MigrationPlan:       "introduce and qualify a successor browser transport/certificate profile, overlap browser trust and listener compatibility, activate per deployment, then retire the prior profile without protocol downgrade",
		Algorithms: []Algorithm{{ID: "TLS-1.3", State: StateDeploymentActive, Standard: "RFC 8446", Role: "browser, authenticated gateway and identity/control dependency transport"},
			{ID: "X.509-SERVER-CERTIFICATE-PROFILE", State: StateDeploymentActive, Standard: "RFC 5280 plus deployment-approved browser certificate policy", Role: "current server authentication compatibility profile"},
			{ID: "X.509-CLIENT-CERTIFICATE-PROFILE", State: StateDeploymentActive, Standard: "RFC 5280 plus deployment-approved gateway certificate policy", Role: "gateway backend authentication profile"},
			{ID: "SHA-384", State: StateIssueActive, Standard: "FIPS 180-4", Role: "gateway leaf DER fingerprint in peer schema 1.0.0"}},
		SourceFiles:        []string{"cmd/pqcscan-web/main.go", "cmd/pqcscan-web/runtime.go", "internal/webdelivery/delivery.go", "internal/webdirectruntime/runtime.go"},
		OperationalSources: []string{"scripts/start-local-web.sh"}, CryptoImports: browserTransportImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "local-password-verification", Purpose: "Evaluation-only local administrator activation, password verification/change, recovery, and source throttling correlation",
		Owner: "internal/identityprovider/localpassword", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "argon2id-rfc9106-evaluation-v1", SchemaBinding: "local identity schema 1.0.0 and PostgreSQL migrations 029/030",
		ReplacementBoundary: "localpassword verifier service plus algorithm-labelled account record and explicit evaluation identity profile",
		MigrationPlan:       "add a reviewed successor verifier record/schema, verify and rehash only after successful authentication under server authority, stop old issuance, revoke or migrate bounded evaluation accounts, then remove the old verifier without production or provider fallback",
		Algorithms: []Algorithm{
			{ID: "ARGON2ID", State: StateIssueActive, Standard: "RFC 9106", Role: "salted adaptive password verifier"},
			{ID: "OS-CSPRNG", State: StatePlatformRequired, Standard: "Go crypto/rand platform contract", Role: "per-account 128-bit salt"},
			{ID: "SHA3-384", State: StateIssueActive, Standard: "FIPS 202", Role: "domain-separated non-bearer login source and one-use activation/recovery correlation"},
		},
		SourceFiles: []string{"internal/identityprovider/localpassword/password.go", "internal/identityprovider/localpassword/types.go",
			"internal/webaccess/crypto.go"},
		CryptoImports: localPasswordImports, UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "production-local-password-verification", Purpose: "Production-managed local password screening and algorithm-labelled adaptive verification",
		Owner: "internal/identityprovider/localmanaged", Authority: AuthorityProduct, Selection: SelectionServer,
		ProfileVersion: "argon2id-rfc9106-production-v1", SchemaBinding: "production-managed local verifier schema 1.0.0",
		ReplacementBoundary: "localmanaged verifier service, immutable blocklist descriptor, algorithm-labelled verifier record, and explicit local_managed_v1 identity profile",
		MigrationPlan:       "register and qualify a successor verifier profile, issue it only after server activation, rehash after successful current-profile authentication under bounded authority, retain exact old verification only for a governed migration window, then revoke and remove it without evaluation or provider fallback",
		Algorithms: []Algorithm{
			{ID: "ARGON2ID", State: StateIssueActive, Standard: "RFC 9106 second recommended profile", Role: "64-MiB, three-pass, four-lane salted adaptive password verifier"},
			{ID: "OS-CSPRNG", State: StatePlatformRequired, Standard: "Go crypto/rand platform contract", Role: "per-account 128-bit salt"},
			{ID: "SHA3-384", State: StateIssueActive, Standard: "FIPS 202", Role: "algorithm-labelled immutable snapshot identity and ephemeral domain-separated in-process membership index"},
		},
		SourceFiles: []string{"internal/identityprovider/localmanaged/blocklist.go", "internal/identityprovider/localmanaged/service.go",
			"internal/identityprovider/localmanaged/types.go"},
		CryptoImports: productionLocalPasswordImports, UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "git-object-integrity", Purpose: "Verify downloaded repository blobs against the provider-authorized Git object identity",
		Owner: "internal/worker", Authority: AuthorityProtocol, Selection: SelectionProtocol, ProfileVersion: "git-object-format-v1",
		SchemaBinding: "40 or 64 lowercase hexadecimal Git object ID", ReplacementBoundary: "GitHub repository source object-format switch",
		MigrationPlan: "accept only provider-declared reviewed Git object formats, qualify SHA-256 repositories, reject unknown lengths, and retire SHA-1 when the provider and governed repositories permit",
		Algorithms: []Algorithm{{ID: "GIT-SHA-1", State: StateProviderRequired, Standard: "Git object format", Role: "legacy repository object identity"},
			{ID: "GIT-SHA-256", State: StateProviderRequired, Standard: "Git object format", Role: "successor repository object identity"}},
		SourceFiles: []string{"internal/worker/github_api_source.go"}, CryptoImports: gitObjectImports,
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "public-certificate-evidence", Purpose: "Compute and interpret public certificate facts without private-key access",
		Owner: "internal/scanner", Authority: AuthorityProduct, Selection: SelectionServer, ProfileVersion: "certificate-evidence-v1",
		SchemaBinding: "report schema 1.4.0 public certificate fields", ReplacementBoundary: "scanner plugin and report schema version",
		MigrationPlan: "add algorithm-labelled evidence fields in a backward-compatible report revision, dual-emit for a bounded period, then retire the old projection",
		Algorithms: []Algorithm{{ID: "SHA-256", State: StateIssueActive, Standard: "FIPS 180-4", Role: "public certificate evidence fingerprint"},
			{ID: "X.509-ALGORITHM-REGISTRY", State: StateVerifyCompatibility, Standard: "RFC 5280", Role: "public certificate fact interpretation"}},
		SourceFiles:     []string{"internal/scanner/certificate/certificate.go", "internal/scanner/tls/tls.go", "internal/scanner/x509facts/facts.go"},
		CryptoImports:   certificateImports,
		UnknownBehavior: "report-unknown", Fallback: "none",
	},
	{
		ID: "vault-webhook-secret-custody", Purpose: "Resolve exact versioned webhook secrets from external Vault custody",
		Owner: "internal/secretprovider/vaultkvv2", Authority: AuthorityProtocol, Selection: SelectionProtocol,
		ProfileVersion: "vault-kv-v2-cert-v1", SchemaBinding: "Vault resolver configuration 1.0.0 and WebhookSecretResolver",
		ReplacementBoundary: "provider-neutral webhook resolver plus explicit API adapter selection",
		MigrationPlan:       "add and qualify an approved successor resolver/authentication profile, overlap only governed opaque references, switch activation server-side, revoke the old Vault role and token path, then remove the adapter without development fallback",
		Algorithms: []Algorithm{{ID: "TLS-1.3", State: StateProviderRequired, Standard: "RFC 8446", Role: "Vault transport"},
			{ID: "X.509-CERT-AUTH", State: StateProviderRequired, Standard: "Vault certificate auth method", Role: "Vault workload authentication"},
			{ID: "VAULT-KV-V2", State: StateProviderRequired, Standard: "HashiCorp Vault KV v2 API", Role: "versioned external custody protocol"}},
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
	{
		ID: "release-artifact-trust", Purpose: "Authenticate immutable OCI artifacts and release provenance",
		Owner: "deploy/release and admission policy", Authority: AuthorityProtocol, Selection: SelectionProtocol,
		ProfileVersion: "sigstore-cosign-v3", SchemaBinding: "OCI sha256 digest plus Sigstore bundle and workflow identity",
		ReplacementBoundary: "release verifier and cluster admission authority profile",
		MigrationPlan:       "add and independently verify a successor bundle/digest profile, dual-publish and dual-admit exact identities, then retire the old profile without mutable-tag fallback",
		Algorithms: []Algorithm{{ID: "OCI-SHA-256", State: StateProviderRequired, Standard: "OCI image digest", Role: "artifact identity"},
			{ID: "SIGSTORE-COSIGN-V3", State: StateProviderRequired, Standard: "Sigstore bundle profile", Role: "keyless release authentication"}},
		UnknownBehavior: "fail-closed", Fallback: "none",
	},
}}

func Validate(catalog Catalog) error {
	if catalog.SchemaVersion != SchemaVersion || len(catalog.UseCases) == 0 {
		return errors.New("crypto agility: unsupported or empty catalog")
	}
	seenCases := map[string]struct{}{}
	for _, useCase := range catalog.UseCases {
		if !tokenPattern.MatchString(useCase.ID) || strings.TrimSpace(useCase.Purpose) == "" || strings.TrimSpace(useCase.Owner) == "" ||
			strings.TrimSpace(useCase.ProfileVersion) == "" || strings.TrimSpace(useCase.SchemaBinding) == "" ||
			strings.TrimSpace(useCase.ReplacementBoundary) == "" || strings.TrimSpace(useCase.MigrationPlan) == "" ||
			useCase.TenantSelectable || useCase.Fallback != "none" || len(useCase.Algorithms) == 0 {
			return fmt.Errorf("crypto agility: incomplete or unsafe use case %q", useCase.ID)
		}
		if _, exists := seenCases[useCase.ID]; exists {
			return fmt.Errorf("crypto agility: duplicate use case %q", useCase.ID)
		}
		seenCases[useCase.ID] = struct{}{}
		if !validAuthoritySelection(useCase.Authority, useCase.Selection) {
			return fmt.Errorf("crypto agility: invalid authority or selection for %q", useCase.ID)
		}
		if useCase.UnknownBehavior != "fail-closed" && useCase.UnknownBehavior != "report-unknown" {
			return fmt.Errorf("crypto agility: open unknown behavior for %q", useCase.ID)
		}
		seenAlgorithms := map[string]struct{}{}
		for _, algorithm := range useCase.Algorithms {
			if !tokenPattern.MatchString(algorithm.ID) || strings.TrimSpace(algorithm.Standard) == "" || strings.TrimSpace(algorithm.Role) == "" ||
				!validAlgorithmState(algorithm.State) {
				return fmt.Errorf("crypto agility: invalid algorithm in %q", useCase.ID)
			}
			if _, exists := seenAlgorithms[algorithm.ID]; exists {
				return fmt.Errorf("crypto agility: duplicate algorithm %q in %q", algorithm.ID, useCase.ID)
			}
			seenAlgorithms[algorithm.ID] = struct{}{}
		}
		for _, source := range useCase.SourceFiles {
			if source == "" || filepathUnsafe(source) {
				return fmt.Errorf("crypto agility: unsafe source mapping in %q", useCase.ID)
			}
		}
		seenOperationalSources := map[string]struct{}{}
		for _, source := range useCase.OperationalSources {
			if operationalSourceUnsafe(source) {
				return fmt.Errorf("crypto agility: unsafe operational source mapping in %q", useCase.ID)
			}
			if _, exists := seenOperationalSources[source]; exists {
				return fmt.Errorf("crypto agility: duplicate operational source mapping in %q", useCase.ID)
			}
			seenOperationalSources[source] = struct{}{}
		}
		seenImports := map[string]struct{}{}
		for _, importPath := range useCase.CryptoImports {
			if !isCryptographicImport(importPath) {
				return fmt.Errorf("crypto agility: invalid import mapping in %q", useCase.ID)
			}
			if _, exists := seenImports[importPath]; exists {
				return fmt.Errorf("crypto agility: duplicate import mapping in %q", useCase.ID)
			}
			seenImports[importPath] = struct{}{}
		}
		if len(useCase.SourceFiles) > 0 && len(useCase.CryptoImports) == 0 {
			return fmt.Errorf("crypto agility: source mapping lacks import allowlist in %q", useCase.ID)
		}
	}
	return nil
}

func CoveredSourceFiles(catalog Catalog) map[string][]string {
	covered := map[string][]string{}
	for _, useCase := range catalog.UseCases {
		for _, source := range useCase.SourceFiles {
			covered[source] = append(covered[source], useCase.ID)
		}
	}
	for source := range covered {
		sort.Strings(covered[source])
	}
	return covered
}

func CoveredOperationalSources(catalog Catalog) map[string][]string {
	covered := map[string][]string{}
	for _, useCase := range catalog.UseCases {
		for _, source := range useCase.OperationalSources {
			covered[source] = append(covered[source], useCase.ID)
		}
	}
	for source := range covered {
		sort.Strings(covered[source])
	}
	return covered
}

func AllowedCryptoImports(catalog Catalog) map[string]map[string]struct{} {
	allowed := map[string]map[string]struct{}{}
	for _, useCase := range catalog.UseCases {
		for _, source := range useCase.SourceFiles {
			if allowed[source] == nil {
				allowed[source] = map[string]struct{}{}
			}
			for _, importPath := range useCase.CryptoImports {
				allowed[source][importPath] = struct{}{}
			}
		}
	}
	return allowed
}

func validAuthoritySelection(authority Authority, selection Selection) bool {
	switch authority {
	case AuthorityProduct:
		return selection == SelectionServer
	case AuthorityProtocol:
		return selection == SelectionProtocol
	case AuthorityDeployment:
		return selection == SelectionDeployment
	case AuthorityPlatform:
		return selection == SelectionPlatform
	default:
		return false
	}
}

func validAlgorithmState(state AlgorithmState) bool {
	switch state {
	case StateIssueActive, StateVerifyCompatibility, StateProviderRequired, StateDeploymentActive, StatePlatformRequired:
		return true
	default:
		return false
	}
}

func filepathUnsafe(path string) bool {
	return strings.HasPrefix(path, "/") || strings.Contains(path, "\\") || strings.Contains(path, "..") || !strings.HasSuffix(path, ".go")
}

func operationalSourceUnsafe(path string) bool {
	if path == "" || strings.HasPrefix(path, "/") || strings.Contains(path, "\\") || strings.Contains(path, "..") {
		return true
	}
	if strings.HasPrefix(path, "scripts/") {
		return !strings.HasSuffix(path, ".sh")
	}
	if strings.HasPrefix(path, "web/apps/") && strings.Contains(path, "/src/") {
		return !strings.HasSuffix(path, ".ts") && !strings.HasSuffix(path, ".tsx")
	}
	return true
}

func isCryptographicImport(path string) bool {
	return path == "crypto" || strings.HasPrefix(path, "crypto/") || strings.HasPrefix(path, "golang.org/x/crypto/") ||
		strings.HasPrefix(path, "github.com/cloudflare/circl/") || path == "github.com/crewjam/saml"
}

func cloneCatalog(input Catalog) Catalog {
	output := Catalog{SchemaVersion: input.SchemaVersion, UseCases: make([]UseCase, len(input.UseCases))}
	for index, useCase := range input.UseCases {
		output.UseCases[index] = useCase
		output.UseCases[index].Algorithms = append([]Algorithm(nil), useCase.Algorithms...)
		output.UseCases[index].SourceFiles = append([]string(nil), useCase.SourceFiles...)
		output.UseCases[index].OperationalSources = append([]string(nil), useCase.OperationalSources...)
		output.UseCases[index].CryptoImports = append([]string(nil), useCase.CryptoImports...)
	}
	return output
}
