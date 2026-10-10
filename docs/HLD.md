# High-Level Design

ADR 0255 / PQC-052B2G6B closes a false-evidence path in the Python repository
scanner: quoted migration/display text → native Tree-sitter string-part masking
or bounded non-cgo lexical masking → only executable source-call candidates
reach the unchanged deterministic rules and reports. Native f-string
expression calls remain visible; lexical ambiguity or malformed strings fail
file coverage instead of making a complete-scan claim. The B2G6A no-crypto
Python application now produces no finding and remains GRAY. This changes
source interpretation, not target execution, policy authority, private-key
handling or tenant/network/deployment boundaries. Representative independent
Python ecosystem qualification remains planned.

ADR 0254 / PQC-052C9E adds a read-only C/C++ OpenSSL RSA source branch:
direct header plus bounded call ownership → masked arguments → separate
object/context/configuration/key-generation source roles → normalized per-call
finding → deterministic quantum/classical assessment → CBOM and JSON/HTML.
`RSA_new` is allocation, not generation; context and key-size setters cannot
be promoted to actual key properties. The existing semantic and lexical
parsers remain separate adapters behind a shared admission pass. Build
conditions, transitive includes, key material, provider runtime and successful
execution are outside this source boundary. No tenant, network, filesystem or
remediation authority changes. Wider OpenSSL and ecosystem qualification
remain planned.

ADR 0253 / PQC-052C9D adds an owned WebCrypto source branch for JavaScript and
TypeScript: exact global or Node webcrypto receiver → bounded method/algorithm
request → masked key/data arguments → one normalized per-call finding →
deterministic quantum/classical assessment and JSON/HTML/CBOM output. HMAC and
RSA-OAEP are the first typed algorithms; generation/import and source operation
roles remain distinct. Static declarations establish neither actual key
properties nor successful runtime protection. Positive organization-policy
requirements cannot pass from these source-only findings. Native and non-cgo
parsers share admission, and an unowned lookalike has no WebCrypto finding.
No new tenant, network, filesystem, private-material or deployment authority is
introduced. Wider methods, algorithms and ecosystem qualification remain open.

ADR 0252 / PQC-052C9C adds a read-only JavaScript branch: exact top-level
jsonwebtoken/jws ownership → opaque call arguments → closed source role and public
selector → normalized per-call finding → deterministic classical/quantum assessment
→ CBOM, JSON/HTML and revalidated pruned metadata. Streaming factories and dynamic
selectors retain uncertainty; no token/key ingestion, target execution, dependency
installation, tenant authority or runtime assurance is added. Native/fallback share
admission. TypeScript's legacy limited behavior is explicitly separate. Next C9D.

ADR 0230 completes a bounded latest-asset npm evidence view: accepted report 1.6 in PostgreSQL → tenant-isolated asset-detail transaction → exact job/result/report identity and full-report validation → minimized comparison DTO 1.4 → existing authorized API/BFF route → strict browser validation and an accessible, neutral text-only panel. Historical native and imports receive explicit non-equivalent states. The reader never loads a new credential or creates scan/policy authority. The receiver now requires the fixed incomplete marker on signed UNKNOWN/CONFLICT claims before acceptance, so uncertainty cannot ride beside an unsupported GREEN. This is local qualification, not installed-package or runtime-use proof; history/pagination remain separate.

ADR 0229 completes the first governed npm comparison producer: an organization administrator explicitly queues repository job 1.2; the control plane checks a registered compatible policy; only an exact-capability runner leases it; the read-only manifest scanner compares the two root npm files during the scan; and the worker hybrid-signs report 1.6 plus its policy decision. Missing/unsafe evidence fails without a 1.5 fallback, while recorded UNKNOWN/CONFLICT produces incomplete assessment rather than GREEN. The receiver validates the signed result and immutable PostgreSQL history retains it. Dashboard policy metadata still reads safely, but the npm comparison itself is not displayed until C3. The record is target-controlled metadata, never installation or algorithm-use proof.

ADR 0228 builds the receive-first boundary for npm comparison evidence: an opt-in compatible hybrid-signed policy-bound result may contain report 1.6 with one strict, minimized, target-controlled root-pair comparison. The receiver validates its CBOM corroboration and recomputes the policy decision over the entire signed report. Ordinary scanner/worker emission remains 1.5, so this is not yet an end-to-end hosted scan or dashboard feature. The comparison never decides posture or proves installation. D2C2 gates a producer behind job/lease capability; D2C3 owns any authorized UI projection.

ADR 0227 adds a separate local-only npm request/lock-record preview beside the scanner, not inside signed results. It compares the exact manifest request, lockfile root descriptor and top-level slot, emitting match/conflict/unknown with explicit trust labels. It neither installs packages nor influences posture, CBOM, database or dashboard. D2C must review receiver-first signed compatibility before any hosted use.

ADR 0226 tightens the read-only repository manifest collector before cross-file reconciliation: target-owned package.json is bounded and duplicate/case ambiguity checked before exact recognized-library declarations enter CBOM. Unsafe or unsupported relevant references fail that file's coverage with no partial direct claims. Existing lockfile records remain separately sourced; neither side establishes installed package state, algorithm use, policy authority or a preferred version. D2B now preserves root and installation-slot provenance in its local comparison rather than joining records by package name alone.

ADR 0225 adds a local-only quantum-evidence review beside, not inside, the signed-report path: operator-owned redacted report 1.5 → bounded strict parser → fixed deterministic scoped-obligation evaluator → versioned JSON on stdout. Only one actual TLS handshake's exact negotiated hybrid group can receive `OBSERVED_SCOPED`; source mentions remain candidates, certificate authentication remains a separate obligation, collector completeness is not semantic completeness and whole-asset approval is never granted. No browser, tenant database, worker signing or network authority is added. Future hosted use needs separately versioned signed acceptance and tenant-bound recomputation.

ADR 0224 closes the first read-side policy visibility gap: the already authorized dashboard detail/history/comparison flow reads accepted, tenant-isolated result metadata through a SQL scalar allowlist. It presents one scoped organization-policy outcome separately from built-in PQC/classical posture and labels historical native results and imports as not evaluated. Confidential profile text, selectors and complete decision matrices remain outside dashboard/BFF/browser data. Acceptance-time signature verification and server recomputation remain the integrity boundary; the dashboard does not re-evaluate policy.

ADR 0223 joins the hosted policy path: a new governed job pins one immutable profile; a capable worker retrieves it under its live lease, verifies its embedded ruleset, scans read-only, evaluates requirements over the final redacted report and hybrid-signs both report and decision. The control plane re-evaluates the signed evidence with the registry profile before atomic acceptance. Historical jobs remain explicitly versioned and cannot be relabelled; new jobs cannot downgrade to reference-only results. This is locally qualified with evaluation identity, not public policy projection or production qualification.

ADR 0222 adds a narrow hosted policy-read path: authenticated runner + current job lease → tenant-scoped PostgreSQL registry → exact, digest-verified policy definition → runner HTTP client. ADR 0223 subsequently adds signed hosted execution/acceptance, and ADR 0224 adds minimized history projection. The full profile is confidential worker data, so ordinary dashboard and generic audit paths do not receive it.

ADR 0221 retains the complete validated policy definition with local scan results and displays it in offline HTML. The snapshot is checked against executed identity/requirements; source URLs are not fetched. Full policy text is a potentially confidential local data class, not automatically authorized dashboard data.

ADR 0220 joins the built-in report and selected local policy artifact in offline HTML after identity/coherence checks. It does not merge their posture semantics or activate PostgreSQL policy; hosted selection and multi-policy composition remain open.

ADR 0219 extends the local policy branch: explicit digest-pinned profile → preflight → owned repository scan → bound requirement sidecar. Hosted profile/activation authority and worker result integration are not supplied by local CLI selection.

**Local requirement preview (ADR 0218):** an explicit operator-selected policy plus saved corrected report enters policyeval and yields a separate versioned decision artifact. No database/control-plane activation or original posture change occurs. This is a local branch of the architecture, not the hosted exact-profile execution path.

ADR 0208 / PQC-052B1 adds development-only ground-truth measurement around the real scan engine. Versioned synthetic expectations remain independent from measured output; per-profile counts/ratios and parameter checks expose known misses/false positives and unexercised scope. Native and non-cgo checkpoints detect changes without certifying correctness. No arbitrary target, network acquisition, AI judgment or policy override is introduced. Representative corpus and independent approval remain B2.

PQC-052B2G6A adds a test-only negative-application lane beside that quality
runner: eight two-file no-crypto source fixtures → unchanged real scanner in
native/non-cgo modes → separate desired-zero and observed checkpoints. A second
source-first lane derives a blind reviewer manifest from already-pinned public
bytes without running the scanner or including observed rules. Review results
must be supplied by a non-author in approved evidence storage; neither lane
changes runtime posture, network authority or support qualification. One Python
quoted migration string initially yielded false RSA/RED; B2G6B closes that
measured path without granting broader support qualification.

PQC-052B2G6C1 adds a separate offline public holdout lane around the same
unchanged engine: two complete version-pinned MarkupSafe trees, exact public
license/source identities and an author-drafted desired-zero oracle → native
and non-cgo scans → separate observed coverage/finding checkpoint. The catalog
is source-first and contains no scanner answer. Unsupported files and failed
fallback source files remain explicit, so zero findings cannot imply full
coverage, GREEN or an approved no-crypto accuracy rate. Review by a non-author
and fresh positive/enterprise applications remain outside this lane. No
runtime collector, target execution, tenant, network or policy authority is
added. See ADR 0256.

The later independent review found one direct release-automation SHA-256
artifact hash in 2.1.5; the original author-drafted empty whole-tree oracle
remains as history, and a separate corrected oracle records that site. The
scanner still observes zero findings and GRAY, so whole-tree release-workflow
coverage is an explicit gap, not a clean negative. The 3.0.4 empty oracle was
approved for this pinned tree only. Root-relative failed-file identities now
accompany fixed failure categories in the test-only checkpoint. This changes
no runtime architecture, posture or deployment boundary.

ADR 0207 / PQC-052A publishes one embedded, versioned scanner capability catalog with generated Markdown and CLI JSON/Markdown views. Claims distinguish semantic patterns, lexical-only recognition, identifiers and declarations, with explicit unmeasured quality. Python now uses module-backed Tree-sitter across cgo platforms, retaining non-cgo fallback. This changes no policy authority or coverage aggregation; ground-truth accuracy remains PQC-052B. See [support matrix](SCANNER_SUPPORT_MATRIX.md).

ADR 0206 sets the active scanner-first sequence: PQC-052A/B/C, with B4E paused at D4D. The [scanner coverage plan](SCANNER_COVERAGE_PLAN.md) captures proposed language/mainframe and asset collection scope. The [cryptographic policy design](CRYPTOGRAPHIC_POLICY_DESIGN.md) governs planned organization-policy execution: immutable observations feed an exact versioned evaluator; named-standard results, organization decisions, exceptions and coverage remain distinct. Registration/job binding alone is not enforcement. Shared private UI/API lifecycle, explicit composition and verified distribution remain planned; no new runtime authority is introduced by these records.

ADR 0205 completes D4D's authenticated-gateway and matched-package foundation. The same joined D2/D3/Vault/supervision graph can now run behind two separately authenticated deployment gateways without weakening direct mode. Each backend listener requires TLS 1.3 mutual authentication, an exact plane-specific SPIFFE URI and one or two pinned SHA-384 leaf fingerprints; only exact forwarded host/HTTPS values survive after transport authentication, while client identity, role, tenant, authorization and forwarding-chain headers remain forbidden. Gateway authority is request-local transport context and never human or tenant authority. A separate tag-only build produces one non-root Linux AMD64/ARM64 image containing same-version Go BFF and React assets, SBOM/provenance and exact Cosign v3 release claims. The image defaults to version-only because the production deployment configuration/source loader is not yet qualified. Real local mTLS, constructor-confusion and matched ARM64 image tests pass. No published signed image, live gateway/provider/Vault, HA/load or production qualification is claimed; those remain release/B4E work.

ADR 0204 completes D4C's joined direct profile. One programmatic one-shot runtime constructs separate user/admin D2 intent and D3 token stores from the same restricted PostgreSQL connection and shared D4A Vault adapter, freezes exact production OIDC/SAML-brokered provider and reader descriptors, builds both production BFFs, requires the existing private provider boundary, runs both plane reconcilers through one D4B supervisor and owns the D1 listener pair. A bounded pre-listen database gate requires `pqcscan_app`, row security, no elevated/inherited role and no destructive custody/session privileges. Public external login now uses `__Host-pqcscan-user-*`; private administration retains its namespace because cookies are not port-isolated. Minimal probes expose only live/ready; READY requires both planes and current Vault profile. Any component stop cancels the graph, destroys Vault token state and makes the instance terminal. Real TLS/PostgreSQL and synthetic production-class providers locally pass login, custody, cross-plane denial and Vault outage/recovery. ADR 0205 adds the disjoint authenticated-gateway constructor and matched release contract; production provider/readers and live qualification remain B4E.

ADR 0203 completes D4B's no-listener custody watchdog. One deployment-bound cycle verifies D4A Vault profile freshness first, then attempts both D2 intent and D3 session cleanup under one 1-to-30-second bound; one ledger failure cannot starve the other, but READY requires both valid/fully reconciled results and a profile that remains current at cycle completion. The supervisor runs immediately and sequentially, closes readiness on the first uncertainty, retries indefinitely with bounded backoff/jitter, rechecks live profile freshness in every status read and bounds cancellation of an unresponsive dependency. Status/events contain no tenant, material, reference, count or raw error. Liveness remains available and no fallback occurs. This is built/cloud-free tested and now joined to direct mode by ADR 0204; gateway packaging and live qualification remain D4D/B4E.

ADR 0202 completes the first D4A concrete external material adapter. One deployment-fixed Vault profile serves both D2 authentication-intent and D3 session-token custody through their provider-neutral interfaces. Vault certificate authentication supplies only a short-lived service token with the exact configured policies; mandatory preflight pins a non-derived, non-exportable, non-backupable and non-deletable `aes256-gcm96` Transit key plus one-version create-and-swap KV v2. The preflight assertion expires after 5 seconds to 5 minutes even if supervision stalls. Canonical tenant/plane/origin/provider/reference and intent/session authority becomes Transit AEAD additional data. KV stores only the labelled safe authority and ciphertext. D2 take is deliberately at-most-once (authority-check, permanent delete, decrypt); D3 validation decrypts and verifies token metadata before reporting material healthy. No static Vault token, provider-selected path, arbitrary decrypt/list or fallback exists. This is built/cloud-free tested; supervisor, exact TLS lifecycle composition, joined listeners, live Vault and production qualification remain D4B-D/B4E.

ADR 0201 completes the B4D3 production session-token custody boundary. One immutable deployment scope binds organization, access plane, HTTPS origin and provider. A production coordinator writes only safe token profile/expiry and opaque-reference lifecycle to forced-RLS PostgreSQL, while a distinct production-class material adapter holds access/refresh token bodies. External write reaches READY but cannot authorize use; after exact session metadata commits, PostgreSQL verifies it before BOUND, and the BFF emits cookies only after that transition. Every validation/load repeats BOUND plus current active-session authority. Revocation/expiry/material failure closes custody without fallback. Rotation prepares new material, rotates session metadata, binds the new record and retires old material; partial failure may require reauthentication but cannot restore the old session. Concrete external custody and deployable supervision remain D4.

ADR 0200 adds the B4D2 production authentication-intent boundary behind D1. One immutable scope binds organization, `USER` or `ADMINISTRATION` plane, HTTPS browser origin and provider. PostgreSQL is the safe lifecycle ledger: it stores purpose-labelled state/nonce/login-binding digests, PKCE S256 challenge, fixed request routing, bounded chronology and an opaque custody reference under forced RLS. A separately selected production-class adapter owns only the nonce and PKCE verifier. Authorization precedes custody write; only a completed write becomes `READY`; callback claim commits before one-use material release; reconciliation deletes or confirms absent expired/ambiguous material before closure. No provider response, assertion, token, password, secret or private material enters SQL or audit. The concrete external custody, supervisor packaging and live HA/outage evidence remain D4/B4E.

ADR 0199 starts B4D with a separated direct-TLS delivery boundary. One process-level pair owns distinct public-user and private-administration listeners, origins, production-active identity profiles and leaf certificates. The public plane cannot reach privileged routes; the private plane cannot reach public APIs; proxy-derived authority and cross-plane cookies close before application handlers. Every recognized provider-management route is structurally forced through ADR 0198's exact production boundary for the same organization and private origin. Both sockets must bind before service and either failure closes the pair under a bounded shutdown. ADRs 0200/0201 now supply production-class intent/token orchestration and ledgers; concrete material adapters, reverse-proxy/gateway trust, released process packaging and production qualification remain D4/B4E.

ADR 0198 completes the B4C browser-operations boundary. One production wrapper classifies only known private provider routes, rejects invalid HTTPS origin/transport before spending quota, authenticates the current administrator through a production PostgreSQL admission source and applies one deployment-configured 2-30 second deadline around the downstream mux. Fixed rate windows are shared across replicas by tenant/immutable subject/operation. A separate administrative-DSN retention command removes bounded sufficiently old expired coordination/proposals, keeps current policies/minimized provider tests/audit and writes immutable receipt/audit; application DELETE stays denied. The private provider UI passes pinned no-network Chromium/Firefox/WebKit engine tests. No listener, external provider/custody source, native branded-browser approval or live qualification is added.

ADR 0197 adds the production provider-test resolution boundary. One source identity admitted by browser governance now resolves the exact current forced-RLS candidate into a maximum-thirty-second production authority covering tenant/provider/version/SHA3-384 configuration, access plane/profile, issuer, client mode, callback, public trust and opaque credential reference. OIDC, SAML-brokered and LDAP sources are fixed by deployment, uniquely named and rechecked on every maximum-five-second resolution. Redirect and directory coordinators plus private handlers have explicit production constructors; evaluation sources, typed nils, substitution, expiry, cancellation and direct non-browser testing close. Pending ceremony material remains bounded in memory and restart fails closed. No listener, live provider, vendor custody adapter, session, activation or posture authority is added.

ADR 0196 keeps provider-policy editing non-destructive. The private client replaces policy by proposal, never UPDATE/DELETE; reset is a proposal for baseline values. Exact-current filtering and duplicate suppression keep actionable work small, actor-only withdrawal appends a receipt/audit, and a bounded derived history exposes six lifecycle states. Retention remains a later operational policy rather than silent deletion.

ADR 0195 completes guarded provider change-policy authoring. The private administration UI/API and future automation clients share one domain workflow: read current authority, create a 15-minute immutable impact proposal, obtain a different current administrator's exact five-minute approval only when policy requires it, and atomically append the replacement/receipt/audit. Current policy always authorizes apply; the proposed policy only adds self-lockout protection and cannot authorize its own relaxation. Existing tenants may initialize only missing exact baselines. This authentication-governance domain is separate from cryptographic posture policy and adds no OPA/Rego execution.

ADR 0194 makes provider-change policy explicit durable authority. Organization provisioning creates separate administration/user baseline rows under forced RLS; production policy/approval readers bind exact organization/plane/actor/digest/time. Baseline initialization is narrowly database-constrained and audit-atomic. C3A deliberately withheld writers; ADR 0195 now supplies only the current-policy-authorized private UI/API.

ADR 0193 supplies the first concrete production-class browser-governance sources. Managed-local administrator grants and credential custody derive from exact tenant-isolated PostgreSQL group, membership, account, principal and credential-version state. External providers use the current ACTIVE administration candidate/binding to author an exact group request, then require separately approved live group and token-custody adapters. Missing external authority never falls back to managed-local. Policy/approval and test sources remain C3/C4.

ADR 0192 introduces an explicit source-admission boundary between evaluation and production provider administration. Production browser governance requires separately identified production-class administrator-grant, session-custody, policy and approval sources plus a distinct production provider-test source; evaluation/duplicate/missing source identities close before a workflow exists. Policy-required approval is not trusted as a distinct string: the exact group and approver's fresh current grant are resolved independently. ADRs 0193-0197 now supply managed-local grant/custody, durable policy/approval and exact provider-test resolver boundaries; deployment-specific external sources, listeners and live qualification remain later B4 work.

ADR 0191 adds a private administrator-only view of the ADR 0190 runtime gate. It exposes only exact candidate identity/profile/version, `AVAILABLE` or `UNAVAILABLE`, and bounded safe times. The browser uses it to disable impossible enable/external-rollback actions, but the transition independently obtains fresh deployment authority. Status is never activation authority, cannot select a provider, contains no source errors/topology/secrets and is absent from the public plane.

ADR 0190 closes an external-provider lockout gap at the deployment boundary. OIDC, SAML-brokered and LDAP candidates now require one exact fresh deployment-owned runtime capability before managed-local→external or external→external cutover. Explicit rollback that restores an external provider revalidates that provider's runtime before changing any state. Browser configuration and successful identity tests cannot manufacture deployment authority; missing, stale, substituted, cross-profile or cancelled resolution leaves the current route unchanged. This is built/local gating only, not a production source, listener or live-provider qualification.

ADR 0189 adds the bounded Samba AD-compatible interpretation layer beneath the still-disabled Active Directory profile. Exact binary `objectGUID` and SID decoding, mandatory account-state values and one capped base-object `tokenGroups` read are locally qualified against a digest-pinned disposable Samba AD LDS fixture. The server-computed group closure covers direct and nested security groups without recursive client traversal. Generic simple bind still supplies no channel-binding evidence, `NewLDAPTransport` still rejects AD, and no AD login/session/UI activation or Microsoft/customer production claim is added.

ADR 0188 approves **CipherPosture** as the future product brand and `cipherposture-platform` as the target repository, while keeping every current PQCScan/runtime/trust/schema identifier authoritative until `PQC-055` completes. Repository rename is a release-identity migration: exact new GitHub workflow/Sigstore/OCI/admission/cloud subjects must be staged and denied before activation, old subjects become bounded verification-only for supported artifacts, one new protected release is independently verified, and old issuance stops without wildcard/redirect trust. Module, executable, configuration/header/cookie/session, OCI/Kubernetes/SPIFFE and UI/documentation names migrate separately with conflict denial and explicit compatibility retirement. This planning decision changes no runtime name or authority.

ADR 0187 accepts the planned `PQC-053` governed cryptographic knowledge graph. It will deterministically project authoritative domain records into temporal, provenance-rich entity/edge observations connecting assets, services, code locations, cryptographic uses, algorithms, opaque key references, public certificates/stores, owners, evidence and exact policy decisions. PostgreSQL/domain tables remain source of truth; any later graph engine is a rebuildable read-only index. Human and future agent clients receive bounded, role-aware, citation-bearing snapshots. Neither graph inference nor AI can create authority or posture, and no private material, credential, absolute path or arbitrary traversal is permitted. No graph runtime is built by the ADR.

ADR 0186 removes NTLM/MD4 from the directory-enabled dependency and binary boundary. PQCScan now carries a source-pinned internal subset of go-ldap 3.4.14 with only non-empty RFC 4513 simple bind, connection/TLS and bounded read/search machinery. The upstream NTLM, pass-the-hash, DIGEST-MD5, GSSAPI, unauthenticated-bind and write/password-change surfaces are absent. An offline CI/release gate restricts imports to the generic LDAP adapter and audits Linux/Windows AMD64/ARM64 dependency graphs and symbols. This changes no provider, tenant, posture or persistence authority and does not add Active Directory or production qualification.

ADR 0185 adds the provider-routed LDAP login/session foundation. One runtime is fixed to an organization and USER or ADMINISTRATION plane; it accepts only the exact active PostgreSQL route and matching LDAP adapter, then sends stable UUID/group facts to a separate governance resolver before creating a session. User and private-administrator handlers have different routes and cookie names, and every session reloads current route/governance authority. Managed-local or another provider is never an outage fallback. LDAP cutover now requires a fresh exact deployment capability, while the default store and current React control remain closed pending production composition.

ADR 0184 adds a dedicated private LDAP test boundary beside, not inside, generic provider configuration. A current administrator first obtains the existing one-use TEST confirmation; the server claims tenant/session/confirmation/candidate authority durably before one encrypted LDAP authentication. Only stable subject/group UUIDs and chronology reach the provider proof/receipt/audit transaction. Password and login inputs never reach generic settings, PostgreSQL or logs. The candidate becomes TESTED but activation remains closed until the separate provider-routed LDAP login/session component is built.

ADR 0183 connects secret-free LDAP candidate metadata to the existing private provider-administration plane. The same current-administrator, confirmation, expected-version, SHA3-384 digest, forced-RLS receipt and audit path used by OIDC/SAML now creates/reads LDAP DRAFT candidates. The UI contains no password/certificate/key body and cannot test, enable or route LDAP yet. Active Directory is displayed as unavailable and rejected server-side.

ADRs 0181/0182 add the direct directory identity boundary and first generic LDAP wire path. A server-governed provider may serve USER or ADMINISTRATION through one exact LDAPS/StartTLS endpoint. Mandatory pre-bind admission, confidential/integrity-protected TLS, exact trust/name, stable LDAP identity, bounded group-entry UUIDs and baseline-only assurance precede governance role mapping. The OpenLDAP adapter is locally qualified on a digest-pinned internal-only disposable Docker network. No login route, session, persistence, production source/fallback or Active Directory wire adapter is added.

ADR 0180 completes the baseline provider UI: explicit create/test/enable/rollback with current server snapshots and B3D2 confirmations. User-plane transitions reload state; administrator-plane success or lost access clears metadata and requires approved sign-in. The disposable Chrome/PostgreSQL lab qualifies user-plane transitions without locking out its administrator. Live federation, production custody/listeners and approval acquisition remain separate.

ADRs 0178/0179 connect and locally qualify the evaluation Test Provider coordinator, private React UI, OIDC protocol adapter, Strict-cookie callback bridge and atomic PostgreSQL handoff. The browser signs in as a real managed-local administrator before testing a controlled IdP identity. Claims permit one exchange; save retry and exact replay do not repeat authentication. A disposable manual lab is available; Enable/Rollback UI and production qualification remain next.

ADR 0177 adds durable private provider-test admission and exclusive callback claims under current session/group/custody/policy governance. Only digests and candidate metadata persist. The transaction commits a claim before provider exchange; a claim is never proof of success. Callback transport, intent custody and verified completion handoff remain unfinished. The maintained production architecture page continues to be updated; only numbered snapshots are frozen.

ADR 0176 connects one verified external identity to an inactive provider candidate's test proof. The private coordinator remains responsible for current administrator authority, exact configured trust/custody and exclusive ceremony ownership. Browser start/callback and durable handoff remain next. Numbered architecture HTML snapshots are frozen by user direction; consult STATUS.md and the maintained production architecture page for subsequent progress.

ADR 0174 adds a separate private provider-administration frontend. List/detail, exact binding state and guarded Create Candidate review/confirmation are built; Test/Enable/Rollback and private live composition remain. ADR 0175 narrows provider trust/custody references and quarantines legacy non-reference rows. The public dashboard imports no private provider routes. See [Current Architecture V140](CURRENT_ARCHITECTURE_V140.html).

For governing invariants and synchronized state, start with the [Project Charter](PROJECT_CHARTER.md), [Current Status](STATUS.md), [Production Identity and Privileged Access](PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md), [Cryptographic Agility](CRYPTO_AGILITY.md), and [Traceability](TRACEABILITY.md). Open [Current Architecture V136](CURRENT_ARCHITECTURE_V136.html), [Administration Architecture](ADMINISTRATION_ARCHITECTURE.md), [Administration UX Task Catalog](ADMIN_UX_TASK_CATALOG.md), [Local Identity Operations](LOCAL_IDENTITY_OPERATIONS.md), [Detailed Frontend Architecture](PQCSCAN_FRONTEND_ARCHITECTURE.html), or [Tabbed Production Architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html). V3 through V135 remain historical snapshots.

## Purpose and scope

Provider configuration remains behind the private administration boundary. B3D2 now supplies a guarded no-listener confirm/execute flow with required current group/custody/policy sources and atomic PostgreSQL mutation/result receipts. Real local TLS/PostgreSQL tests use evaluation-only sources; production adapters/listeners remain B4 and UI remains B3D3. See [Current Architecture V137](CURRENT_ARCHITECTURE_V137.html) and [workflow guide](PROVIDER_BROWSER_WORKFLOW.md).

The MVP inventories cryptography and produces explainable readiness signals. Repository, public-certificate, and explicit public TLS scanning are the first trustable vertical slices. Containers, CI/CD, cloud, and Kubernetes are later collectors sharing the same normalized model.

## System context and components

```mermaid
flowchart LR
  U["Developer / Security analyst"] --> CLI["pqcscan CLI"]
  A["Asset owner directory (future)"] -. ownership .-> CLI
  CLI --> O["Reusable scan engine"]
  O --> R["Repository scanner"]
  O --> C["Public certificate scanner"]
  O -. explicit command .-> T["TLS endpoint scanner"]
  DB["Versioned CryptoDB"] --> R
  R --> N["Normalized findings + CBOM"]
  C --> N
  T --> N
  N --> P["Deterministic PQC policy"]
  N --> CL["Versioned classical + standards policy"]
  P --> J["JSON report"]
  P --> H["Standalone HTML report"]
  P --> S["Optional SQLite history"]
  CL --> J
  CL --> H
  CL --> S
  P -. authorized event .-> NTF["Notification service (future)"]
  NTF -. templated email .-> AO["Verified asset owner"]
```

The reusable engine selects scanners by target capability, aggregates coverage and errors, invokes independent deterministic PQC and classical/standards policies, and constructs the normalized report. It has a construction-time suppression seam, but ADR 0273 makes the default CLI and worker use **no target-owned exceptions**; any future governed snapshot needs separate authenticated authority. Scanners produce observations, never final compliance claims. CLI, worker, persistence, and presentation adapters remain outside the engine.

Product cryptography is governed independently from the cryptography being inventoried. `internal/cryptoagility` registers every current product use case with a closed authority source, algorithm/profile state, schema binding, replacement seam, migration plan, downgrade behavior, source mapping, and exact cryptographic-import allowlist. A production-source gate rejects new files or dependency paths until registered. This catalog is not a universal runtime crypto provider and never permits tenant or target algorithm selection. Product-controlled algorithms migrate through new versioned profiles and bounded compatibility; provider-required algorithms remain isolated until the external protocol supports a reviewed successor. See ADR 0087.

## Enterprise execution context

The local CLI remains the reference execution path. A future web application adds a control plane around the same engine rather than moving scanning into the browser or API process.

```mermaid
flowchart LR
  OA["Organization administrator"] --> CP["Control plane: UI, API, auth, policy, scheduler, audit"]
  CP --> Q["Leased job queue"]
  CP --> CB["Credential broker authorization"]
  Q --> MW["Managed ephemeral worker"]
  Q --> CC["Customer connector"]
	MW -. "heartbeat, cancel, failure" .-> CP
	CC -. "heartbeat, cancel, failure" .-> CP
  CI["Customer CI"] --> E["pqcscan engine"]
	ES["Customer security tools"] --> IG["Evidence ingestion gateway"]
  MW --> E
  CC --> E
  MW --> CB
  CB --> GH["Governed source provider"]
  E --> V["Validated result envelope"]
  V --> CP
	IG --> IE["Normalized imported evidence"]
	IE --> CP
  CP --> DB["PostgreSQL"]
  CP --> OS["Object storage"]
  CP --> AG["Immutable asset context + relationship catalog"]
  AG --> DB
```

Managed SaaS, dedicated managed, customer-cloud/BYOC, on-premises, air-gapped, hybrid connector, and CI modes share the same scanner, report, job, credential-authority, and result contracts. The browser creates authorized jobs; isolated workers acquire an immutable target and run the engine. Local tests use generated certificate authorities, loopback providers, and the same contracts. Portable TLS 1.3 mTLS authenticates runners and credential brokers, while provider-neutral lifecycle interfaces consume renewed certificates, trust bundles, and enrollment authority without restart. Provider-neutral custody contracts keep result, GitHub App, and TLS signing inputs under core control and verify provider output. Managed worker-result implementations use pinned AWS KMS key ARNs or Google Cloud KMS CryptoKeyVersions for ML-DSA-65 and Ed25519. Both broker executables now share an imported-key AWS KMS App adapter that pins exact Region/ARN/GitHub fingerprint and RS256 digest mode while forbidding credentials and file fallback. Because GitHub generates the App private key, this path requires an external custodian import and escrow boundary; PQCScan never receives that material. A fail-closed Kubernetes baseline expresses the portable worker sandbox, immutable-image, encrypted-outbox, and default-deny network boundary. Separate Helm charts preserve the namespaced workload versus cluster-admission trust boundary and render standard Kubernetes plus OpenShift-compatible identities; each deployment must still qualify its concrete RuntimeClass, SCC behavior, storage, and exact provider/DNS/KMS egress. Production also supplies approved TLS and portable on-premises adapters, the PKI/SPIFFE issuer and enrollment integration, and durable audit. See [Helm packaging](../deploy/helm/README.md), [Local and production profiles](LOCAL_AND_PRODUCTION_PROFILES.md), [Portable deployment architecture](DEPLOYMENT_ARCHITECTURE.md), [Workload identity operations](WORKLOAD_IDENTITY_OPERATIONS.md), [Signing custody](SIGNING_CUSTODY.md), and [Product principles](PRODUCT_PRINCIPLES.md).

For the same-host worker-to-credential-broker hop, both processes authenticate the other's kernel-reported Unix UID and primary GID before HTTP data is trusted. For Kubernetes and other separately isolatable profiles, versioned command schemas instead select a remote TLS 1.3 path: the worker proves one enrolled runner certificate, independently pins the broker's CA, DNS and SPIFFE identity, and the broker binds the certificate-derived tenant/runner to immutable lease authority before provider access. The broker uses a distinct server identity and separate control-plane client identity. Neither path can fall back to the other, plaintext, or bearer authentication. Exact released-image execution is locally qualified under ADR 0100; managed authority and production platform execution remain separate work.

Worker chart 0.5.1 pins the independently verified v0.41.0 worker/broker digests. It preserves separate Deployments/ServiceAccounts, internal TLS Service, exact network policy and three identity purposes. The worker image itself runs `init-runtime` as the same non-root UID before the worker starts. Broker enrollment and optional CRL use one updateable public ConfigMap directory; source 0.41.0 accepts only regular files or exact contained Kubernetes `..data/<same filename>` links with before/after stability checks. Arbitrary or escaping symlinks remain denied. Same-image init, no-remount enrollment/CRL update, lower-CRL rollback closure and recovery pass in the disposable local profile; no production qualification is claimed.

The completed `PQC-044` dashboard read foundation is an API projection rather than a frontend. An authenticated organization administrator receives server-derived tenant, forced RLS, fixed name/ID ordering, a default-50/maximum-100 page bound, closed exact filters and resource/snapshot/query-bound cursors. Inventory schema 1.1.0 includes minimized latest posture/provenance; separate endpoints provide detail, paginated sanitized findings/CBOM, immutable history/direct comparison, current one-hop relationships, minimized audit and exact organization summary counts with explicit no-evidence buckets. Changed portfolio or latest-evidence state closes dependent cursors as stale. The browser cannot derive posture from a partial page or receive report bodies, source paths, relationship attributes, actor IDs or raw audit details. The [dashboard reference review](DASHBOARD_REFERENCE_REVIEW.md) records presentation ideas without importing browser-side scoring, storage or graph authority.

Windows uses the same scanner, job, policy, credential, and result contracts. The project cross-compiles for Windows, while the local broker transport remains deliberately disabled until a named-pipe adapter can mutually validate binary service SIDs with restrictive ACLs and real Windows adversarial tests. See [Windows support plan](WINDOWS_SUPPORT.md).

## Data flow

1. The user explicitly supplies either a local repository path or an authorized TLS `host:port` target.
2. The repository scanner walks supported source files and skips dependencies/build metadata. Native syntax adapters extract crypto-relevant call facts for Python, Java, JavaScript/TypeScript, C/C++, and C# while Go uses its standard AST; bounded lexical adapters remain an explicit fallback. The certificate scanner separately buffers only public PEM `CERTIFICATE` blocks and rejects ambiguous DER automatically.
3. The scanner records discovered, scanned, deliberately skipped, unsupported, and failed file counts.
4. Versioned CryptoDB rules evaluate bounded searchable evidence and normalized semantic facts. Native semantic facts redact non-algorithm string arguments before entering the result model.
5. The manifest collector separately inventories recognized declared cryptographic libraries as CBOM components; declarations never become algorithm-use findings.
6. A marker-only pre-reader reports private-key containers without collecting key bodies.
7. Findings are grouped into a component-level CBOM.
8. ADR 0217 supersedes the original default-GREEN/mixed-YELLOW interpretation. The engine adds schema-1.5 combined assessments (evidence-assessment-v2), normalizes quantum states to known-vulnerable RED or unestablished GRAY, and preserves independent classical explanations. No positive quantum acceptance profile is implemented. The reusable engine applies governed suppressions, evaluates PQC readiness independently from the operation-aware classical and named NIST standards policies, uses coverage as an input to every aggregate decision, and constructs report schema 1.5.0. The engine supplies one report timestamp for reproducible certificate-validity decisions. Bounded operation/confidence and optional typed cryptographic parameters distinguish key sizes, estimated strengths, curves, modes, protocols and operations without forwarding raw semantic facts or allowing target text to define policy behavior. RSA-2048 can be classical GREEN while PQC RED; MD5 can be classical RED while not being a PQC risk.
9. The CLI adapter writes JSON and offline HTML and optionally persists SQLite history. No telemetry occurs; network access exists only for the explicit TLS command.

For hosted execution, the control plane resolves a governed repository integration/ref to an immutable commit, selects content-addressed rules and policy plus an evidence mode, and enqueues a versioned `ScanJob`. It can register immutable tenant-scoped policy documents and separate immutable asset attributes/relationships. The 30-type relationship catalog is visible to administrators and future dashboards; context records retain provenance and validity but cannot select targets, trigger scans, traverse automatically, or affect findings/readiness. New profile and context identities use a server-selected SHA3-384 digest; a closed algorithm-labelled registry preserves legacy verification without permitting tenant-selected downgrade or unknown-algorithm fallback. A compatible runner requests a lease with the exact ordered ML-DSA-65 and Ed25519 public-key IDs for private keys it controls. PostgreSQL validates and binds that pair to the tenant/job/runner lease, creates a 256-bit repository-acquisition capability, returns it once, and stores only its SHA3-384 digest. The supervised worker propagates the exact organization/runner/job/lease/attempt/target authority to an acquisition adapter, heartbeats the exact active lease, applies operator-owned runtime/workspace/outbox quotas, independently inspects completed provider materializations, scans a private ephemeral workspace, honors cancellation, deletes source before publication, validates the result, creates an immutable canonical signing plan, verifies both custody-provider signatures against pinned public keys, and durably stores the exact signed object before upload. For GitHub, a separately authenticated credential broker redeems that authority before requesting one repository, contents-read token. The worker tracks at most four distinct tokens, revokes every issued token after exact commit/tree/blob acquisition under cancellation-independent bounded cleanup, and refuses to scan when cleanup remains uncertain. Closed failure classifications atomically requeue eligible attempts or transition them to `FAILED`/`DEAD_LETTERED` without storing raw errors. The worker runs one lease cycle at a time with bounded polling, backoff, shutdown, and exact-object outbox recovery. The API derives tenant and runner identity from authentication, reloads authoritative state, requires both signatures, and atomically stores the submission, signer-bound receipt, terminal state, closed lease, and audit. One exact evaluation profile now passes this complete path against private GitHub, KMS and PostgreSQL. Failed jobs never masquerade as successful empty reports; crash-time active revocation remains impossible after token loss without separately approved encrypted broker custody.

Continuous discovery begins outside the scanner and job contracts. A provider-neutral HTTP boundary delegates to a configured adapter; the GitHub adapter verifies the exact HMAC-SHA-256 body, delivery/event headers, unique JSON keys, and installation/repository mapping before stamping organization, integration, governed asset, repository, full ref, immutable commit, and server UTC time. Bodies/signatures are memory-only. Bounded concurrency and post-authentication tenant quotas protect intake without letting invalid traffic spend tenant quota. The deterministic reconciler implements exact replay plus `NEW`, `CHANGED`, and `UNCHANGED`. PostgreSQL serializes delivery and governed-asset decisions, verifies normalized records and SHA3-384 identities, and atomically stores the immutable forced-RLS observation plus one immutable `PENDING` intent for `NEW` or `CHANGED`; `UNCHANGED` and replay create no work. The intent cannot choose policy, rules, execution mode, owner, credentials, or network location. The governed dispatcher reloads the observation, current asset/owner, latest append-only dispatch configuration, exact repository mapping, active compatible policy, ruleset, evidence and execution mode. It creates one immutable deterministic `ScanJob` and outcome, records a fixed rejection, or appends a fixed-code bounded recovery attempt. Capped deterministic backoff gates retry eligibility; exhaustion creates one immutable dead-letter outcome. A separate append-only lifecycle boundary lets an organization administrator bind a bounded cadence, freshness thresholds, authenticated integration, and scope to one governed asset. Server-time reconciliation derives `AWAITING`, `CURRENT`, `STALE`, or `MISSING`; missing means expected evidence is absent and never implies GREEN or asset deletion. `RETIRED` requires a unique authenticated administrator request with a closed reason, blocks new observation and dispatch authority, and is never timer- or provider-controlled. A separate organization-bound `pqcscan-controller` workload calls only the one-transition endpoint with `{}`. It uses static loopback authentication for evaluation or exact TLS 1.3 mTLS/SPIFFE authentication, runs one bounded cycle at a time, and has no schedule, retirement, provider, policy, scan, remediation, or database authority. Multiple replicas coordinate through the existing serializable append-only transaction rather than a second durable lease. The controller and repository collector now have separate minimal images and a strict multi-replica Helm package with independent service accounts, ConfigMaps, CSI enrollment handoffs, disruption budgets, topology spread, probes, and default-deny networking. The package never accepts key bodies and remains non-runnable until approved image digests, identity providers, configuration, broker, and site-specific provider egress exist. Broader approved collectors remain planned.

PostgreSQL remains the only hosted authority during dependency failure. The API distinguishes process liveness from a bounded database-backed readiness check. A failed authenticated controller or collector cycle closes that workload's readiness and enters capped backoff without creating work, provider access, or a successful empty result; the next verified no-work or completed cycle restores readiness. The disposable normal topology locally qualifies PostgreSQL stop/start recovery without restarting application processes. It also qualifies collector-broker process loss and a two-replica rolling identity replacement: removing one independently enrolled certificate closes only that stale replica, the other replica remains available, and a pre-enrolled replacement recovers without provider issuance. A simultaneous PostgreSQL collector race issues exactly one server-selected authority. This does not qualify database failover, in-flight work recovery, the authorized live signer path, Kubernetes Service/PDB/node behavior, multi-node HA, or production operations.

Organizations that prohibit scanner access can instead submit a strict digest-bound external-evidence envelope. Reviewed adapters currently project PQCScan report 1.4, SARIF 2.1.0, and CycloneDX 1.6 JSON into safe observations. The gateway records acquisition type, source product/version/integration, target/revision, collection time, trust, visibility, and content identities. It recomputes deterministic posture and persists only normalized output. Imports are customer-attested and partial: known problems can be RED/YELLOW, but absence of problems cannot produce GREEN. Native hybrid-signed results and external imports remain separate provenance paths. The worker release boundary produces a multi-architecture OCI digest with SPDX SBOM, maximum BuildKit provenance, and keyless workflow/tag-bound Cosign verification. A separate Sigstore policy binds Kubernetes admission to that exact repository/workflow/tag authority and denies unmatched images; positive and negative private-registry admission are qualified locally. Split Helm charts now carry the reviewed worker and admission contracts into Kubernetes and OpenShift-compatible rendered profiles, while production controller and live-platform qualification remain open. Profile composition/activation, comparable external coverage certification, vendor-specific adapters, bounded relationship list/query/import workflows, importer workload identity, live qualification of managed result custody plus concrete App/TLS and portable on-premises custody, site-specific sandbox/egress qualification, observability, and the UI are still pending. See [External evidence ingestion](EXTERNAL_EVIDENCE_INGESTION.md).

The authenticated repository collector extends that core without broadening worker authority. A distinct `repository-collector` workload asks only for the next due run; the control plane derives one five-minute immutable authority from the latest administrator lifecycle and dispatch configurations. An independent credential-broker identity redeems that exact active run before a mapped GitHub App issuer requests one repository with `contents:read`. The supervised collector resolves one exact ref, immediately revokes that provider token before observation acceptance, submits only the normalized observation through its authenticated control-plane route, and closes immutable COMPLETE/FAILED coverage. Cleanup uses a cancellation-independent bounded context and two attempts; only 204, 401 or 403 is closed success, while unresolved revocation fails coverage. Migration 020 stores authority, coverage, and secret-free audit under forced RLS; completed or expired runs cannot obtain credentials or add observations. Migration 021 adds administrator-only, identifier-free 24-hour aggregate telemetry, exact-run fixed-code inspection, and one append-only recovery request per failed run. Recovery never reopens a run: it revalidates unchanged current lifecycle/dispatch scope, cadence and retirement, refuses overlapping authority, and creates a fresh five-minute authority for the same collector and exact target. One evaluation bearer/loopback topology now passes this path against live KMS/GitHub and creates an immutable scan job. Production mTLS workload execution, crash-safe revocation recovery, authenticated telemetry, HA, and broader denial/rotation/egress evidence remain separate qualification work.

TLS validates the exact host allowlist, resolves once, rejects any prohibited address, dials the validated address directly, and uses the requested name for SNI and certificate verification. Repository scans never invoke it.

Migration 022 replaces the webhook path's process-local quota with one tenant/integration forced-RLS PostgreSQL admission row shared by every API replica. Migration 023 adds authenticated append-only webhook-secret reference governance: tenant-unique idempotency, expected-version compare-and-append, contiguous active/revoked events, maximum 24-hour prior overlap, historical-reference rollback denial, fixed secret-free audit, and bounded administrator telemetry. Schema-3.0.0 route files contain mapping only; every delivery resolves the latest active/previous references from PostgreSQL and revoked, expired, missing, malformed, or unavailable state fails closed without restart or file replacement. Fresh secret copies, bodies, and signatures remain memory-only and are zeroed after verification. The concrete `vault_kv_v2_cert` resolver binds opaque references to exact operator-owned KV v2 mount/path/field/version mappings, authenticates with the API workload certificate, caches only a short-lived memory token, rejects deleted/destroyed/substituted data, and never falls back to `development_file`. Governance is Docker-PostgreSQL locally qualified; live Vault/GitHub evidence remains open.

The matching v0.40.0 worker and worker credential-broker images now execute as separate Docker Desktop Kubernetes workloads through the chart 0.4.1 identity path. One exact runner reaches only a strict loopback authorization denial over TLS 1.3 mTLS; tenant substitution is rejected before authorization and a credential-broker-role client is rejected with HTTP 401. One broker Pod restart, complete broker outage/recovery, worker restart with a fresh CSI leaf, enrollment replacement plus controlled broker remount, zero provider requests, secret-safe logs and complete resource cleanup pass. The profile deliberately uses evaluation `runc`, standard hostpath storage, memory development signing and a staged test helper. See ADR 0100.

ADR 0101 supplies the source replacements for both evaluation overlays. The worker's deployment-only `init-runtime` command creates or validates exact same-owner `0700` workspace/outbox leaves without repairing unsafe paths. The enrollment projector consumes one atomic, generation/freshness-bound public bundle; requires exact tenant/trust-domain runner identities and optional CA-signed CRL; publishes CRL before enrollment; binds source, outputs and state to SHA3-384; rejects generation/CRL rollback and tampering; and bounds last-known-good source loss before withdrawing authority. The projector has no key, credential, Kubernetes API, policy or posture authority. Protected v0.41.0 includes both commands; chart 0.5.1 invokes only same-image runtime init and keeps the stronger projector as an optional future authenticated distribution seam.

ADR 0102, protected v0.41.0 and chart 0.5.1 close the matching two-image local gate without adding an always-running projector. The independently verified exact worker image initializes its fixed private leaves as the same non-root identity; broker public enrollment and optional CRL use one ConfigMap directory. Enrollment and public-PEM loaders accept only safe regular files or exact contained Kubernetes `..data/<same filename>` links with stable before/after identity. The disposable live profile proves higher-CRL update, lower-CRL rollback closure, fresh worker enrollment without broker remount, restart/outage recovery, zero provider calls and cleanup. Raw ConfigMap enrollment remains distinct from generation-bound bundle governance. Production custody/egress/platform qualification continues separately while the immediate product edge moves to frontend stack and session architecture.

## Trust boundaries

ADRs 0093 and 0094 supersede the earlier worker and collector cleanup-ownership and crash-state descriptions. PostgreSQL appends separate secret-free AUTHORIZED state before provider issuance and ISSUED state before token delivery. A different lease or collector run for the same governed repository is quarantined while either remains unresolved; each exact active authority is capped at four records for bounded refresh/retry. The worker or collector returns each memory-only token over its authenticated local broker boundary, the control plane constant-time matches its algorithm-labelled fingerprint before provider egress, and the isolated broker performs GitHub revocation before CLEANUP_CONFIRMED is appended. Confirmation or recorded provider expiry releases quarantine. A lost token still cannot be actively revoked from the fingerprint; ADR 0095 keeps this secret-free behavior as the built/default profile and reserves encrypted recovery as a separately gated future adapter.

ADR 0095 resolves that product decision without adding a secret boundary. `secret_free_expiry_quarantine_v1` remains the default and only built credential-recovery profile; `encrypted_revocation_custody_v1` is reserved and unselectable. Each future authorization binds one immutable profile derived from authenticated organization governance constrained by the deployment capability allowlist. There is no target-, provider-, UI- or AI-selected mode and no automatic fallback. A future encrypted adapter remains confined to the isolated broker/reconciler plus a logically separate custody store, uses a dedicated registered cryptographic profile, and cannot alter scanners, observations, reports, signed results or deterministic posture. Even that profile cannot recover a token lost between provider issuance and durable sealing; the existing quarantine truth remains.

ADR 0097 preserves worker/broker isolation in Kubernetes by rejecting same-Pod sidecars as an insufficient security boundary. Standard NetworkPolicy and ordinary cloud identity are Pod-scoped, so one Pod could combine scanner and App-signing authority. The portable path instead uses a separate broker workload and mTLS. The broker authenticates one enrolled runner before reading the request, compares certificate organization/runner with immutable lease authority before control-plane/provider access, and authenticates cleanup before token parsing. The worker's remote client is strict HTTPS with bounded responses, no bearer/redirect/plaintext fallback and complete credential validation. Unix UID/GID transport remains a distinct same-host profile. Executable commands, separate packaging, matching release and pair admission are built; workload execution remains open.

The image supply chain is a separate trust boundary from workload enrollment and runtime authorization. Closed tag-only workflows build the worker, worker credential broker, controller, collector and collector broker from role-specific Dockerfiles; bind source, commit and release ref into keyless digest signatures; bind role for both broker types; and verify exact workflow-at-tag identity. Separate enforce-mode admission policies authenticate each fixed digest-form repository. Exact `@sha256:` globs prevent worker-versus-worker-broker and collector-versus-collector-broker confusion. Policies use fixed namespaced read-only registry Secrets only to retrieve signature bundles; no registry credential is mounted into an application workload. Digest admission grants no SPIFFE identity, tenant authority, provider credential, KMS/network access or posture authority. Release `v0.40.0` published all five role-specific images from commit `111210b3…`; all workflows succeeded. Independent Cosign, platform/SBOM/provenance inspection and Docker Desktop pair admission passed for worker digest `8eb06113…` and broker digest `3d2461f6…`, including unavailable and unrelated denial. Application execution, production policy-controller and platform qualification remain open.

The collector credential broker is an executable, independent TLS 1.3 workload boundary. It authenticates only exact fingerprint-enrolled `repository-collector` SPIFFE peers, derives organization and collector from the certificate, and requires those values to match immutable server authority before provider access. Its signed image, split identities and live certificate lifecycle are locally qualified. Migration 025 preserves secret-free collector issuance uncertainty and moves provider cleanup into this broker; observation acceptance still requires confirmed cleanup. The exact AWS KMS/GitHub collector rerun retained AUTHORIZED/ISSUED/CLEANUP_CONFIRMED with no token canary, resolved the approved commit, revoked with HTTP 204 and dispatched one immutable job. The complete evaluation worker scan also passes. Released workload execution, managed result keys, encrypted-custody policy, restricted egress and broader failure/recovery evidence remain unqualified.

The Secrets Store CSI Driver core is separately installed for the Docker Desktop evaluation profile from a pinned chart archive. Mounted-file rotation is enabled, Kubernetes Secret synchronization and provider token requests are disabled, and no provider, issuer, provider class, certificate, or key is installed. The privileged node driver is transport infrastructure only; production qualification remains independent per platform.

The selected workload-certificate direction is cert-manager CSI with an external signing issuer. Leaf keys are generated in node memory and mounted directly into one Pod, while only a CSR reaches the issuer. The pinned Docker Desktop provider foundation disables automatic approval and contains no issuer or certificate material. The strict chart has a closed cert-manager CSI mode: mounting-Pod ServiceAccounts create requests through CSI token requests and can use only separate exact controller, collector, broker-client, or broker-server policies binding issuer, namespace, SPIFFE URI, purpose, ECDSA P-384, and one-hour duration; the broker-server policy additionally binds the exact internal Service DNS name. Pinned approver-policy v0.27.0 and the external local Vault path are locally qualified with exact signer authority. A live drill cross-builds the real Linux binaries, stages them in memory-backed non-root Pods, consumes all four live CSI mounts, verifies exact role and purpose, denies cross-role impersonation, exercises public CRL and signer-outage closure, and creates no Kubernetes Secret. Strict loading accepts only regular files or contained Kubernetes atomic `..data/<same filename>` links and only owner-read with optional owner-write or group-read private-file modes. The API and collector broker can independently consume a provider-neutral bounded public CRL lifecycle: normal chain verification remains mandatory, the CRL issuer must be in the verified chain, revoked leaf serials are denied on new connections, and invalid or stale revocation data fails client-certificate traffic closed after the configured bound. Production authenticated revocation publication, rollback protection, telemetry, recovery, released-image execution, HA, and production qualification remain open.

Exact enrollment is a separate boundary from certificate issuance. `pqcscan-enrollment-projector` accepts a strict operator-governed plan naming the trust domain, exact SPIFFE identity, and one or two public-certificate paths for rotation overlap. It validates current client-only identity, rejects certificate-controlled tenant or role substitution, reads no private key, and atomically publishes the existing API registry schema. The local Vault drill qualified repeated projection from the three CSI-issued client leaves and cross-role denial. The file plan is evaluation-only; production requires authenticated enrollment administration, immutable audit, bounded source-failure behavior, and rollout/revocation telemetry. See ADR 0079.

Normal discovery service traffic is locally qualified through disposable cloud-free harnesses. The generated-certificate gate runs two controller, collector, and broker replicas with independent same-role identities; atomically removes each old fingerprint in turn; requires stale readiness, broker-client unauthorized closure, surviving-replica continuity, and replacement recovery; and then stops and restarts PostgreSQL under the final six workload processes. A unique governed fixture reaches the evaluation GitHub App signer only after exact collector, run, broker, tenant, and mTLS authorization. Altered authority is denied before signing; missing key material stops before the strict loopback denial server; restoration and rotation recover without broker restart; and the denial server never issues a credential. The joint external-Vault CSI phase retains automatic fresh-key renewal, bounded overlap/removal, broker process recovery, and exact API/broker client revocation without exporting Pod keys or creating a Kubernetes Secret. The imported-key KMS adapter is separately cloud-free qualified. Real GitHub/AWS provider qualification, App import/escrow, database failover, Kubernetes Deployment/PDB/node behavior and production custody remain open. See ADRs 0080 through 0086 and 0090.

- **Untrusted target content:** file names and content cannot drive execution; HTML uses contextual escaping.
- **Scanner process / host:** the local process inherits user read access and must be run least-privileged.
- **Rules supply chain:** embedded rules are trusted build inputs; future remote bundles require signatures and rollback protection.
- **Network boundary:** no repository scan connects externally. TLS collection is a separate explicit command with exact allowlisting, pinned DNS, address classification, and bounded deadlines.
- **Output boundary:** reports can contain source snippets, paths, and owner data. Local artifacts use private permissions and atomic per-file publication; encrypted centralized storage remains an enterprise concern.
- **Ownership boundary:** owner names, teams, and emails are personal/directory data. The scanner only records them; future synchronization and email delivery require separate authorization and retention controls.
- **Asset-context boundary:** organization attributes and relationships come from authenticated administrators or governed imports, not scanned content. They are same-tenant, immutable, bounded, provenance-bearing descriptions and cannot authorize targets, execute queries, trigger notifications, or alter readiness.
- **Control/scan boundary:** the API never scans untrusted content. Workers run separately with non-root identity, private ephemeral workspaces, resource limits, restricted egress, and no container socket.
- **Worker authority boundary:** jobs contain governed target references but no clone URL, credential, or local path. Provider credentials and private signing keys remain behind separate injected interfaces; the source workspace is removed before signing or upload.
- **Credential authorization boundary:** a private socket alone is not authority. The broker must authenticate independently and redeem the exact tenant/runner/job/lease/attempt/repository/commit capability against current PostgreSQL state. Plaintext capabilities remain memory-only; cancellation denies new redemption.
- **Workload-identity boundary:** runner and broker API calls may use TLS 1.3 mutual authentication. Authority comes only from one verified, enrolled SPIFFE URI SAN and an exact SHA-384 certificate fingerprint; request bodies, headers, and local configuration cannot assert a different tenant or role. Bearer and mTLS workload authority cannot be mixed on the same request. Complete replacement snapshots are validated before publication, identity and trust domain remain pinned, last-known-good use is bounded, and enrollment removal is enforced per request without API restart.
- **Retry boundary:** the complete dual-signed result is persisted privately before upload and exact bytes are retried. Randomized ML-DSA claims are never re-signed under the same idempotency key.
- **Lease-lifecycle boundary:** administrator cancellation is intent until an authenticated worker heartbeat closes the running lease. Renewal and classified failure reports bind the exact tenant/runner/job/lease/attempt; raw errors and client-selected terminal states are not accepted.
- **Resource-governance boundary:** only operator configuration can reduce runtime/workspace/outbox limits; jobs cannot select or expand them. Provider extraction limits are rechecked at the generic acquisition boundary, and container limits remain defense in depth.
- **Observability boundary:** liveness/readiness and metrics expose fixed aggregate state only. Tenant, asset, owner, repository, job, lease, target, credentials, snippets, paths, and raw errors are prohibited from probe output and labels.
- **Organization boundary:** every hosted authorization, row, object, queue lease, audit event, metric, and log is tenant scoped. The portable report stays tenant neutral; the result envelope binds it to an organization.
- **Job authority boundary:** hosted jobs reference authorized integrations and immutable commits. Clone URLs, credentials, local paths, and arbitrary TLS destinations are not accepted from the browser.
- **Result authority boundary:** a report is not trusted merely because its JSON is valid. New acceptance requires the current lease attempt, its exact organization-scoped ordered ML-DSA-65/Ed25519 key pair, both valid signatures, compatible versions, server receipt within the lease, and one atomic idempotency/terminal-state transaction. Neither component can be removed or substituted.
- **Signing-custody boundary:** core code constructs the only canonical result and JWT inputs, pins public key identity, and verifies every provider response before use. A provider's non-exportable declaration is configuration evidence, not attestation; concrete adapters still require security approval, least privilege, audit, rotation, and revocation controls.
- **Imported-evidence boundary:** an authenticated administrator may submit customer-generated evidence, but cannot select tenant, trust tier, visibility tier, mappings, or final status. The source payload is not stored; only reviewed normalized fields survive. Imported safe-only evidence cannot produce GREEN and is never labelled as a native signed scan.
- **Frontend boundary (ADRs 0104–0115; authenticated evaluation composition and enterprise context locally qualified):** a static React/TypeScript/Vite application calls only a same-origin Go BFF. `internal/webaccess` fixes provider-neutral session/store, token-custody, identity/governance-resolution and gateway contracts; exact no-fallback adapter selection; closed six-role permissions; opaque domain-separated session/login-binding/local-form/state/nonce/CSRF/provider-session correlation; redacted bearer types; idempotent expected-version rotation/revocation; and strict expiry/revocation/route/host/proxy closure. `internal/webbff` implements explicit OIDC or local activation/login, callback/session/logout as applicable, plus exactly six dashboard reads: portfolio summary, bounded asset page, exact asset detail, immutable history, same-asset comparison and current direct relationships. History and relationships use separate capabilities; auditors receive minimized history but not relationships, while analysts and administrators receive both. Every read revalidates current session authority, applies operation-specific role/query/path closure, proves live exact provider-token custody or current local account/version authority, then uses an organization-bound server credential through an evaluation-only no-redirect upstream adapter; the browser cannot choose the upstream host/path/credential or reach other control-plane routes. The real local path passes through authenticated control-plane API and forced-RLS PostgreSQL. Asset-detail 1.2 projects only reviewed current enterprise fields plus bounded latest-evidence algorithms and typed parameters from normalized findings. Separate paginated views expose only immutable evidence summaries, server-authored equivalence/change booleans and current one-hop relationship labels/provenance, never raw reports, relationship attributes or recursive traversal. `web/` provides strict runtime DTO validation, bounded in-memory pagination, three-theme accessible tables and explicit empty/error states. Evaluation-only `pqcscan-web` serves the real static build and these BFF contracts on loopback TLS 1.3. `make test-real-scan-dashboard` qualifies a production-engine RSA scan through hybrid acceptance/PostgreSQL/BFF and exact React rendering. No-evidence and unknown parameters remain explicit. The browser stores no evidence, uses no browser authorization header, remote module/asset, target HTML or service worker, and does not calculate posture, acquisition equivalence or missing parameters. SAML normally federates through an approved identity broker. Customer API gateways remain edge controls; the control plane remains final tenant/role authority. SaaS, dedicated, BYOC, on-premises and air-gapped profiles share one future signed Go-BFF/static-UI artifact and versioned API contracts. Production delegated BFF identity, assigned-owner authorization, durable identity/custody, trusted-proxy HTTP adapter, signed packaging and complete browser qualification remain open.
- **Administration and user-identity boundary (ADRs 0113–0115/0164):** deployment/platform administration is distinct from organization administration and grants no implicit customer-evidence access. Installation establishes production-managed local private administration; current administrators may later select one tested provider per access plane, and outage never falls back. Evaluation local/OIDC composition remains separate. Authentication proves a subject; governance derives tenant/role; owner-directory verification remains separate. The private administrator UI and approved API automation call the same versioned provider domain operations; neither receives direct database access or separate authority semantics. Browser and non-browser transports have distinct anti-replay/authentication controls before converging on identical capability, tenant, expected-version, idempotency, RLS and audit enforcement. Privileged APIs are absent from the public user plane. Provider mutations are strict, audited and secret-reference-only; one administrator is default and policy may add step-up/approval.
- **Local account lifecycle core (ADR 0116; C1C1 locally qualified):** migration 030 and the local provider add optimistic lifecycle versions, distinct one-use recovery authority, current-password rotation, non-authenticating recovery/disabled states and terminal verifier-erasing removal. Credential and principal revocation versions independently close sessions. Operator status/disable/remove require exact expected version; a serializable lock over all active administrators prevents concurrent mutations from removing the final active administrator. Recovery initiation and browser/admin mutations remain unavailable until C1C2/C1C3 compose supported completion and authorization paths.
- **Local browser password/recovery boundary (ADR 0118; C1C2 locally qualified):** local mode alone exposes authenticated current-password change and operator-recovery completion forms. Password change binds the current session digest, CSRF cookie, current password, account/subject and exact credential/lifecycle versions, then atomically rotates the opaque session after the verifier/revocation update. `pqcscan-db begin-local-admin-recovery` creates one exclusive private bearer file before storing only its purpose-labelled digest; beginning recovery immediately invalidates sessions. Completion consumes the bearer, installs a fresh verifier and creates a fresh session. Both forms reuse exact Origin/media/field/body/intent/concurrency closure. No migration, new cryptographic use, email delivery, self-service initiation, production selection or MFA is added.
- **Governed peer-administrator boundary (ADR 0119; C1C3 locally qualified):** local organization administrators list bounded safe account status and use distinct add/disable/remove forms. Every mutation requires session, CSRF, one-time intent and current-password step-up; actor/tenant/roles and actor/target versions come from server state. Self-mutation is denied, final-admin locking remains deterministic, and migration 031 commits the mutation, immutable forced-RLS idempotency receipt and actor audit atomically. Add shows one evaluation activation credential once and persists only its digest. `/admin/*` is reserved to the BFF. MFA/two-person approval and production identity remain separate.
- **Administration observability boundary (ADR 0120; B1 built):** `/admin` is an authenticated role-aware, secret-free navigation shell; route visibility does not confer operation authority. Mandatory tenant-scoped security audit is separate from minimized user activity, configurable diagnostics and metrics/traces. Diagnostic filtering can never suppress privileged audit. Future DEBUG windows, sinks, retention, legal hold and exports require governed, versioned operations; raw bodies, evidence, provider errors, credentials and private material are prohibited from every event class. See [Administrator activity logging](ADMIN_ACTIVITY_LOGGING.md).
- **Administration status boundary (ADR 0121; B2A built):** one strict provider-neutral reader returns exactly seven ordered closed records for either tenant-bound organization administration or tenant-free platform operations. The BFF chooses scope from current server governance and accepts no scope/tenant query or body. Configuration and health are independent: configured-without-live-probe remains `UNKNOWN`, while unbuilt capability is `NOT_APPLICABLE`. The evaluation adapter reports startup-safe facts only; forced-RLS organization inventory and live dependency probes remain B2B. No free-form error, endpoint, secret reference, count, customer evidence or generic configuration object crosses this boundary.
- **Authoritative organization-status boundary (ADR 0123; B2B1 built):** a repeatable-read forced-RLS projection derives current enabled non-retired integration/schedule presence, immutable policy registration and audit persistence for the authenticated organization. The control plane exposes one organization-admin-only read; the BFF uses its existing tenant-bound server credential and revalidates media, size, schema, scope and tenant before displaying it. Presence never becomes health, registration never becomes activation, and no count/ID/evidence/secret/raw error crosses the boundary. Live platform health remains B2B2.
- **Live platform dependency boundary (ADR 0124; B2B2A built):** platform status calls only the configured control-plane `/livez` and `/readyz` through a bounded no-redirect client without bearer authority. Exact JSON/media/status under 1 KiB distinguishes API liveness from PostgreSQL readiness. An unreachable API blocks the database check to `UNKNOWN`. Output is tenant-free. Worker/collector freshness remains unknown until B2B2B provides separate authenticated aggregate authority.
- **Aggregate workload-freshness boundary (ADR 0125; B2B2B built and locally qualified):** successful authenticated runner and repository-collector operations update server-time heartbeat metadata under tenant forced RLS. One pinned security-definer projection returns only deployment-wide latest worker/collector timestamps. A distinct tenant-free exact-role reader credential accesses the fixed route; organization credentials cannot. The BFF caps and revalidates the response and exposes only fresh/stale/unknown states, never tenant/workload IDs, counts, jobs, targets, evidence or raw errors. Fresh means at least one authenticated component contacted the control plane within ten minutes, not complete fleet or desired-replica health. API/PostgreSQL loss remains blocked/unknown.
- **Explicit administration-persona boundary (ADR 0126; B2A3 built and locally qualified for evaluation):** the shell identifies active organization-versus-deployment scope and exact signed-in role before presenting status. Platform operators have a distinct `DEPLOYMENT` resource scope, cannot combine with customer roles and receive no portfolio/policy/evidence/organization-administrator capability. The local launcher provisions a separate exact-role platform identity and private activation path; organization-admin lists/mutations cannot target it. The shared local RLS partition is evaluation identity storage context, never platform authorization. Production federation, MFA and delegated platform identity remain open.
- **Privileged administration reachability boundary (ADRs 0127/0131; contract built):** customer network infrastructure owns private administration reachability, while PQCScan retains final identity/role/scope/operation/audit authorization. The pure contract closes startup profiles over local loopback evaluation, production user and production admin and derives route classes so public user can never receive privileged mutation authority. Listener/gateway packaging is not implemented; private network location and proxy headers never grant authority.
- **Managed-local installation bootstrap boundary (ADRs 0128/0131/0154–0157/0164; built and locally exercised):** installation uses one private administration-only managed-local lifecycle and requires no OIDC, SAML, LDAP or Active Directory infrastructure. Production administrator authority is represented by one tenant-scoped governed local-membership group rather than the installer or first browser. Strict adjacent transitions, two-credential recovery-ready proof in the current profile, one-use bootstrap consumption, all-or-none activation and permanent setup closure are built. External providers and the public user plane cannot enter bootstrap. The installer is not a group member or runtime dependency.
- **Staged production identity-proof boundary (ADR 0155; managed-local profile built and PostgreSQL-local exercised):** append-only monotonic staged configurations permit correction while only the latest precedes a maximum-ten-minute set containing provider-configuration, real-authentication, administrator-group, assurance and recovery-readiness facts. Managed-local proof verifies both a primary and distinct recovery administrator with the real bounded password verifier and throttles but creates no session/custody. Exact current group, membership, account and revocation versions are row-locked and revalidated; direct SQL, incomplete sets, secret-shaped fields, replay changes, stale authority, expiry and append-only revocation close. Schema 1.0.0 is managed-local baseline only; external/MFA producers and activation qualification remain separate.
- **Atomic managed-local activation boundary (ADR 0156; built and PostgreSQL-local exercised):** one lifetime maximum-thirty-minute purpose-labelled bootstrap digest and one current five-fact proof authorize a single organization transaction. Exact bootstrap/proof/config/group/two-account rows are locked; only the primary/recovery accounts activate; group/account/revocation versions advance; bootstrap becomes permanently consumed; immutable receipt/audit commit with the state. Deferred database constraints deny partial activation. Route authority changes from setup-only to admin read/mutation, and active authentication derives role from group state rather than stored account roles. No listener/browser deployment or external/MFA activation is claimed.
- **Private-browser activation continuity boundary (ADR 0157; locally qualified):** one isolated private POST accepts only the deliberately supplied installer capability under exact HTTPS Origin/fetch-media/field/size/concurrency controls. A no-listener composition supplies all tenant/profile/proof/group/account/assurance/version/time authority, rechecks setup immediately before the atomic transaction and refuses reconstruction after activation. Real Chrome proves first success, replay denial and public 404. Disposable PostgreSQL proves wrong/stale/concurrent closure, installer independence, administrator rotation/final-member protection and peer recovery after graph reconstruction with capability deletion and old-password denial. Released listener/gateway packaging and approved installer custody remain unqualified.
- **Identity access-plane and later-provider boundary (ADRs 0138/0158/0164-0166):** controlled evaluation may explicitly exercise managed-local, OIDC, SAML 2.0-brokered or direct LDAP/AD profiles. Production installation activates managed-local administration first. The provider-management domain service and typed forced-RLS PostgreSQL store require current managed-local private-administrator authority for secret-free OIDC/SAML candidates bound to one user or administration plane, a minimized one-subject test proof and optional policy evidence. Exact receipts, audit and deferred database guards close replay, cross-tenant and partial writes. They grant no route/session authority and have no HTTP adapter yet. Exactly one primary provider is active per plane; inactive candidates do not create routes/sessions, and no outage selects fallback.
- **Identity lifecycle-default boundary (ADR 0158; design fixed, flows planned):** no public self-registration or default passwords; private administrators create local accounts and one-use public flows establish/reset passwords; external JIT requires exact provider authentication plus governed group/role mapping; SCIM is optional later; issuer/immutable subject—not email/display name/username—owns identity; and provider migration revokes old sessions/disables old login without outage fallback. Public/private production origins/listeners/processes plus distinct cookies/audiences/keys remain `PQC-050` packaging work.
- **Ordinary managed-local user boundary (ADR 0159; core/PostgreSQL locally exercised):** a current group-derived administrator creates a maximum-24-hour invitation with safe immutable identity and ordinary roles only. One opaque body is returned once while only its purpose-labelled digest persists; no account/verifier exists until the user supplies a screened password. One transaction creates the ACTIVE account/verifier/principal, consumes the invitation and commits immutable receipt/audit. Competing provision/activation, replay, expiry, revocation/reissue, wrong/cross-tenant authority, partial SQL and canaries close. Existing governed recovery supplies administrator reset plus immediate session revocation. Stored ordinary roles are honored only with an ordinary-user activation receipt, so removed administrator candidates remain denied. ADR 0160 supplies the public browser composition without changing invitation authority.
- **Public managed-local user browser boundary (ADR 0160; locally exercised):** an exact active production-user binding composes activation/login/session/logout only. Maximum-ten-minute form/binding digests are one-use, tenant-forced-RLS and immutable after consumption. Activation accepts invitation ID, capability and confirmed caller-owned password while tenant/identity/roles remain server-side; login accepts username/password through the production provider. Only ordinary roles establish distinct host-only user form/session/CSRF cookies. Every request revalidates current principal, role provenance, credential/revocation-bound custody and expiry; CSRF logout revokes before clearing. Public composition cannot accept administration routes or credentials. Real Chrome and disposable PostgreSQL pass locally; released listener/gateway, invitation delivery, HA/load/browser breadth and production qualification remain open.
- **Federated provider-test boundary (ADRs 0161/0163/0164; strict evaluation proof paths built):** exact OIDC and isolated SAML validation project immutable subject, stable group and assurance facts without tokens/assertions. The current two-subject five-fact contract remains useful optional recovery/conformance evidence, but is not installation authority or a universal provider-enablement prerequisite. `PQC-043C2B3` must durably separate one current-administrator mutation authorization, one successful exact test subject and optional policy-selected second-subject/approval evidence before atomic later enablement. Email/name/domain never link identity; provider/protocol/issuer/client mismatch never falls back.
- **Production local private-route boundary (ADR 0139; contract built):** active managed-local user/admin bindings derive fixed POST routes. User cannot receive admin operations; admin routes are private, form/body bounded, and mutations require session/CSRF/current-password step-up. Recovery begin requires protected one-time-file handoff. No handler or activation exists.
- **Recovery capability handoff boundary (ADR 0140; built/cloud-free tested):** recovery bearer publication is exclusive `0600` under an absolute `0700` root, never returned to browser/log/error, and deletion verifies the exact file. Traversal, overwrite, symlink and unsafe modes close; Windows awaits ACL qualification.
- **Recovery issuance ledger boundary (ADR 0141; built/PostgreSQL-local exercised):** bearer-free organization/request/account authority advances only through adjacent publish/activate/retrieve/delete/close states with exact versions, expiry, forced RLS and append-only events. No bearer or local path persists; coordinator/reconciliation remains separate.
- **Recovery reconciliation supervision boundary (ADRs 0143/0144; built and cloud-free tested):** ordered authorize/publish/activate operations retain only the capability digest. Exact managed-local status repairs activation-success/ledger-failure crashes; conflict stops, NOT_ACTIVE compensates, and expiration cancels provider authority before cleanup/deletion/closure. PostgreSQL provides ledger adaptation and bounded tenant open listing. A single-cycle supervisor runs immediately, permits no overlapping cycle, uses reviewed interval/backoff/shutdown bounds, closes identifier-free readiness after repeated failures, restores it only after success and never places raw errors or recovery authority into events/status. Handler and private-listener composition remain next.
- **Private production-local recovery handler boundary (ADR 0145; contract built/cloud-free tested):** two fixed POST-only routes accept at most 4 KiB through exact same-origin form media. Recovery begin requires production-class one-use form authority, exact managed-local session authority, CSRF, current-password step-up and server-bound actor/target/version data. Completion accepts only form token, private-file bearer and confirmed new password while organization, request IDs, account, username and versions remain server-authored. The workflow starts the existing ledger/file/provider coordinator, marks retrieval only after provider completion and deletes/closes through reconciliation. Responses, headers, errors and workflow contracts expose no bearer/password/raw dependency detail. No handler is registered and durable production form/session/authority adapters remain next.
- **Durable production-local recovery adapter boundary (ADR 0146; built and disposable-PostgreSQL exercised):** migrations 042/043 add forced-RLS immutable peer/target/version authority and one-use form/binding digests with a hard active ceiling, exact replay, atomic consumption and database-enforced no-reopen. No cookie, bearer, password, file path or raw body column exists. A tenant-bound adapter supplies coordinator authority, begin/complete form persistence and exact issuance reads. The managed-local session adapter resolves the opaque session through the global locator, reloads current tenant/role/revocation/account state, validates CSRF and custody, proves the current password through the real bounded provider, and returns only safe exact actor versions. Exact six-route administration registration rejects user/evaluation/partial/reordered/substituted sets before mutating the mux. No deployable private listener or browser form-issuance composition exists yet.
- **Production recovery form-issuance boundary (ADR 0147; built/cloud-free tested):** a tenant-bound issuer generates fresh opaque form and login-binding values, persists only their digests with exact server-authored session/target/version or recovery/account/version authority, derives stable bounded request identities and returns only the two browser values, fixed action and expiry. Cross-tenant, noncanonical, zero-version and unsafe-TTL authority fails before issuance. It creates no listener or target chooser.
- **Exact recovery composition boundary (ADR 0148; built/cloud-free tested):** one constructor wires the real production store/provider/file/coordinator/workflow/supervisor/issuer/session/handler/private-mux graph from an exact active administration binding. Public-user or incomplete authority fails. Listener and browser qualification remain separate.
- **Private recovery browser boundary (ADR 0149; locally qualified for Chromium):** real Chrome submits begin/completion forms over disposable private TLS with browser-generated Origin/cookies/media; success is empty, replay fails and a separate public listener returns 404. Exact composed restart/file/dependency recovery remains next.
- **Exact recovery restart/file boundary (ADR 0150; locally qualified):** the real composed PostgreSQL/provider/private-file graph survives complete reconstruction between begin and completion, deletes the handoff before SUCCESS closure and replaces the password with old-password denial. Live dependency outage recovery remains next.
- **Live recovery database-outage boundary (ADR 0151; locally qualified):** the exact composed supervisor stays alive across Docker PostgreSQL stop/start, closes identifier-free readiness and restores it without application restart. Provider/file fault recovery remains next.
- **Recovery provider/file fault boundary (ADR 0152; locally qualified):** provider-status failure preserves FILE_PUBLISHED until exact restoration; file deletion failure preserves CLEANUP_REQUIRED/EXPIRED until restored verified deletion, then closes EXPIRED without false success.
- **Manual recovery evaluation boundary (ADR 0153; evaluation-only):** an exact disposable PostgreSQL/provider/file composition serves self-signed private localhost forms and keeps generated password/recovery bodies in `0600` state or explicit clipboard operations. PID ownership and stop cleanup are enforced. It is not production listener packaging.
- **Production-managed local password boundary (ADR 0132; verifier foundation built):** `internal/identityprovider/localmanaged` is separate from evaluation identity. It binds exact RFC 9106 Argon2id parameters, a fresh salt, versioned NIST-length/NFC/no-composition policy, an immutable algorithm-labelled common/expected/compromised-password blocklist snapshot and a one-to-four-operation resource ceiling. Password and verifier formatters are redacted; password bodies remain caller-destroyed memory only. No production account, database, bootstrap, browser, session, recovery or audit path consumes it yet.
- **Production local account boundary (ADR 0133; B1 built and PostgreSQL-local exercised):** separate forced-RLS production account/principal/source tables bind screened verifiers to named immutable governance mappings. Staged accounts cannot authenticate. Active accounts use real/dummy bounded Argon2 verification, account/source throttles, generic denial, exact credential/revocation session references and minimized audit. The application role has only column-level throttle updates; account IDs remain organization-bearing. No application activation, browser route, password/lifecycle/recovery mutation or production claim exists.
- **Production local lifecycle boundary (ADR 0134; B2A built and PostgreSQL-local exercised):** strict tenant/request/actor/target/version-bound disable/remove operations use immutable receipts, deterministic active-administrator locks and atomic state, credential, lifecycle and principal-revocation updates. Self-action and final-active-administrator removal close. Existing session references fail immediately; removal erases all verifier/policy/blocklist material. Password change, recovery, activation and browser composition remain absent.
- **Production local password-change boundary (ADR 0135; B2B1 built and PostgreSQL-local exercised):** a one-use form-intent and exact account/subject/version request proves the current password, screens and rejects reuse of the new password, installs a fresh production verifier and atomically revokes prior credential/principal/session authority. Safe receipt preflight preserves exact replay across restart/blocklist change; changed request or intent reuse closes. Password bodies remain outside persistence/audit. Recovery and browser composition remain absent.
- **Production local recovery boundary (ADR 0136; B2B2 built and PostgreSQL-local exercised):** an exact peer administrator initiates one-use bounded recovery without receiving password authority. Begin stores only a purpose-labelled digest, enters non-authenticating recovery and revokes sessions; completion enforces expiry/ten-failure ceiling, screens and rejects reuse, restores only the prior active/disabled state and clears recovery while advancing all versions. Self/final-admin recovery, email, self-service and implicit break glass close.
- **Production local runtime composition boundary (ADRs 0137/0158; C1 built/cloud-free tested):** one strict configuration permits only baseline production user/admin plus `local_managed_v1`, exact blocklist descriptor/path and bounded concurrency. A stable regular non-symlink permission-safe blocklist is strict-decoded, content-verified and matched to deployment configuration before constructing the production provider. Routes are derived from the identity profile. This foundational runtime creates no default list/account/password, evaluation/external fallback, browser handler or secret; ADRs 0159/0160 separately compose ordinary-user provisioning/public login, while Windows blocklist loading still closes pending ACL qualification.
- **Emergency administrative recovery boundary (ADR 0130; planned):** `EMERGENCY_ADMIN` is a distinct private, independently authorized, short-lived, visibly marked and capability-bounded recovery actor. Break glass never activates automatically or impersonates an administrator; ordinary scope is identity/MFA/session/audit repair only. Enhanced/high assurance requires dual control. Application break glass assumes PostgreSQL/control plane availability; infrastructure outage follows disaster recovery.
- **Local manual-composition boundary (PQC-049A1; built and locally exercised):** `scripts/start-local-web.sh` composes the already-approved evaluation-only PostgreSQL, local identity, API, browser TLS and Go-BFF/static-UI adapters without introducing a production fallback. It consumes one protected operator-owned `.env`, generates distinct fresh internal organization and tenant-free platform-reader bearers plus registered-profile ECDSA P-384 localhost certificate material under ignored private state, never prints secret values, and installs no trust. Startup refuses unowned listeners; status/stop trust only exact launcher PID files whose process commands match repository binaries; no forced kill or broad cleanup is used. PostgreSQL persists deliberately across web/API stops. See [Local authenticated dashboard](LOCAL_WEB_DASHBOARD.md).
- **Sponsored administrative-agent boundary (ADR 0117; built documentation only):** human, workload, automation and AI-agent principals remain distinct. A future agent uses a separate workload-authenticated ingress and one server-side, sponsor-owned, expiry/resource/operation-bound delegation; it never reuses a human password/session or receives universal administrator authority. Browser and agent paths converge on the same domain operation, current governance, forced-RLS transaction and immutable safe audit. Prompts, model/tool output and target/evidence content remain untrusted and cannot select tenant, role, capability, target, credential, network, policy, cryptographic profile or posture. `OBSERVE` precedes `PROPOSE`; individually approved `EXECUTE` tasks follow only after human identity, MFA and approval maturity. See [Administration UX Task Catalog](ADMIN_UX_TASK_CATALOG.md).

`PQC-045C` completes the presentation-only styling layer: explicit light, dark and high-contrast themes, responsive hierarchy, compact navigation, contained keyboard-scrollable tables, expanded deterministic Storybook states and retained synthetic visual references. It adds no browser persistence, schema, posture transformation, tenant authority or deployment claim.

`PQC-049A` and ADR 0110 add a separate test-only browser boundary. Exact Playwright/axe/Core versions and a digest-pinned Noble image run nine synthetic Chromium tests against visibly separate fixture and production-default same-origin DTO paths. The canonical local test phase mounts source and baselines read-only, runs without network or forwarded host environment, and compares five reviewed Linux images at zero changed pixels. Browser assertions cover method/origin/header authority, no persistent browser state/service worker, keyboard focus, automated axe checks, exact 390-pixel reflow, closed response/session states and inert target-shaped HTML. This does not implement or qualify the live BFF listener, cookies, OIDC/SAML, PostgreSQL, CSP, gateway, supported-browser matrix, manual WCAG assessment or production packaging.

`PQC-047A2` and ADR 0111 add the first executable local composition. Evaluation-only `pqcscan-web` serves a bounded immutable startup snapshot of the real Vite build and the existing BFF on one loopback TLS 1.3 origin. It requires real OIDC code/PKCE/JWKS, an exact authenticated provider-subject to operator-governed principal mapping, PostgreSQL session metadata, bounded in-memory evaluation token custody and one exact control-plane reader. Secrets are prohibited from JSON and enter only through three fixed process-environment boundaries. Static files cannot reach `/auth` or `/v1`; unknown API routes cannot fall through to the SPA. Full disposable and opt-in Chrome lifecycles prove signed ID-token/nonce/issuer/audience verification, Secure cookies, PostgreSQL-backed reads, CSRF logout, revocation and React execution without inserting a session or fabricating a cookie. Every authenticated request now also proves the exact custody reference remains live; custody loss closes and revokes the session. Production identity/custody, trusted proxy, embedded signed artifact, HA and live provider qualification remain open.

## Deployment assumptions

The local scanner remains a single Go CLI on a trusted analyst workstation or ephemeral CI runner. Results stay on local disk unless explicitly uploaded by a future worker. SQLite history is explicit and optional: JSON/HTML remain the default, while `--database` transactionally stores normalized facts and the immutable report snapshot. The comparison component reads two snapshots for the same asset and produces a derived JSON delta without mutating history.

The hosted target is a portable modular control plane, separate worker, isolated credential broker, evidence ingestion gateway, PostgreSQL, and optional S3-compatible object storage. The organization-scoped schema, row-level policies, exact-pair hybrid leases, heartbeat/cancellation/failure lifecycle, dual-signature result transaction, external normalized-import records, development Compose database, local authenticated HTTP service, supervised repository worker, local-Git and governed GitHub API acquisition, exact-repository/read-only GitHub token issuance, operator resource policy, minimal probes, hardened evaluation worker image/profile, TLS 1.3 runner/broker mTLS authentication, provider-neutral certificate/trust/enrollment hot reload, verified non-exportable-signing contracts, AWS plus Google Cloud KMS result-signing adapters, the first independently verified signed development worker image, local fail-closed Cosign v3 bundle admission, split Kubernetes/OpenShift-compatible worker Helm packaging, render-qualified discovery workload packaging, and locally admission-qualified role-bound discovery images are implemented. Static bearer files, development signing seeds, the broker's evaluation RSA file, exportable TLS key files, and the evaluation container are not production identity, key custody, or isolation. The worker does not hold the GitHub App private key. Production OIDC for users, importer identity, an approved workload-certificate issuer/enrollment integration, authorized live cloud qualifications, approved concrete non-exportable TLS/App and portable on-premises result adapters, attestation policy, immutable identity audit, restricted egress, policy-controller and collector/controller HA, OpenShift and air-gap qualification, live orchestrator qualification, and independent production release approval remain. Provider-specific managed services remain adapters, and correctness cannot require public internet access.

Mutual worker/broker Unix peer identity is also implemented through a provider-neutral verifier with Linux, macOS, and FreeBSD adapters; unsupported systems fail closed. This proves the configured local operating-system accounts, not executable provenance, so dedicated production identities and sandboxing remain required.

## Security principles

- Inspect only private-key header markers, stop before body processing, and never persist key bodies or fingerprints; certificate collection is public metadata only.
- No execution of scanned code, dynamic imports, or implicit network access.
- Bound file sizes, evidence size, recursion scope, timeouts, and future network destinations.
- Default to GRAY when coverage is absent or incomplete; known vulnerable findings still resolve RED, while mixed classical/PQC inventory resolves YELLOW.
- Keep collection separate from policy and AI. PQC, classical, standards, and coverage decisions must be reproducible, independently explainable, and auditable.
- Never collapse “quantum-vulnerable,” “classically weak,” and “disallowed under a named profile” into one status. Unknown parameters or incomplete coverage prevent GREEN.
- Treat suppressions as governed policy inputs only after authenticated approval and immutable job binding. Target-owned owner/justification/expiry text is not authority; new default scans ignore it, and hosted results reject ungoverned claims. Preserve historical suppressed evidence without re-approving it; private-key findings remain non-suppressible.
- Minimize stored evidence, escape report content, and make rule versions visible.
- Keep notification delivery outside the scanner. Sending requires an authenticated actor, verified recipient, policy check, rate limit, approved template, delivery status, and immutable audit event.
- Model an assigned owner as a named person with a validated email. Record platform context and generate last-scanned timestamps inside the scanner rather than trusting caller-provided scan dates.
- Default hosted evidence to metadata only. Bounded snippets require explicit policy and remain capped; private-key bodies are prohibited in every mode.
- Resolve mutable repository refs before enqueueing and evaluate only an immutable commit with versioned rule and policy digests.

## MVP to enterprise

The reusable engine is the shared collection/report core for CLI and authenticated worker adapters. `ScanJob`, `HybridResultSubmission`, the worker orchestration boundary, and the PostgreSQL repository provide the versioned hosted seam without changing current CLI behavior. Local invocation evolves to queued jobs; embedded rules to signed governed bundles; JSON artifacts to SQLite and then the organization-isolated PostgreSQL service; local outputs to signed attestations and APIs. New scanners remain plugins against the normalized contract. Enterprise capabilities add RBAC/SSO, KMS, collectors, scheduling, observability, and HA without moving compliance logic into generative AI.

`PQC-052` makes production-quality repository ecosystem coverage a P0 gate rather than an implied property of parser availability. The current eight language targets retain the same detector and normalized-evidence boundaries, but each claimed library/API/build/configuration profile must have a versioned support-matrix cell, ground-truth quality and coverage measurements, explicit resource/security limits and approved representative-repository evidence. Unknown or unmeasured semantics stay unsupported or coverage-lowering; adding more languages cannot compensate for shallow current-language coverage.

## Current validation boundary

RESTIC-SCANNER-1 / ADR 0288 adds exact-import Go source evidence for the four
fixed families without a new authority service. Owned AST call → opaque closed
fact (bounded direct requested KDF integers only) → versioned per-call finding
→ deterministic GRAY/review and current CLI/report/CBOM. One pinned public
selection yields 23 new locations, 36 preserved, 59 total in both builds with
unchanged coverage and RED. Local acceptance and final review remain distinct;
no deployed build/purpose, cryptographic strength or production qualification.

ADR 0251 / C9B: exact JCA factory admission → bounded public selector / common
SHA alias or opaque unknown → independently identified hash/KDF factory observation
→ deterministic classical failure or review → minimized report/CBOM. Weak known
selectors cannot become green; modern/unknown factory requests remain GRAY and
never prove runtime hashing/derivation, provider choice, KDF parameters, or key
strength. Java v5 labels only the two new rules, retaining existing v4 identities.
Five measured Spring Security sites are visible in both parser modes; schema,
tenant and execution authority are unchanged. Full Java qualification remains open.

ADR 0250 / C9A: exact-import Go RSA call → opaque method/role/hash profile →
independent normalized source finding → deterministic weak/raw review/failure →
safe report/pruned metadata. No key bodies, target execution, key strength or
runtime/implementation approval; unsupported options/context remain explicit.

ADR 0257 / C9F: exact-import Go crypto/rand or crypto/subtle source call →
argument-free rule-specific AST fact → distinct per-call normalized finding →
deterministic GRAY/review policy → safe JSON/HTML and CBOM. The independently
reviewed complete securecookie tree moves from four to six source findings in
both parser builds without source execution or private material. These calls
do not prove runtime entropy, correct authentication or PQC readiness; CTR,
MAC interfaces and the conditional AES factory remain separately unresolved.

ADR 0258 / C9G: exact-import Go crypto/cipher NewCTR call → optional immediate
same-local XORKeyStream linkage in the same lexical block → one opaque,
role-specific CTR source finding → deterministic GRAY/review policy →
report/CBOM. Securecookie's two independently reviewed CTR regions now appear
in both builds, but the block algorithm, IV provenance, runtime direction,
authentication and execution remain unknown. A construction-only call is
distinct from the bounded transform region; neither proves AES-CTR safety.

ADR 0249 / C8C4C: bounded same-file receiver declarations/state → opaque nullable/
field source facts → versioned conditional/field roles → deterministic unknown/
review and compatible report/metadata. No runtime, key or object-state assurance;
unfinished semantic work closes collection coverage through an optional budget seam.

ADR 0248 / C8C4B: same-file bounded directives → scoped global/type-alias context
→ existing closed primitive observations → deterministic failure/review → safe
report/metadata consumers. No build/cross-file authority is inferred; strict pruned
factory metadata preserves weak HMAC failure without key/runtime approval.

ADR 0247 / C8C4A: read-only project XML → closed declared framework tokens and
fixed unresolved markers → existing CBOM/JSON/HTML context. No build/restore/import
execution, source binding, algorithm availability or posture authority. Effective
build context and independent ecosystem qualification remain open.

ADR 0246 / C8C3: read-only owned static shapes → opaque fixed MAC/hash/SHA-3
profiles → independent source/candidate observations → versioned failure/review
and metadata/report projection. No runtime/platform/implementation qualification,
private material or positive quantum assurance is inferred; authority unchanged.

ADR 0245 / C8C2: read-only owned source shapes → opaque construction/request
profiles, separately from source operations → deterministic failure/review →
qualified offline labels and minimized hosted numeric projection. No request
becomes measured strength or actual-parameter approval; legacy runtime/build/
framework and independent qualification remain open. Schema/authority unchanged.

ADR 0244 / C8C1 extends that read-only path to direct framework/ASP.NET PBKDF2:
owned static API → opaque arguments/public literal profiles → distinct per-call
findings → deterministic floor/review decisions → report/worker metadata.
Passwords/salts/output lengths never become evidence or key strength. Four ASP.NET
sites now remain visible with unknown context. Construction/framework and independent
qualification remain separate; no database, execution or external authority changes.

ADR 0243 / C8B extends the existing read-only C# flow to hash/RNG source inventory:
bounded ownership/receiver checks → key-free factory/generation/candidate facts →
deterministic review or known-weak-selection verdict → metadata-only-compatible
labels/parameters/report. It observes API shapes, not implemented DRBG, entropy,
runtime execution or security purpose. The unchanged nine-site oracle now matches
in both modes; incomplete source scope and independent qualification remain explicit.

ADR 0242 / C8A: existing read-only source parsing → bounded C# HMAC receiver/type
projection → distinct factory, source computation or unresolved candidate facts →
versioned deterministic review/failure policy → compatible report/worker metadata.
No key/data arguments or runtime/key-strength proof enter the new facts. Broader
campaign conservation and the unchanged Otp.NET oracle keep misses and previous
observations visible; this is HMAC-focused, not full .NET qualification.

ADR 0241 / B2G5 broadens testing, not runtime architecture: approved pinned public
source scopes → offline snapshot/pre-scan probe checks → existing native/fallback
engine → repeatable discovery/coverage/gap summaries. Eight project selections
span all current languages, not whole upstream repositories. A harness marker
preserves partial scope/non-GREEN. Separate reviewed oracles and independent
adjudication govern accuracy; broad counts cannot approve it.

ADR 0259 / B2G6C2 adds a larger application-shaped offline regression lane
without changing product architecture: fixed licensed restic source selection
→ one-time marker-first and Git-tree-checked admission → test-only path/body
identity → existing native/non-cgo repository engine → distinct selected-site
source anchors and observed checkpoints → disposable JSON/HTML safety checks.
The 544-file selection includes all tracked Go source plus selected root/CI
text, but excludes the rest of the upstream tree, binary archives and runtime
build/dependency behavior. Frozen independent reviewer records remain outside
Git; known misses, test/debug roles and partial scope cannot become GREEN or
an ecosystem accuracy claim.

ADR 0260 adds a local-only, explicitly opt-in coverage-path companion to the
existing repository CLI flow: `--coverage-paths` → bounded root-relative
skipped/ignored identities from the same read-only walk → separately validated
`0600` `coverage-paths.json` and an offline HTML link. Ordinary scans and hosted
workers do not request or retain the path detail. It is not part of the signed
report, database, policy, import or tenant API contract; existing counts and
posture remain authoritative and unchanged. Hosted path disclosure requires a
later versioned, authenticated and privacy-reviewed contract.

ADR 0261 adds a second local-only, explicitly opt-in review aid after the
existing repository scan: `--source-roles` → exact Go AST finding identity
and safe `*_test.go` filename basis → private `source-roles.json` plus local
HTML labels. It does not change detection, signed JSON, hosted data flows,
selected policy or posture. Other findings remain role-unresolved; neither a
filename nor target prose can declare production/non-production authority.
Versioned signed context and independently reviewed action semantics are a
future trust boundary, not a property of this companion.

ADR 0263 defines that boundary's first receiver-side format without enabling
its hosted flow: hypothetical report 1.7 → ID-only source-context metadata
with fixed unverified build/purpose → strict schema and rederivation from the
report's own findings. Existing repository/TLS CLI and workers still emit
1.5, npm jobs emit 1.6, and every current result envelope rejects 1.7.
Neither source-only test labels nor a future runner signature prove deployed
build selection; action counts and RED/YELLOW/GREEN/GRAY remain unchanged.
All findings, including governed-suppressed ones, remain in the canonical
source inventory; suppression changes active policy counts but cannot erase
source evidence or create a test-file exemption. Independent review
conditionally approved the receive-first boundary; its C4–C12 rollout gates
remain unsatisfied.
The later rollout must add exact job/lease/profile/result compatibility and
hybrid-signature binding before any hosted result can carry this context.

ADR 0270 adds a source-only C5 review input from the already-pinned restic
selection. It stays outside the scan-to-policy data path: bounded source
inventory → independent worksheet with disclosed prior exposure → later
separate comparison. It neither verifies a deployed build nor changes
report-1.7 `UNVERIFIED` build/purpose or production action counts.

ADR 0271 admits the independent restic C5B comparison as bounded review
evidence: source-only worksheet → grouped author anchors and scanner
checkpoint comparison → recorded agreements, known site/context gaps and
deployment unknowns. It does not feed new authority into policy or
reporting. Source build recipes are not proof of a published or deployed
binary; C6 signed binding and later activation remain separate gates.

ADR 0272 now pins C6 as a non-issuing proof: a complete validated report
1.7, including its source context, feeds the policy evidence SHA3-384 digest;
the complete result envelope feeds the existing hybrid claims' SHA-256
digest, signed by both ML-DSA-65 and Ed25519. A context-only substitution
invalidates both identities. Non-author static review approved this exact
proof with activation-time conditions for full-report digest equivalence and
versioned claims evolution. No producer, hosted receiver or policy evaluator
accepts 1.7 yet; guarded rollout remains separate.

ADR 0278 stages a separate, non-issuing C12A review branch after standalone
report-1.7 validation: complete report plus ID-only source context → fixed
SHA3-384 full-report identity → bounded IDs of all built-in RED findings →
`REVIEW_REQUIRED` proposal with authority `NONE`. Test/debug filenames and
historical suppression flags cannot remove a RED candidate. This branch has
no CLI, worker, API, policy, storage, dashboard or remediation consumer;
report 1.7 remains rejected by hosted ingress. C12B must separately prove
authenticated build/purpose and operator policy authority before any real
production-action decision, without changing cryptographic posture.

ADR 0279 stages only C12B1's non-issuing shape preflight after that branch:
future authenticated tenant/asset/commit/report scope plus three separate
selected-build, per-finding-purpose and organization-policy resolvers → exact
cross-binding and all-RED coverage checks → generic success/error for review.
No concrete resolver, action disposition or product caller exists. Resolver
output is not itself authentication; C12B2 must supply independently
verified sources, immutable receipts, distinct operator approval and
replay/rollback controls before an operative action decision.

ADR 0280 adds one dormant C12B2A registry-content branch: future governed
policy selection → tenant-scoped immutable policy registry reload → exact
issuer, ID/version/digest, content recomputation and effective-window
checks → the same non-issuing C12B1 policy shape. The existing PostgreSQL
registry is exercised locally; the selection actor remains a synthetic
source in this slice. No accepted result, job issuer, decision or action
count consumes it. Authenticated selection and server-owned accepted-result
scope are the next trust boundary, not a consequence of registry presence.

Historically, ADR 0281 narrowed the accepted-result persistence boundary before
any action-review scope reader is built. The runtime role still inserts a
result and exact receipt atomically, but can no longer update, delete,
truncate or trigger either table; SELECT remains for receipt replay and
dashboard reads. Real PostgreSQL proves direct tenant-scoped mutation
denial and unchanged hybrid acceptance. Direct runtime INSERT of both
tables and old-schema jobs still exists, so database presence alone is
not authenticated review authority. Guarded issuance and read-time
signature/receipt binding remain C12B2B2.

ADR 0287 closes the groundwork development phase at merged #258 without
activating it. Remaining provenance/creation/build/purpose/operator/action
authority is deferred and incomplete; all earlier guards remain. The one next
milestone is RESTIC-SCANNER-1: four fixed source API families, existing offline
restic fixture → deterministic CLI/engine → JSON/HTML and before/after evidence.
No new cloud, hosted context, authorization writer or graph dependency; no
production qualification. See RESTIC_SCANNER_MILESTONE.md for the fixed finish.

ADR 0286 composes the two dormant data checks in one restricted read-only
tenant transaction and DB instant. Private unchanged cores, not sequential
wrapper calls, bind current selection and the same accepted hybrid evidence.
Only nil/error: snapshot consistency is not original creation, current key
eligibility or an authorized write/commit barrier. The one-use private ceremony,
immutable provenance and scope/receipt authority remain C12B2B2B2B2. Normal
issuance/acceptance/retry is unchanged; no product consumer or activation.

Historically, ADR 0285 stages an uncalled current managed-local selection check in one
read-only tenant snapshot. Actual session/CSRF possession, current group/account/
credential/revocation, own job/current asset/commit and both complete policy
digests are checked with DB time; only nil/error is returned. No immutable
creation event, fresh approval or action scope is proved. Identity/metadata
writers remain trusted; accepted-hybrid revalidation is a separate checkpoint,
not atomic composition. C12B2B2B2B must supply the reviewed creation ceremony,
durable provenance and authorized same-transaction composition before action use.

ADR 0283 now supersedes those retained runtime INSERT grants. Current job
creation/dispatch and signed acceptance use separate restricted issuer and
receiver identities, preserving their complete serializable transactions.
Shared app reads/lifecycle remain but direct creation and creator SET ROLE
are denied. Pools require distinct principals, one endpoint and repeated
role/expiry/grant validation; API startup fails without both sources.
This is service database authority, not human action selection: specialized
credentials, indirect metadata and historical rows remain trust boundaries.
Current actor/policy/provenance composition remains C12B2B2B2; no action,
report-1.7/job-1.3 or production qualification follows.

ADR 0282 stages C12B2B2A as an uncalled accepted-hybrid integrity check,
not action scope. A read-only forced-RLS snapshot rechecks job, result and
projections, receipt, closed lease, public keys and policy; both signatures
and canonical digests are reverified and historical chronology reconstructed
without changing stored lifecycle. It returns only nil or a fixed error.
Direct INSERT and creator/current-actor authority remain C12B2B2B. An
internally consistent forged creator still passes integrity checks; no action
decision, RED discount or report-1.7 issuance follows.

ADR 0274 adds a closed receiver-compatibility preflight before the API
listens: only implemented result/report versions and exact numeric runner
version labels are permitted. Report 1.7 in an operator environment list
fails startup, rather than enabling a dormant producer or hosted receiver.
The existing report-1.6 operator opt-in remains capability- and
policy-bound. Removing a version denies new acceptance but preserves an
exact immutable receipt retry; later 1.7 activation needs a separate
reviewed versioned transition and never follows from a list edit alone.

ADR 0275 hardens the shared signed-result ingress before every independent
schema/typed interpretation: legacy and hybrid submissions and direct
envelopes pass one duplicate-aware, byte/depth/token-bounded JSON gate.
Current signed acceptance still binds exact tenant, asset, immutable commit,
runner, lease, policy, both hybrid keys and idempotent receipt. Docker-local
tests exercise changed content and rollback without creating another
accepted row. This is current-path hardening; report 1.7 remains denied.

ADR 0264 adds a dormant job/lease capability shape: strict repository job
1.3 names report 1.7/context 1.0/policy-result 1.1, and a matching optional
lease field can carry that exact capability. This is a parseable contract,
not an issuance path. Current administrators still create only 1.1/1.2
jobs, PostgreSQL rejects 1.3 creation, runner lease requests and workers
reject the new capability, and hosted result acceptance still rejects 1.7.
Durable lease persistence and operator/profile activation remain a separate
reviewed trust-boundary change; no source label changes posture or actions.

ADR 0265 stages C4B1 without activating it: duplicate-aware bounded job
and runner-lease JSON admission, explicit queueable-schema allow-list,
server-side job/lease capability validation before each lease write, and a
three-field PostgreSQL lease snapshot held NULL by a database constraint.
The added columns carry no capability today. A later reviewed migration and
operator/profile/runner gate must be completed before any 1.3 issuance.

ADR 0266 closes the administrator JSON admission gap before that rollout:
the create-job route now rejects duplicate, malformed and over-budget input
before asset lookup or job creation. It still constructs only 1.1/1.2 jobs;
the C4B2B issuer and worker/receiver compatibility remain disabled.

ADR 0267 stages the exact future lease-version tuple as a second database
CHECK while keeping migration 087's all-NULL lock. Even the correct tuple
still cannot be persisted or issued. A later activation must join
operator/profile/runner authority to ready worker and receiver paths;
the staged structural check alone grants none of those authorities.

ADR 0268 narrows the PostgreSQL runtime role to column-scoped lease INSERT
and lifecycle UPDATE, with no direct DELETE or source-context capability
write privilege. The all-NULL database lock remains independent. This
removes one future direct-write bypass, not the need for a separate
operator/profile/runner-authorized issuer and compatible worker/receiver.

ADR 0269 adds a database-level deny for job 1.3 and makes the stored job
body/schema immutable to the ordinary runtime role after creation. Existing
1.0–1.2 creation and lifecycle continue. This closes the specific direct
1.3 row bypass before any selector change, but it does not authenticate
legacy direct SQL creation or supply a future guarded 1.3 issuer.

ADR 0240 / PQC-052B2G4 adds an unchanged whole C#/.NET historical specimen: reviewed 16-file text snapshot and original licensing/attribution → pre-scan nine-site direct API oracle plus wrapper/byte-request contexts → existing native/non-cgo engine → three HMAC constructor observations and six unrepresented APIs → incomplete GRAY readiness/standards and classical YELLOW review. No target restoration/build, signing-key-reference resolution or new runtime authority exists. Constructor output's HIGH message-authentication context is a measured defect, not runtime proof. Matrix 1.14.0 records this measurement only; C8A/C8B remediation and independent/current/customer qualification remain separate.

ADR 0239 / C7B extends the read-only Java flow: exact factory admission → bounded immutable configuration/pure private static expression reader → safe configured selector and requested-size facts → deterministic factory-aware policy → minimized report/CBOM/metadata-only/dashboard projection. Requested bits are not generated-key strength, and cannot satisfy minimum-actual-key requirements. Unknown operation and no estimated strength remain; known obsolete configuration is denied without claiming runtime execution. Native/non-cgo retain six unchanged Java OTP sites and GRAY coverage while exposing the explicit 512-bit request. Java v4/rules 1.9.0/matrix 1.13.0/classical 1.7.0 version interpretation; schemas, authenticated authority and execution boundaries are unchanged. Broader Java and independent qualification remain open; whole C#/.NET corpus evidence is next.

ADR 0238 / PQC-052C7A closes the six-site Java sample inventory gap: read-only bounded Java source → exact JCA import/qualified factory admission shared by both parsers → minimized unresolved MAC/symmetric-key observations → deterministic GRAY/review policy → source-file CBOM and JSON/HTML. Construction and availability probes do not prove runtime crypto use. Import/name conflicts close attribution, syntax/budget failure lowers coverage, and unrelated same-line facts cannot supply factory properties. Rules 1.8.0, Java v3, matrix 1.12.0 and classical profile 1.6.0 version interpretation without changing hosted authority or schemas. C7B configuration tracing and independent ecosystem qualification remain open.

ADR 0237 / PQC-052B2G3 adds an unchanged whole MIT Java OTP repository as a third current-language candidate: pinned offline source and independently authored API/role/configuration expectations → existing native/non-cgo engine → observed output and coverage → GRAY reports. Four MAC and two symmetric-key factory/probe observations are unrepresented in both modes, exposing a semantic inventory gap while parsed-file counts remain separate. Generic MAC is not presumed HMAC and configured key size is not generated-key proof. No target code/build/credential/network authority is added. Independent adjudication and representative enterprise thresholds remain open.

ADR 0236 / PQC-052C6B adds a bounded repository source-context seam: existing authorized walk and marker-first reads → admitted regular `.js`/`.jsx` snapshot → data-only static local-module HMAC resolution → minimized medium-confidence findings → unchanged deterministic policy/report. Imports do not grant filesystem or network authority. The pinned sample's five authored HMAC sites now match in both modes, including explicit MD5 message-authentication context; incomplete coverage stays GRAY. Independent oracle approval and representative ecosystem qualification remain separate. This seam is shared by CLI and worker engine consumers and requires no hosted infrastructure.

ADR 0234 / PQC-052B2G2A adds an unchanged pinned MIT-licensed whole JavaScript HMAC repository as a second offline test target under top-level `testdata/`. Five authored implementation/test-only HMAC sites expose native omission versus lexical over-reporting without executing upstream scripts or changing product rules. One unsupported file leaves PQC GRAY in both modes. Non-author oracle approval and any ecosystem threshold remain open; this measurement motivates bounded `PQC-052C6` detector work rather than an automatic policy or coverage promotion.

ADR 0235 / PQC-052C6A repairs only the JavaScript HMAC evidence boundary: read-only source → bounded same-file constructor shape or exact built-in Node crypto binding → minimal key-free candidate call fact → unchanged deterministic rules/policy/report. Both parser modes find two of five authored sites in the pinned sample without the former lexical extras. Cross-file wrapper/Legacy-MD5 resolution, import shadowing, test-only interpretation and independent reviewer acceptance remain outside this slice. Incomplete coverage remains GRAY; no scanner observation grants authorization or runtime execution.

ADR 0233 / PQC-052B2G1 adds an unchanged, pinned BSD-licensed whole public Go repository as an offline test target under top-level `testdata/`. A bounded fixture identity check and the real engine exercise direct MD5/SHA-1 source calls while preserving incomplete coverage for unsupported extensionless files. The scanner never imports, builds, executes or fetches the target in tests; the fixture is not product code, customer evidence or independent qualification. Wrapper consumers, positive CSPRNG inventory and name-based UUID hash purpose remain open oracle/policy questions.

ADR 0232 / PQC-052B2F adds test-only Go build/generated and compact JavaScript quality variants plus resource checks around the real repository engine. The scanner now observes cancellation before an opaque key-container marker and during source reads, returning failed coverage rather than continuing. This does not change the 2-MiB/50-MiB limits, CryptoDB, policy, tenant/network authority or production qualification. The independent-review packet prepares but does not perform oracle approval.

ADR 0231 / PQC-052C4 narrows Java/.NET repository evidence: bounded same-file type/import attribution and executable-text filtering remove measured local-class/string false positives while retaining exact framework calls. When both native and lexical parsing fail, Java/.NET raw-pattern fallback fails inspection coverage instead of granting evidence. Parser labels and the support matrix advance; CryptoDB, deterministic policy and authority boundaries do not. Cross-file/global imports, build behavior and independent ecosystem qualification remain open.

D1 separates lockfile claims from direct manifests and observed cryptographic uses. No registry access, package execution, installed-state proof or automatic version selection is added. See ADR 0216 and [local checks](LOCKFILE_EVIDENCE.md).

C3's controlled scanner/signature/PostgreSQL/API/BFF/React acceptance passed locally. It uses evaluation identities, placeholder job references and captured-response component rendering; it is not live-browser or production qualification. See [acceptance checkpoint](SCANNER_ACCEPTANCE_CHECKPOINT.md).

ADR 0215 adds one-hop local-call parameter evidence, not whole-program inference. Traced sizes are distinguished from universal wrapper properties and retain conservative review. No execution, package loading or new scan authority is introduced.

ADR 0214 adds bounded native Python direct-function import recognition without executing source or loading target dependencies. Binding ambiguity suppresses expansion; unknown parameters remain review-only. This is candidate evidence, not proof of installed-library behavior or full program execution.

ADR 0213 separates generic AES block from GCM construction and keeps both review-only without proven linkage. Deterministic classical policy can still reject a known short tag independently of PQC GRAY. This changes scan interpretation, not tenant/scan authority or schema boundaries.

ADR 0212 introduces a bounded semantic rule-admission seam: valid Go RSA/DSA direct calls require exact imports and unshadowed receivers, with rule-specific facts isolated from other source text. This improves candidate evidence, not tenant/network authority or production qualification. Existing lexical fallback remains explicitly limited.

ADR 0211 adds seven local certificate/TLS collector-to-engine checks using ephemeral in-memory signers, public certificate files and an in-memory TLS transport. These do not establish remote/customer qualification. Manifest inventory now retains Maven's default compile scope; declarations still do not imply algorithm use.

ADR 0210 measures direct-dependency declarations separately from active cryptographic findings. Manifest-only evidence retains incomplete source coverage. This adds no collector, package resolution, production policy or network authority.

ADR 0209 extends the offline scanner quality corpus with two pinned licensed Go public examples alongside 31 synthetic cases. Acquisition happens only during reviewed fixture maintenance, never at measurement runtime. This is tooling evidence, not a new collector or production qualification.

The current boundary extends the v0.24 authenticated HTTP adapter and v0.23 PostgreSQL foundation with exact-pair hybrid leasing and acceptance, authenticated lease renewal/cancellation/classified-failure transitions, the supervised single-concurrency repository worker, immutable policy registration, immutable asset context, partial customer-attested external imports, TLS 1.3 runner/broker workload authentication, and provider-neutral workload-certificate lifecycle consumption. Unit and live integration tests cover credential/role confusion, tenant/runner mismatch rejection before storage, server-authored job authority fields, strict body/media limits, catalog/type validation, provenance impersonation, immutable relationship/import conflicts, same-tenant references, checksummed migrations, default-deny RLS, governed asset/job/key creation, external status override, unmapped rules, source/target binding, secret-canary stripping, algorithm/order substitution, revoked keys, downgrade attempts, component tampering, atomic persistence, heartbeat authority/chronology, cancellation during active scans, raw-error rejection, retry/dead-letter idempotency, local and GitHub acquisition identity/traversal/special-entry/object-substitution rejection, exact repository/read-only installation-token scope, JWT/signature/redirect/secret controls, cleanup-before-upload, evidence enforcement, durable exact-object retry, bounded supervisor backoff/shutdown, concurrent lease/token retries, generated-CA mTLS handshakes, certificate and trust-root rotation, exact identity pinning, overlap and revoke-all enrollment, tenant/role derivation, bounded provider failure, and bearer/mTLS separation. Static control-plane bearer files, exportable TLS key files, the broker's development RSA file, development result-signing seeds, and administrator bearer authentication for imports are not production identity, provider access, custody, or sandbox isolation. Scanner portfolio success remains fixture regression evidence; it does not prove whole-program data-flow completeness, dynamic runtime use, function-pointer/reflection resolution, comparable external coverage, or correctness of every unsupported-language/vendor fallback.

The local identity test boundary additionally covers mutual accepted UID/GID credentials, substituted-peer denial before handler access, non-Unix refusal, generic error redaction, and continued broker availability after a denied connection.
