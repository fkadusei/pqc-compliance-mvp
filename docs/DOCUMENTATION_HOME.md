# PQCScan documentation

Current implementation (2026-10-10): [RESTIC-SCANNER-1](RESTIC_SCANNER_MILESTONE.md),
[ADR 0288](adr/0288-restic-four-family-source-evidence.md) and
[Architecture V153](CURRENT_ARCHITECTURE_V153.html). Four gap families are built
and locally tested: 23 matched new sites plus 36 retained, with unchanged
coverage/RED/GRAY. Final complete non-author APPROVE includes independent
executions; code-head CI passed. Final documentation publication is CI/merge
gated; no next development task or production qualification. Use `make restic-acceptance`.

Current orientation (2026-10-10): [phase closeout](adr/0287-close-context-groundwork-and-freeze-restic-milestone.md),
[fixed RESTIC-SCANNER-1 milestone](RESTIC_SCANNER_MILESTONE.md) and
[Architecture V152](CURRENT_ARCHITECTURE_V152.html). #258 is merged; groundwork
development is closed without production activation. Remaining authority gates
are deferred/incomplete. One fixed scanner milestone, no nested slices.
[Historical shared review checkpoint](ATOMIC_MANAGED_REVIEW_SNAPSHOT.md) and
[preserved V151](CURRENT_ARCHITECTURE_V151.html) retain their reviewed limits.

Current project orientation (2026-10-07): [Project Atlas](project-status-site/index.html)
summarizes the [canonical status](STATUS.md), [roadmap](../ROADMAP.md),
watchlist and [production qualification gates](PRODUCTION_QUALIFICATION_PLAN.md).
The atlas is a dated reading aid, not the authority for deployment decisions.
Historical checkpoints below remain useful evidence but are not the current
development edge; report 1.7 is receive-first only (ADR 0263), and scanner
quality under `PQC-052` remains the active P0 track.

Historical: [C8C3 static MAC/hash and SHA-3 inventory](adr/0246-csharp-static-mac-and-sha3-inventory.md).
Safe selectors/roles remain distinct from key/runtime assurance; wider C8C4 context
and independent qualification are open. [Testing](SCANNER_QUALITY.md).

Previous: [C8C2 construction and request semantics](adr/0245-csharp-construction-and-request-semantics.md).
Requests cannot become actual-property assurance; source operations stay separate.
[Testing/limits](SCANNER_QUALITY.md) · [Next slice: C8C3](../TODOS.md).

Previous: [C8C1 direct .NET PBKDF2](adr/0244-csharp-direct-pbkdf2-inventory.md).
Safe literal parameters and independent same-line findings are built/local;
password/salt/output values stay out, unknown context remains review-only.
[Quality/testing](SCANNER_QUALITY.md) · [Next work](../TODOS.md).

Previous scanner slice: [C8B hash/RNG source inventory](adr/0243-csharp-hash-rng-inventory.md).
Both modes match the nine-site .NET oracle; this is sample coverage, not complete
language or runtime qualification. [Quality and remaining work](SCANNER_QUALITY.md).

Historical scanner repair: [C8A HMAC construction/computation/candidate boundaries](adr/0242-csharp-hmac-inventory-and-operation-boundaries.md).
The unchanged .NET source oracle now has four represented API sites, five still
missing. Prior broad observations remain guarded; C8B hash/RNG is next.

Broad scanner campaign: [Eight-language results, concrete gaps and repeatable
local reports](SCANNER_CAMPAIGN.md). Eight additional project selections contain
221 production source files; source selections, whole-project specimens and
reviewed accuracy oracles are distinct. Counts are not accuracy or production approval.

Scanner measurement guide: [Quality results](SCANNER_QUALITY.md) and [unapproved oracle review packet](SCANNER_ORACLE_REVIEW_PACKET.md), including synthetic cases, two pinned whole public Go/JavaScript repository candidates, metric definitions, known defects and unexercised profiles. B2 representative corpus breadth, independent approval and thresholds remain open.

Scanner capability reference: [Support matrix](SCANNER_SUPPORT_MATRIX.md), also available from `pqcscan capabilities --format json`. It distinguishes native/lexical/declaration/identifier handling and unmeasured quality. Python native parsing no longer requires Homebrew (ADR 0207); cgo/compiler requirements and platform qualification still apply.

Dependency evidence: [Lockfile and direct-manifest test guide](LOCKFILE_EVIDENCE.md). D1 records bounded npm lockfile versions; D2A rejects ambiguous or unsafe direct package.json claims. D2C adds a governed root-pair reconciliation and authorized display, but it does not attest installed or runtime package state.

Positive quantum evidence review: [Local scoped evidence guide](QUANTUM_POSITIVE_EVIDENCE.md) and [ADR 0225](adr/0225-scoped-positive-quantum-evidence-preview.md). The command distinguishes one negotiated hybrid TLS exchange from whole-asset approval; it does not grant GREEN, authenticate saved reports or complete signed hosted positive evidence.

Policy planning: [Cryptographic policy design](CRYPTOGRAPHIC_POLICY_DESIGN.md) and [ADR 0206](adr/0206-scanner-first-evidence-and-policy-boundaries.md) distinguish built-in posture, local previews and one locally qualified hosted exact-profile evaluation from still-planned authoring, activation, composition, exceptions and distribution. These documents and the scanner coverage plan are the shared design references; conversation backups are not authoritative.

Current development priority: [Scanner and asset coverage plan](SCANNER_COVERAGE_PLAN.md). `PQC-052C6` fixes bounded JavaScript HMAC native/fallback defects; non-author B2G2B oracle review remains open and B4E is paused. Proposed languages, mainframes and additional asset collectors are explicitly distinguished from implemented coverage.

Future product identity: [CipherPosture naming and compatibility migration](CIPHERPOSTURE_NAMING_MIGRATION.md) and [ADR 0188](adr/0188-cipherposture-product-and-repository-identity.md). CipherPosture is the approved future brand, but every current PQCScan/repository/runtime/trust/schema name remains authoritative until the controlled `PQC-055` gates complete. This documentation has not yet been rebranded.

Cryptographic context and future agent grounding: [Governed cryptographic knowledge graph](CRYPTOGRAPHIC_KNOWLEDGE_GRAPH.md) and [ADR 0187](adr/0187-governed-cryptographic-knowledge-graph.md). `PQC-053` is planned architecture only; current capability remains governed asset relationships and bounded one-hop views. Domain records and deterministic policy stay authoritative.

Direct directory authentication: [LDAP and Active Directory identity](DIRECTORY_IDENTITY.md), ADRs [0181](adr/0181-provider-neutral-direct-directory-contract.md) through [0186](adr/0186-simple-bind-only-internal-ldap-wire-fork.md), and [0189](adr/0189-samba-ad-compatible-binary-identity-and-groups.md). Contract, OpenLDAP, candidate/test, capability-gated route, private status, separate-plane login/session, NTLM/MD4-free wire and Samba AD-shaped binary/group foundations are built/local for evaluation. Production sources/listeners, a channel-binding AD transport, Windows Server and customer qualification remain.

B3D3 provider UI is built with a [disposable authenticated lab](LOCAL_PROVIDER_TEST_LAB.md). B4A-C5 add runtime admission/status, source separation, managed-local grant/custody, non-destructive provider policy, exact production-class tests, bounded rate/retention/deadlines and [three-engine browser evidence](SUPPORTED_BROWSERS.md) through ADRs 0192-0198. D1-D4D now add separated direct TLS, production custody orchestration, Vault material custody, joined supervision, an [authenticated-gateway profile and matched-image release contract](AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md). Live providers, a published signed image and production qualification remain open. The [maintained production architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) records current state; numbered diagrams remain historical.

Latest provider workflow: [private changes and verification](PROVIDER_BROWSER_WORKFLOW.md), [mutation OpenAPI](openapi/provider-mutations.openapi.json), [maintained architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) and [ADR 0193](adr/0193-production-administrator-grant-and-session-custody-sources.md). The screens and evaluation lab are built; managed-local grant/custody production sources are locally exercised, while remaining source/listener qualification is B4. Versioned diagrams remain historical.

- **Audience:** evaluators, administrators, operators, security teams, developers, and auditors
- **Applies to:** source `0.100.0`
- **Status:** Built documentation; capability status varies by linked guide
- **Last reviewed:** 2026-10-07 (current orientation and cited dependency status; historical guide details remain versioned)

This is the canonical entry point for PQCScan documentation. Start with the path that matches your role, then follow the links to detailed design, operations, or qualification material.

> PQCScan uses precise status terms. **Built** does not mean **production qualified**. Review [Current project status](STATUS.md) before relying on a capability in production.

## Choose your path

| I want to… | Start here |
|---|---|
| Understand the product and its security model | [Project charter](PROJECT_CHARTER.md), [High-Level Design](HLD.md), and [Threat model](THREAT_MODEL.md) |
| Evaluate or install PQCScan | [Administrator guide](admin/ADMINISTRATOR_GUIDE.md) |
| Configure login and identity providers | [Authentication configuration](admin/AUTHENTICATION_CONFIGURATION.md) |
| Review supported browser evidence and limits | [Browser support and qualification](SUPPORTED_BROWSERS.md) |
| Operate PostgreSQL or plan production database controls | [Database operations](admin/DATABASE_OPERATIONS.md) |
| Select or qualify KMS, HSM, or Vault custody | [Key management and KMS](admin/KEY_MANAGEMENT_AND_KMS.md) |
| Run and monitor services | [Operator guide](operator/OPERATIONS_GUIDE.md) |
| Place PQCScan behind a gateway or inspect web packaging | [Authenticated gateway and matched web packaging](AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md) |
| Build or extend PQCScan | [Developer guide](developer/DEVELOPER_GUIDE.md) |
| Find configuration names and safe handling rules | [Configuration reference](reference/CONFIGURATION_REFERENCE.md) |
| Integrate with product APIs | [Control-plane API](CONTROL_PLANE_API.md) and [dashboard BFF OpenAPI](openapi/dashboard-bff.openapi.json) |
| Understand cryptographic relationships and future agent context | [Governed cryptographic knowledge graph](CRYPTOGRAPHIC_KNOWLEDGE_GRAPH.md) |
| Understand the future CipherPosture rename and compatibility plan | [CipherPosture naming migration](CIPHERPOSTURE_NAMING_MIGRATION.md) |
| Qualify a real production-representative environment | [Production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md) |
| See what exists now and what is next | [Status](STATUS.md), [TODOs](../TODOS.md), and [Roadmap](../ROADMAP.md) |

## Product documentation map

### Start, scan, and review

- [README](../README.md): build the CLI, run repository and TLS scans, and understand report output.
- [README setup and use](../README.md#setup-and-use): supported scan commands, evidence, coverage, and safety behavior.
- [Report schema](schema/report.schema.json): normalized report and finding contract.
- [Local coverage-path companion schema](schema/coverage-paths.schema.json): opt-in CLI-only skipped/ignored file identities, withheld counts and disclosure limits; not a signed report field.
- [CryptoDB rules](../internal/cryptodb/rules.json): deterministic rule data.
- [Policy-profile schema](schema/policy-profile.schema.json) and [ADR 0035](adr/0035-immutable-organization-policy-profiles.md): current registration contract and limits.
- [Scan comparison](SCAN_COMPARISON.md): local history and change interpretation.
- [Governed cryptographic knowledge graph](CRYPTOGRAPHIC_KNOWLEDGE_GRAPH.md): planned temporal evidence graph, bounded queries and read-only agent context boundary.
- [CipherPosture naming migration](CIPHERPOSTURE_NAMING_MIGRATION.md): approved future product identity, exact trust migration, compatibility and qualification plan.
- [TLS network security](TLS_NETWORK_SECURITY.md): explicit endpoint authorization and SSRF controls.

### Administer and operate

- [Administrator guide](admin/ADMINISTRATOR_GUIDE.md): role-based setup and governance checklist.
- [Authentication configuration](admin/AUTHENTICATION_CONFIGURATION.md): managed local, OIDC, SAML 2.0, LDAP, and Active Directory status and configuration model.
- [Database operations](admin/DATABASE_OPERATIONS.md): SQLite versus PostgreSQL, migrations, RLS, backup, restore, and HA qualification.
- [Key management and KMS](admin/KEY_MANAGEMENT_AND_KMS.md): custody use cases, supported adapters, rotation, and qualification.
- [Operator guide](operator/OPERATIONS_GUIDE.md): service ownership, health, recovery, and incident workflow.
- [Administration architecture](ADMINISTRATION_ARCHITECTURE.md) and [task catalog](ADMIN_UX_TASK_CATALOG.md): durable privileged-access design and task controls.
- [Local web dashboard](LOCAL_WEB_DASHBOARD.md): protected evaluation launcher and manual browser testing.
- [Browser support and qualification](SUPPORTED_BROWSERS.md): pinned Chromium, Firefox and WebKit evidence plus native-browser qualification limits.
- [Authenticated gateway and matched web packaging](AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md): separated mTLS gateway authority, forwarded-header rules, matched image and qualification limits.

### Deploy and qualify

- [Deployment architecture](DEPLOYMENT_ARCHITECTURE.md): SaaS, dedicated, BYOC, on-premises, air-gapped, and local profiles.
- [Production architecture](PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html): visual system and trust-boundary overview.
- [Current Architecture V136](CURRENT_ARCHITECTURE_V136.html): latest versioned implementation snapshot.
- [Production qualification plan](PRODUCTION_QUALIFICATION_PLAN.md): required sequence and evidence rules.
- [Qualification runbooks](qualification/): exact provider and platform test procedures.
- [Helm deployment foundation](../deploy/helm/README.md): Kubernetes packaging status and controls.

### Develop and govern

- [Developer guide](developer/DEVELOPER_GUIDE.md): repository structure, build, tests, extension workflow, and security invariants.
- [Low-Level Design](LLD.md): packages, contracts, schemas, persistence, and failure behavior.
- [Traceability](TRACEABILITY.md): requirement-to-code-to-test-to-status map.
- [Architecture Decision Records](adr/): durable technical and security decisions.
- [Validation record](VALIDATION.md): evidence for completed slices.
- [Documentation standards](DOCUMENTATION_STANDARDS.md): how documentation is structured, reviewed, and kept current.

## Status and safety rules

Every guide must distinguish:

- **Built:** implemented with automated tests in this repository.
- **Locally qualified:** exercised end to end in a controlled environment using production contracts.
- **Evaluation only:** executable with development identity, custody, isolation, persistence, or deployment adapters.
- **Production qualified:** exercised against an approved production-representative provider or platform with retained evidence and independent approval.
- **Planned:** no complete executable path exists.

Never place passwords, bearer tokens, OAuth credentials, private keys, recovery capabilities, or secret values in documentation, issue trackers, terminal transcripts, screenshots, or validation records. Use protected environment injection or approved secret-reference mechanisms described by the deployment guide.

## Getting help and reporting documentation defects

Documentation contradictions are defects. Preserve the safer behavior and report the conflicting pages, source version, deployment profile, and observed result. Do not attach secret-bearing configuration or raw customer evidence. Maintainers follow [Documentation standards](DOCUMENTATION_STANDARDS.md) and the [Project charter](PROJECT_CHARTER.md) to resolve drift in the same change as the affected behavior.
