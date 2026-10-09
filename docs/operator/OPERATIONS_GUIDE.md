# PQCScan operator guide

**C9C:** scan `testdata/repositories/javascript-jwt` for eighteen synthetic
requests (two classical RED/sixteen GRAY, overall RED). No npm install, database,
cloud or keys are required. Signing/verification source calls and streaming
factories are separate; unknown selectors/actual key strength remain unknown.
Run `make test-scanner-quality` and `make test-scanner-campaign` for both parser
modes. [Boundaries](../adr/0252-bounded-javascript-jwt-source-evidence.md).

**C9B:** scan `testdata/repositories/java-jca-factories` for 18 authored Java
factory observations. Native and no-cgo modes exercise bounded `MessageDigest`
and `SecretKeyFactory` selectors, aliases, weak choices, dynamic values and
same-line identity without building or executing target code. MD5/SHA-1 and
legacy DES/TDEA selections carry classical failures; PBKDF2 PRF metadata stays
separate from hash use; unknown output never contains the source selector.
Run `make test-scanner-quality`; no Java SDK, database, cloud or target execution
is needed. Java v5 is limited to these two new factory rules; unrelated Java rules
remain v4. [ADR 0251](../adr/0251-java-kdf-hash-factory-evidence.md).

**C9A:** scan `testdata/repositories/go-rsa-signatures` for eleven synthetic
source calls: classical four RED/two YELLOW/five GRAY. Padding/hash do not prove
actual key strength or digest input. No keys/SDK/cloud are needed or accessed.
Go AST v4/rules 1.17.0/matrix 1.23.0/classical 1.15.0; rule-pinned jobs require
deliberate compatible registration. [Limits](../adr/0250-go-rsa-signature-source-evidence.md).

**C8C4C:** scan `testdata/repositories/dotnet-receiver` for seven GRAY observations
with separate factory, nullable/conditional, declared-field and candidate contexts.
No SDK/cloud/migration is required. Source-format or semantic-budget failure must
be investigated, not read as absence of crypto. C# v9/rules 1.16.0/matrix 1.22.0/
classical 1.14.0; rule-pinned jobs need deliberate compatibility registration.
[Limits](../adr/0249-bounded-csharp-receiver-context.md).

**C8C4B:** scan `testdata/repositories/dotnet-using` for four synthetic findings:
two classical failures and two unknown/review observations. No SDK, cloud, database
migration or target execution is needed. C# v8/rules 1.15.0/matrix 1.21.0/classical
1.13.0 identify the new interpretation; old evidence is not rewritten. Re-register
old rule-pinned jobs deliberately rather than replacing immutable policy bindings.
[Limits](../adr/0248-bounded-csharp-using-scope.md).

**C8C4A:** .csproj framework declarations appear in CBOM/HTML alongside fixed
unresolved-context markers. No .NET SDK, restore, migration or cloud access is
required. Rescan `testdata/repositories/dotnet-framework`; MD5 remains a classical
failure and SHA-256 remains unproven, regardless of declared framework. Project
imports are never read or executed. [Limits](../adr/0247-declared-dotnet-framework-context.md).

**C8C3:** the synthetic `testdata/repositories/dotnet-static` fixture produces
13 source findings: classical 3 RED/1 YELLOW/9 GRAY, zero inferred strength,
overall RED and PQC GRAY. SHA-3 API discovery is not platform/FIPS qualification.
No SDK, database migration or cloud access is needed. Run `make test-scanner-quality`.
C# v7/rules 1.14.0/matrix 1.19.0/classical 1.12.0; existing v6 metadata remains
compatible. [Limits](../adr/0246-csharp-static-mac-and-sha3-inventory.md).

**C8C2:** source requests are not runtime or actual-key evidence. Offline labels
say Requested/configuration only; dashboard actual numeric arrays exclude C#
request values until a separately versioned projection can represent their basis.
The synthetic `testdata/repositories/dotnet-construction` fixture produces twelve
findings: classical four RED/eight GRAY, with zero inferred strength. Run
`make test-scanner-quality`. No SDK, database migration or cloud access is needed.
C# v6/rules 1.13.0/matrix 1.18.0/classical 1.11.0; [limits](../adr/0245-csharp-construction-and-request-semantics.md).

**Current C8C1 interpretation:** C# v5/rules 1.12.0/matrix 1.17.0/classical 1.10.0
add direct framework/ASP.NET PBKDF2 inventory. No database migration, .NET SDK,
cloud access or target build is required. Scan the synthetic
`testdata/repositories/dotnet-pbkdf2` fixture or run `make test-scanner-quality`.
The fixture expects seven findings, with classical four RED/two YELLOW/one GRAY.
Unknowns are not safe; a count meeting the enforced floor still needs organization
calibration. Historical reports/profiles remain immutable. [Limits](../adr/0244-csharp-direct-pbkdf2-inventory.md).

**C8B interpretation:** C# v4/rules 1.11.0/matrix 1.16.0/classical 1.9.0 add hash
factories/RNG API inventory. Source 0.100.0/schema 1.5 and database state are
unchanged; no .NET SDK, target build or cloud service is needed. SHA-1 factory
risk newly appears as RED; this is source selection, not runtime/purpose proof.
Existing profile/rules pins need deliberate compatibility registration for new
jobs, never history rewriting or automatic substitution. [Evidence](../SCANNER_QUALITY.md).

**C8A interpretation update:** C# v3/rules 1.10.0/matrix 1.15.0/classical 1.8.0
separate HMAC factory, source computation and unresolved receiver. Historical
reports remain unchanged; new scans may change classification/IDs. Jobs/profiles
pinned to earlier rules need deliberate compatible registration, not silent
substitution or rewriting immutable records. No .NET SDK, target build, cloud or
database migration is required. [Local tests and limits](../SCANNER_QUALITY.md).

**Scanner breadth testing:** the B2G5 campaign is offline/local and needs no
PostgreSQL, Docker, cloud or identity provider. `make scanner-campaign-report`
creates fresh ignored run directories and preserves prior reports. Source
selections include explicit unassessed-scope markers; no report qualifies the
complete upstream repository. Acquisition is separate/explicit, fixed to pinned
public scopes and never runs automatically. See [campaign](../SCANNER_CAMPAIGN.md).

**C# specimen boundary:** matrix 1.14.0 adds whole-repository measurement only;
runtime rules 1.9.0, classical profile 1.7.0 and schemas remain unchanged. No
worker/database migration, .NET installation, restoration, target build or key
fetch is required. A project signing-key reference cannot authorize discovery
outside the snapshot. Three reported constructors are not complete crypto
inventory or runtime/key proof. See [tests and known gaps](../SCANNER_QUALITY.md)
and [licensing/admission provenance](../../testdata/public_repositories/kspearrin-otp-net-v1.2.0/PROVENANCE.md).

**Java C7B rollout:** Java v4, rules 1.9.0, matrix 1.13.0 and classical profile
1.7.0 distinguish bounded configuration tracing. Schemas are unchanged; deploy
matched scanner/receiver interpretation and newly governed digest-pinned jobs,
never silently update an old job. Numeric requests are configuration, not key
strength. Unsafe syntax/Unicode/non-ASCII code and token/method/binding budgets
lower coverage; unsupported inference remains unknown. No JDK/Maven, target
execution or new cloud infrastructure is needed. Run `make test-scanner-quality`
and see [report guidance](../SCANNER_QUALITY.md) and [ADR 0239](../adr/0239-bounded-java-factory-configuration.md).

**Java/JCA factory rollout (ADR 0238):** both modes now find six neutral factory/probe observations in the unchanged Java OTP sample, with unknown algorithm/key properties and all-GRAY posture. Rules 1.8.0, Java v3, matrix 1.12.0 and classical profile 1.6.0 identify this interpretation; no report/database schema changes. Deploy matching rules to workers and receivers, then create new digest-pinned jobs; do not silently substitute rules for existing jobs. Unsafe syntax, Unicode preprocessing or factory-budget overflow fails file coverage. No target build, Maven installation or dependency fetch is required. See [quality checks/report example](../SCANNER_QUALITY.md) and [compatibility limits](../adr/0238-neutral-java-jca-factory-inventory.md).

**JavaScript module scanning (ADR 0236):** repository JavaScript provenance advances to native/lexical v3 and matrix 1.10.0. The CLI and worker engine use the same admitted regular-file source snapshot, capped at 256 JavaScript files/8 MiB in addition to existing scan limits. Symlinks, source changes, malformed input and semantic-budget overflow lower coverage with fixed inspection errors. Do not increase these limits or broaden package resolution through deployment configuration. Historical reports and job/report/ruleset schemas remain unchanged; rescanning can reveal new HMAC and classical-policy findings. See [quality checks](../SCANNER_QUALITY.md) and [ADR 0236](../adr/0236-bounded-javascript-local-module-hmac-resolution.md).

**D2C3 accepted npm detail view:** asset detail 1.4 shows at most 100 safe sorted comparison claims from the latest accepted native report 1.6. The existing tenant/role-controlled route is reused; historical native scans say `LEGACY_NOT_RECORDED`, imports say `IMPORT_NOT_APPLICABLE`, and a larger comparison is explicitly truncated. Neither the signed runner claim nor a dashboard match proves installation, algorithm use or security. Receiver validation now refuses UNKNOWN/CONFLICT without the fixed incomplete marker. History/pagination are not added. Deploy the matching API/BFF and generated browser artifact as one reviewed web version; a client pinned to detail 1.3 correctly rejects 1.4. See [ADR 0230](../adr/0230-minimized-npm-dashboard-projection.md).

**D2C2 governed npm rollout:** report 1.6 root-pair evidence is emitted only for an administrator-requested repository job 1.2 with a compatible registered policy and exact runner lease capability. The API default `PQC_API_REPORT_SCHEMA_VERSIONS` remains `1.5.0,1.4.0`; an operator must deliberately include `1.6.0` after deploying/qualifying the receiver and compatible worker. Missing/unsafe pair fails with no signed 1.5 fallback; UNKNOWN/CONFLICT yields incomplete evidence. Normal jobs still emit 1.5. A signature authenticates the runner's target-controlled record assertion, not installation or runtime use. Local PostgreSQL qualification is not production qualification. See [ADRs 0228](../adr/0228-receiver-first-npm-record-evidence.md) and [0229](../adr/0229-governed-npm-root-pair-producer.md).

**C8 compatibility preflight:** the API now refuses unsupported, duplicate,
empty or wildcard result/report/runner version lists before listening.
`PQC_API_REPORT_SCHEMA_VERSIONS=1.7.0` is an error, not an activation
procedure. A present empty setting cannot silently restore a default.
Report 1.6 remains the explicit opt-in above and requires result 1.1,
job 1.2, the exact lease capability and a compatible registered policy.
Removing 1.6 stops **new** acceptance, while an exact already accepted
submission can still return its immutable duplicate receipt. Neither
`PQC_API_RUNNER_VERSIONS` nor a version string attests a binary or replaces
workload mTLS. The C7 distinct-version worker drain and future 1.7 rollout
are separate reviewed gates; see [ADR 0274](../adr/0274-non-issuing-compatibility-preflight.md).

**PQC-052D2B local npm comparison:** `pqcscan npm-reconcile --manifest FILE --lock FILE` reads same-directory regular package.json/package-lock.json files and prints a minimized JSON preview. Do not ingest private/sensitive manifests. `MATCHED_ROOT_RECORD` means only that an exact request and recorded root/top-level slot agree; it is not an installed-package or algorithm-use attestation. UNKNOWN and CONFLICT require review. The preview is not stored, signed, or shown in the dashboard and cannot change readiness. See the [test guide](../LOCKFILE_EVIDENCE.md) and [ADR 0227](../adr/0227-local-npm-request-lock-reconciliation.md).

**PQC-052D2A manifest interpretation:** a package.json that previously yielded a requested crypto-library record may now show a fixed malformed/unsupported error and incomplete manifest coverage if it has duplicate keys, a case-confusable dependency section, overlapping recognized scopes, wrong value types or opaque URL/path/alias syntax. This is conservative input handling, not a newly discovered vulnerability or a missing package. The scanner does not install packages or choose a recorded version. See [ADR 0226](../adr/0226-strict-npm-direct-manifest-projection.md) and [lockfile evidence](../LOCKFILE_EVIDENCE.md).

**Scoped quantum-evidence preview (ADR 0225):** `pqcscan quantum-evidence --report FILE` is local, read-only and does not change stored report/status, database or signed result. `OBSERVED_SCOPED` describes one TLS handshake only; a complete collector count is not semantic completeness, and `whole_asset_approval` remains `NOT_GRANTED`. Keep the file on the trusted local workstation and do not publish it as customer qualification. See the [review guide](../QUANTUM_POSITIVE_EVIDENCE.md).

**Policy dashboard compatibility (ADR 0224):** deploy clients that understand detail 1.3/history 1.1/comparison 1.1 with the API change. New native results with missing/incoherent accepted-decision metadata fail the read instead of appearing legacy; investigate under protected database procedures rather than editing accepted rows. Historical native results explicitly lack a recorded decision, and imports are not native-policy evaluations. Existing role and tenant controls apply; the full registered policy is not a dashboard payload. This is locally tested, not production qualified.

**Hosted policy rollout (ADRs 0222/0223):** install a receiver supporting both historical result 1.0 and policy-bound result 1.1 before issuing new job 1.1. A worker must advertise policy-result 1.3 capability to lease new work. The control plane rechecks the exact registered profile and signed decision before committing acceptance; old result 1.0 cannot complete a new job. Preserve historical jobs/receipts until drained or deliberately retired. API defaults now allow report 1.5/1.4 and result 1.1/1.0, but job version still closes downgrade. `runner.policy_resolved` audit stays safe and once-per-attempt; keep full profiles inside the authenticated worker path. Production workload/signing qualification is still open.

Policy-aware HTML now includes **View evaluated policy — exact snapshot**. New result 1.2 captures the definition used, not the latest file; older results state when it is unavailable. Treat full policy text as internal information. See [policy guide](../POLICY_REQUIREMENT_EVALUATION.md).

Selected local policy checks now appear directly in report.html, with policy version, required/observed values and explanations. See [policy report guide](../POLICY_REQUIREMENT_EVALUATION.md). Built-in assessment stays separate; local sidecars are not imported into hosted history, while accepted hosted decisions have the distinct minimized view above. Multi-policy composition remains open.

Normal repository scans can now use an explicitly digest-pinned local policy; see [selection guide](../POLICY_REQUIREMENT_EVALUATION.md). Local file selection is not organizational approval, and policy sidecars are not yet persisted with scan history.

Local policy requirement testing is now executable: see [policy preview guide](../POLICY_REQUIREMENT_EVALUATION.md). It reads saved artifacts only; PASS is not posture approval, activation or signature verification.

**Assessment update:** See [corrected assessment and reports](../ASSESSMENT_AND_REPORTS.md). New native reports use schema 1.5/evaluator v2; review receiver compatibility before rollout, preserve history and rescan old approvals. Organization-policy registration is still not uploaded-policy execution.

D1 scans directories containing supported npm package-lock v2/v3 files without contacting registries or installing packages. Unsupported links/workspaces/versions fail coverage; this signals a collector limitation, not necessarily vulnerable software. Lock records are claims, not installed or verified artifacts. [Local checks](../LOCKFILE_EVIDENCE.md) cover previous-slice verification and the synthetic D1 HTML report.

Recognized direct dependencies with opaque URL/path/alias version references or unsafe name/scope forms are also rejected before retention. A public Git/file reference can therefore require review just like a sensitive one; the collector does not guess a safe representation or installed version.

C3 local acceptance passed with the existing PostgreSQL fixture harness. Load credentials only through the protected local process environment; never paste them into reports or PRs. The harness cleans its own temporary response and test tenant, not the development database. It starts no persistent dashboard. See [checkpoint and reproduction](../SCANNER_ACCEPTANCE_CHECKPOINT.md).

C2B uses native Python v3/matrix 1.4.0/classical profile 1.4.0. A key size traced from one local wrapper caller is shown with local-call provenance; adequate sizes remain review-only, while weak sizes remain classically RED. Native qualified-call evidence is normalized but preserves file/line. Fallback and cross-file tracing remain limited. Historical results and governed pins are unchanged; fresh native-platform CI is still required.

C2A native builds may discover RSA/EC function aliases previously missed; non-cgo/invalid-source fallback is unchanged. Classical profile 1.3.0 can change prior inferred assurance to GRAY when only a Python public exponent was known. Historical reports and governed profile pins remain unchanged. Prior native-platform portability tests do not qualify new v2 alias behavior; current native Windows/Linux evidence is pending.

C1B scans use CryptoDB 1.6.0/go-ast-v3 and classical profile 1.2.0. Earlier AES-GCM/GREEN constructor observations may become generic AES or unresolved-block GCM/GRAY. This is a detection/policy correction, not source remediation. Historical results and organization/job version pins are not rewritten; review governed compatibility before upgrading pinned execution profiles. Eight local AES/GCM scenarios are included in `make test-scanner-quality`.

Go scans with `go-ast-v2` can have fewer RSA/DSA findings because unrelated-package calls and ECDSA/DSA overlaps are rejected. This is corrected detection, not proof that deployed code changed or was remediated. Compare detector provenance when comparing scans; historical reports are unchanged. AES attribution and lexical-fallback limitations remain documented in ADR 0212.

`make test-scanner-quality` also runs seven local certificate/TLS scenarios in addition to the 39-case measurement checkpoints. They use in-memory transport and ephemeral signer objects; no external endpoint, trust installation, saved private key or provider setup is needed. New Maven scans may differ from historical reports because the default scope is corrected to `compile`; no stored report is rewritten. See ADR 0211.

The offline quality command now measures 39 cases, including two pinned public Go examples and six original manifest cases. It needs no provider, database or network and never installs dependencies. Declaration metrics remain separate from source findings; manifest-only coverage stays incomplete. Retain the bundled `internal/scanquality/public/go/LICENSE` when redistributing this development tool; its targets are read, never executed. Results remain sample-only and are not release acceptance. See [scanner measurements](../SCANNER_QUALITY.md).

The `pqcscan-quality` executable runs only embedded synthetic snippets. It accepts no customer target, credential or provider and reports minimized measurements. Successful exit means measurement completed, not that detection is correct or production-qualified. Use the [quality guide](../SCANNER_QUALITY.md) to interpret known defects and native versus non-cgo differences.

Run `pqcscan capabilities` or `pqcscan capabilities --format json` to inspect the compiled support reference. It does not inspect a target or prove which parser ran in a scan; consult finding detector provenance. Python native parsing requires cgo and a compatible C compiler at build time, with pinned module sources and no Homebrew library requirement. Non-cgo builds retain lexical fallback. Review [support limits](../SCANNER_SUPPORT_MATRIX.md) before making coverage claims.

Policy operations are planned under PQC-026–031. Profile registration and dispatch selection do not establish uploaded-rule enforcement. Do not deploy a registered policy as if activation/distribution were complete. Future rollout requires authorized exact-version activation, verified bundles, compatibility, explicit offline validity/expiry behavior and retained receipts; loss of the selected policy must not silently select a baseline. See [policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md). Scanner quality is the current priority; B4E remains paused.

ADR 0204 adds the locally qualified direct runtime contract. ADR 0205 adds the separate authenticated-gateway constructor and matched-image release contract. Before listening the joined runtime requires the restricted `pqcscan_app` role, RLS enabled, no elevated/inherited authority and no destructive session/custody privileges; supplying the admin/migration DSN is a startup denial, not a reason to broaden grants. Both `/livez` and `/readyz` are identifier-free on each TLS port. Keep public/private DNS, certificates, gateway identities and network reachability distinct. A Vault outage leaves live available, closes ready, revokes affected external sessions and recovers through D4B without restart or fallback. The same runtime instance is terminal after stop. See [Direct web runtime](../DIRECT_WEB_RUNTIME.md) and [Authenticated gateway and matched web packaging](../AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md); published signed packaging and live qualification remain open.

ADR 0203 adds the custody watchdog contract. A healthy runtime runs one cycle immediately, keeps cycles non-overlapping, refreshes D4A before its maximum age and reconciles both D2/D3 ledgers. Any dependency, malformed result or stale profile closes READY on the first failure while liveness and bounded retry continue. Alert on UNREADY and rising consecutive failures using the fixed status only; never log tenant IDs, digests, references, counts, material or raw Vault/PostgreSQL errors. Do not restart-loop or enable fallback. `make test-web-custody-supervisor` is the cloud-free gate; ADR 0204 now supplies local direct probes/outage evidence, while D4D/B4E retain released packaging and live qualification.

ADR 0202 adds the concrete Vault Transit/KV adapter. Configure the dedicated certificate-auth role, non-derived/non-exportable/non-backupable/non-deletable `aes256-gcm96` key and CAS-required one-version KV v2 mount described in [Vault web material custody](../VAULT_WEB_MATERIAL_CUSTODY.md). Never provide a static Vault token or expose list/export/arbitrary-decrypt capability. Preflight failure means unready; do not bypass it or select memory/file custody. Run `make test-web-material-custody` for the cloud-free adapter gate. ADR 0203 now supplies no-listener supervision; deployable probe composition remains D4C and live Vault qualification remains B4E.

ADR 0201 and migrations 084-085 add the session-token custody coordinator/ledger, not a concrete token vault. Monitor aggregate AUTHORIZED/READY/BOUND/CLEANUP_REQUIRED counts, expiry and reconciliation health without logging session digests, references, scopes or token bodies. READY must bind within 30 seconds because cookies are issued only after BOUND. A custody outage denies and revokes affected sessions; do not configure fallback. Rotation can report old-material cleanup pending while the old session is already revoked. Supervise `ReconcileExpired`, alert before the 4,096 active-record bound, and reconcile external material before organization deletion or retention. Run `make test-session-token-custody` and `make postgres-test`.

ADR 0200 and migrations 082-083 provide the intent ledger and orchestration, not a concrete custody service. Production composition must supply one approved `AuthenticationIntentMaterialCustody` per exact organization/plane/origin/provider binding and supervise `ReconcileExpired`. Alert on `CLEANUP_REQUIRED`, reconciliation failure and the 4,096 active-intent bound using aggregate counts only; never log state/nonce/binding digests, custody references, nonce/verifier bodies or callback queries. A custody or PostgreSQL outage denies login without fallback. Reconcile external material before database retention or organization deletion. Use `make test-authentication-intent-custody` for cloud-free behavior and `make postgres-test` for the live ledger.

ADR 0199 adds the direct-TLS listener pair; ADR 0205 adds a different authenticated-gateway pair. The direct profile rejects forwarded authority. Gateway mode requires different public/private client certificates, exact SPIFFE identities and pinned SHA-384 fingerprints, and accepts only exact forwarded host/scheme after mTLS. Keep the private administration backend on an organization-controlled management network and never route public ingress to it. Identity, role, tenant and forwarding-chain headers remain forbidden. `make test-web-delivery` and `make test-web-gateway-runtime` exercise these boundaries. No live customer gateway is qualified.

Migration 080 must be current before enabling the production provider boundary. Configure one rate of 1-300 requests per 1-60 seconds and one outer timeout of 2-30 seconds for the private mux; changes inside an active rate window fail closed, so roll configuration at a window boundary. Run `pqcscan-db retain-provider-history` only with the administrative DSN, a unique request ID and approved operational/proposal retention periods. Defaults are 30 and 400 days with batches of 1,000. Repeat with a new request ID when a batch removes the maximum. Exact replay is safe; changed replay fails. Retention preserves current policies, minimized provider tests and audit, and it must be paused when an applicable legal hold requires more history.

ADR 0197 adds production-class provider-test resolution but does not deploy it. A site-specific composition must register unique production OIDC, SAML-brokered and/or LDAP sources and bind them to the exact trust, callback, client and opaque custody records governed for each candidate. Do not point the private handler at a public listener, substitute an evaluation source, persist callback/query/password material or treat a successful test as provider activation. Process loss intentionally abandons pending ceremony material; the durable claim remains consumed and the administrator starts a new test. C5/D/E still own retention/rate/browser evidence, separated listeners/custody and live-provider qualification.

Direct LDAP has an evaluation login/session foundation, not a released listener. ADRs 0192/0193 require distinct production sources and no-fallback grant/custody. ADRs 0194-0198 add explicit PostgreSQL provider-policy storage, guarded non-destructive application lifecycle and bounded database-operator retention. Organization provisioning initializes both planes; an authenticated private administrator can initialize missing exact baselines for older tenants. Never seed, edit or delete rows manually. Before upgrade, verify migrations 075-080, exercise initialization, withdrawal and retention replay on an approved clone, retain audit/receipt evidence and test configured authentication strength and second-administrator availability when enabled. External adapters/listeners and production operational evidence remain open; Active Directory remains disabled.

The provider lab covers USER policy replacement plus provider enablement/rollback, revokes a representative user session and keeps its administrator session active. Manual mode leaves a TESTED candidate for inspection and supports edit, reset, withdraw and history UX. Live ADMIN federation handoff is not supplied by this lab. External provider-test/custody sources and released private listeners remain required before production.

The dedicated [provider-testing lab](../LOCAL_PROVIDER_TEST_LAB.md) creates and removes its own loopback PostgreSQL container and does not source `.env`. `--manual` keeps the already-verified UI available for 15 minutes; Ctrl-C stops it. Use its fixture accounts only. The normal local-web launcher and database are unchanged. Production CA/custody, customer IdPs and live HA/outage evidence remain separate.

Apply migration 070 before composing the evaluation Test Provider handler. Its constructor accepts loopback HTTPS only and uses bounded in-memory custody; restart loses pending authentication material and requires a new test. Never reopen a durable claim. Redact callback query strings and request bodies at any proxy/access-log layer; browser history clearing does not redact upstream logs. The existing manual launcher remains unchanged pending full-flow composition.

Migration 069 adds forced-RLS provider-test attempt metadata. Apply migrations before deploying consumers. A claim survives process reconstruction and cannot be reopened after interruption. Admission closes at 64 pending or 4096 retained attempts per tenant; governed retention remains required before production. Do not grant application DELETE/TRUNCATE to bypass limits. No new listener is deployed by this checkpoint.

The single-subject verifier in ADR 0176 requires no migration or service restart. It adds no listener or live provider configuration. Production use remains blocked on exact trust/custody resolution, private callback coordination, durable exclusive claiming, retained qualification evidence and approved deployment. Existing manual UI behavior is unchanged.

The [provider UI preview](../PROVIDER_ADMIN_UI.md) uses port 5176 for synthetic data and port 5177 for isolated browser tests. Create Candidate changes only fixture memory. Migration 068 may show safe `QUARANTINED` counts through database operations but runtime APIs hide those records; never select/log their reference fields. Do not deploy the private bundle through the ordinary dashboard; matched private composition remains B3D3 work.

Migration 065 now supports the reviewed historical rollback data shape without resetting database history. See [database upgrade guidance](../admin/DATABASE_OPERATIONS.md) and ADR 0172. Existing successful migration checksums are retained; unexpected mismatches still require investigation. This does not enable provider write routes.

Provider write handlers are built as an isolated no-listener composition; they are not enabled in the existing manual dashboard. See the [workflow and operating limits](../PROVIDER_BROWSER_WORKFLOW.md). Migrations 066/067 add digest-only confirmations and bounded safe receipts. Production requires approved source adapters, retention, private listener/gateway and rate/deadline qualification. Forwarded identity is rejected; there is no evaluation fallback.

A mismatched local provider binding now fails closed instead of selecting another version. Investigate configuration/binding consistency rather than bypassing authorization. No listener, login configuration or cloud resource was changed by this hardening; external-provider failure does not restore local administration.

- **Audience:** service operators, SREs, platform engineers, incident responders, and support engineers
- **Applies to:** source `0.100.0`
- **Status:** Built guide; production operations remain profile-specific and require qualification
- **Last reviewed:** 2026-09-09

## Operating model

PQCScan separates the control plane from read-only execution workloads. The hosted topology may include the API, web BFF, PostgreSQL, discovery controller, repository collector, collector credential broker, scanner worker, worker credential broker, enrollment projector, external identity provider/broker, PKI, KMS/HSM/Vault, and customer gateway.

Each process has a narrow role. Do not combine identities or broaden network access merely to simplify operations. See the visual [production architecture](../PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) and [Deployment architecture](../DEPLOYMENT_ARCHITECTURE.md).

## Service ownership map

| Component | Primary responsibility | Detailed guide |
|---|---|---|
| API/control plane | Authenticated governance, jobs, evidence acceptance, audit | [Control-plane API](../CONTROL_PLANE_API.md) |
| Web BFF/static UI | Browser session boundary and bounded dashboard/admin routes | [Local web dashboard](../LOCAL_WEB_DASHBOARD.md), [frontend architecture](../PQCSCAN_FRONTEND_ARCHITECTURE.html) |
| PostgreSQL | System of record, RLS, job queue, identity/session metadata | [Database operations](../admin/DATABASE_OPERATIONS.md) |
| Discovery controller | Scheduled visibility transitions | [Controller operations](../DISCOVERY_CONTROLLER_OPERATIONS.md) |
| Collector | Read-only repository discovery and normalized observation | [Collector operations](../COLLECTOR_OPERATIONS.md) |
| Worker | Bounded source acquisition, deterministic scan, signing, upload | [Worker operations](../WORKER_OPERATIONS.md) |
| Credential brokers | Narrow short-lived provider credential issuance/revocation | [Credential broker operations](../CREDENTIAL_BROKER_OPERATIONS.md) |
| Enrollment projector | Public workload enrollment/trust projection | [Workload identity operations](../WORKLOAD_IDENTITY_OPERATIONS.md) |
| KMS/HSM/Vault/PKI | External non-exportable custody and identity issuance | [Key management and KMS](../admin/KEY_MANAGEMENT_AND_KMS.md) |

## Health model

Use separate signals:

- **Liveness:** the process is supervised and able to respond.
- **Readiness:** required dependencies and current authority permit useful work.
- **Business freshness:** workers, collectors, scans, discovery, and evidence are current enough for policy.
- **Security audit:** authenticated operations and denials are durably attributable.
- **Diagnostics/telemetry:** configurable operational detail, separate from mandatory audit.

A live but unready process is valid during dependency outages. Do not restart-loop services simply because PostgreSQL, a broker, or an external provider is temporarily unavailable. Preserve bounded retry/backoff, closed readiness, and operator-visible recovery.

## Identity-provider lifecycle operations

Source 0.100.0 adds a no-listener private read handler. It introduces no port or deployment process. Future deployment must register it only on the private administration listener; public-route exposure is an incident.

Current persistence audit actions include `identity_provider.candidate_created`, `identity_provider.directory_test_claimed`, `identity_provider.test_recorded`, and `identity_provider.policy_evidence_recorded`; they contain safe identifiers and versions, not usernames, passwords, raw addresses, tokens or assertions. A provider test failure must leave the existing provider and routes unchanged. PostgreSQL or provider outage must close the affected operation without selecting a fallback provider. Future activation must update one access-plane binding, revoke incompatible sessions, and write audit atomically; partial success is an incident. Back up and restore provider metadata, public trust, opaque custody references, tests, one-use claims, policy evidence, receipts, bindings, session revocations, and audit together. Follow [Authentication configuration](../admin/AUTHENTICATION_CONFIGURATION.md) and do not treat the source 0.100.0 persistence as a deployable or production-qualified provider lifecycle.

The direct LDAP build intentionally contains no NTLM, MD4, DIGEST-MD5, GSSAPI or unauthenticated-bind mechanism. Run `make test-directory-dependency-profile` in connected and air-gapped release environments; it requires only the checked-in source and Go toolchain, using `rg` when available with a portable `grep` fallback. A small standard-library helper reads ELF and PE symbol tables consistently across host platforms. A failure is release-blocking and must not be bypassed by enabling a compatibility flag. Customer NTLM usage is external asset evidence, not PQCScan runtime authority. See [ADR 0186](../adr/0186-simple-bind-only-internal-ldap-wire-fork.md).

Run `make test-samba-directory` only on a disposable Docker engine permitted to pull the exact ADR 0189 digest. The test creates no host listener, uses an internal bridge, copies public CA material only and deletes its exact resources. Do not reuse its image, domain, credentials or generated certificate authority for a deployed environment. A passing result supports Samba compatibility only, not Microsoft AD DS or production qualification.

## Standard operating procedure

1. Confirm the exact source/image/chart versions and immutable digests.
2. Confirm configuration profile, workload identity, public trust, enrollment, KMS/Vault references, and private network policy.
3. Apply checksummed database migrations with the administrative role.
4. Start services in dependency order defined by the deployment profile.
5. Verify liveness, readiness, authenticated no-work cycles, and role/tenant denial.
6. Run a controlled authorized scan or discovery fixture and correlate job/run, provider, audit, and result receipt.
7. Confirm secret/private-key canaries are absent from logs, reports, audit, and retained evidence.
8. Record qualification status honestly; local success is not production qualification.

## Incident triage

Classify before acting:

| Symptom | First checks | Safe response |
|---|---|---|
| API live, not ready | PostgreSQL connectivity, TLS, role/grants, migrations | Restore dependency; do not bypass RLS or switch to admin DSN |
| Worker/collector not ready | Enrollment freshness, certificate/CRL, broker/API reachability, current authority | Restore exact identity/dependency; do not disable peer validation |
| Provider signing failure | Key state, identity permission, algorithm/purpose, region/project, quota | Fail closed, preserve pending work, use governed recovery/rotation |
| Authentication failure | Selected plane/profile, issuer/directory trust, exact group, freshness, clock | Use safe audit correlation; never expose assertions or enable fallback |
| Stale/missing assets | Schedule, last authenticated observation, retirement state, dispatcher outcomes | Investigate source and authority; do not force GREEN |
| Queue growth | Lease health, capacity, dependency latency, dead letters, quotas | Scale only within tested concurrency/resource bounds |
| Audit sink outage | Local mandatory audit continuity and protected capacity | Preserve local audit, alert, forward after recovery; never disable audit |

## Backup, recovery, and upgrades

- Follow [Database operations](../admin/DATABASE_OPERATIONS.md) for backup/PITR/HA.
- Preserve durable worker outbox and exact signed-result idempotency across restarts.
- Rotate workload certificates with bounded public enrollment overlap and remove stale identities.
- Rotate signing keys without allowing historical keys to issue new results.
- Verify credential cleanup or expiry quarantine before permitting another authority on the same target.
- Upgrade with matched signed artifacts, schema compatibility, migration review, rollback/forward-recovery plan, and retained evidence.

Current local recovery tests cover selected process, PostgreSQL stop/start, broker, certificate, and signer scenarios. They do not qualify production HA, multi-zone failover, disaster recovery, or every provider outage.

## Logs, metrics, and audit

Never log passwords, bearer tokens, OAuth codes, assertions, cookies, private-key material, webhook secrets, recovery capabilities, raw provider bodies, source code, or unrestricted local paths. Use fixed error classifications and safe request/job/run identifiers. Owner email and asset metadata may be personal or confidential data and require retention/access controls.

Administrative audit is mandatory and distinct from configurable diagnostics. See [Administrator activity logging](../ADMIN_ACTIVITY_LOGGING.md). Provider telemetry should remain neutral and support on-premises/air-gapped operation; external sinks are optional and cannot become the sole security record.

## Production qualification

Before operating a production profile, execute [Production qualification plan](../PRODUCTION_QUALIFICATION_PLAN.md) and applicable [runbooks](../qualification/). Include availability, least-privilege denial, rotation/revocation, outage/recovery, backup/restore, upgrade/rollback, capacity, observability, audit correlation, and incident response. Retain sensitive evidence in an approved restricted system, not this repository.
