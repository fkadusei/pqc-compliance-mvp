# PQC Compliance MVP

For the current, navigable project overview, open the
[PQCScan Project Atlas](docs/project-status-site/index.html) or run
`python3 docs/project-status-site/serve.py --open`. The atlas is a dated local
snapshot; [STATUS.md](docs/STATUS.md) and the charter remain authoritative.
The feature checkpoints below are historical unless explicitly marked current.

**Historical: PQC-052C9C.** JavaScript scans now distinguish owned jsonwebtoken/jws
signing and verification requests from streaming factories and algorithm lists.
Key/token/payload arguments stay opaque; dynamic selectors, verification allowlists,
key sizes and runtime success remain unproven. Explicit unsigned requests fail
classical assessment. Try `testdata/repositories/javascript-jwt` or
`make test-scanner-quality`. [Scope](docs/adr/0252-bounded-javascript-jwt-source-evidence.md).
PQC-052C9D typed WebCrypto is covered by its later ADR and status entry.

**Previous: PQC-052C9B.** Java JCA scans now include bounded `MessageDigest` and
`SecretKeyFactory` requests, common SHA aliases, and unresolved dynamic selectors.
Known weak choices retain classical failures; factory presence does not prove
hash/KDF execution, provider, parameters or key strength. Try
`testdata/repositories/java-jca-factories` or `make test-scanner-quality`.
[Scope](docs/adr/0251-java-kdf-hash-factory-evidence.md).

**Previous: PQC-052C8C4C.** Selected nullable/local and private readonly field
receivers are now visible without inspecting key values. Conditional calls remain
UNKNOWN/LOW operation; field calls are declared source context, not runtime proof.
Try `testdata/repositories/dotnet-receiver` or `make test-scanner-quality`.
[Limits](docs/adr/0249-bounded-csharp-receiver-context.md).

**Previous: PQC-052C8C4B.** Selected same-file global/global:: imports and aliases
now have explicit scope checks. Sibling namespaces cannot lend ownership to each
other; conditional/ambiguous imports remain unresolved. Normalized HMAC factory
failures survive evidence pruning. Try `testdata/repositories/dotnet-using` or
`make test-scanner-quality`. [Scope](docs/adr/0248-bounded-csharp-using-scope.md).

**Previous: PQC-052C8C4A.** Reports now include declared .NET frameworks from
project files, clearly separated from algorithm use. Conditions, SDK/imports,
expressions and multiple declarations remain unresolved; no project is built.
Scan `testdata/repositories/dotnet-framework` or run `make test-scanner-quality`.
[Decision and limits](docs/adr/0247-declared-dotnet-framework-context.md).

**Latest: PQC-052C8C3.** Static MAC/hash and SHA-3 source calls retain safe digest
and role information without storing key/input values or inferring strength.
Weak selections retain failure/review; uncertain/modern contexts remain GRAY.
Test `testdata/repositories/dotnet-static` or `make test-scanner-quality`.
[Scope and limits](docs/adr/0246-csharp-static-mac-and-sha3-inventory.md).

**Latest: PQC-052C8C2.** RSA/AES/KDF construction, explicit generation requests
and source operations are separate. Requested values are labelled configuration
only and cannot prove actual key strength or pass actual-parameter policy checks.
Try `make test-scanner-quality` or `testdata/repositories/dotnet-construction`.
[Scope and limits](docs/adr/0245-csharp-construction-and-request-semantics.md).

**Latest scanner slice: PQC-052C8C1.** Direct framework/ASP.NET PBKDF2 calls now
appear with safe literal iteration/digest details, separate same-line findings
and unknowns where proof is missing. Passwords, salts and output bytes stay out.
Try `make test-scanner-quality` or scan `testdata/repositories/dotnet-pbkdf2`.
See [decision and limits](docs/adr/0244-csharp-direct-pbkdf2-inventory.md).

The C8B .NET scanner now inventories hash factories and cryptographic RNG
construction/generation. Both modes represent all nine unchanged Otp.NET API
sites, without key/entropy/runtime claims. New SHA-1 factory risk is visible;
scope remains incomplete. Run `make test-scanner-quality` or
`make scanner-campaign-report`; see [evidence and limitations](docs/SCANNER_QUALITY.md).

C# HMAC scans now distinguish object construction from selected typed-local
computations, retain unresolved receiver candidates without claiming verified use,
and remove key/data arguments from those findings. The unchanged Otp.NET specimen
now represents four of nine authored sites; five hash/RNG gaps remain. Run
`make test-scanner-quality` or `make scanner-campaign-report`. See
[C8A evidence and limitations](docs/SCANNER_QUALITY.md).

The original C#/.NET admission included a complete unchanged Otp.NET specimen
with separately authored expectations. It initially found only three constructors
and overstated operation context. C8A above supersedes that observed checkpoint;
the source/oracle remain unchanged and are not ecosystem qualification or a
recommendation to use that library.
Run `make test-scanner-quality`; see [report guidance and limitations](docs/SCANNER_QUALITY.md).

Java scans now trace selected immutable constants/pure local helpers and explicit
KeyGenerator size requests. Requests are labelled configuration only, never
generated-key strength; uncertain values stay unknown and obsolete configured
algorithms are flagged. Test with `make test-scanner-quality`; see the
[read-only demonstration and limits](docs/SCANNER_QUALITY.md) and
[ADR 0239](docs/adr/0239-bounded-java-factory-configuration.md).

Java factory inventory now captures exact unresolved JCA MAC and symmetric-key
factories without retaining arguments or inventing algorithms/key sizes. The
pinned Java OTP sample has six neutral findings and all-GRAY posture in both
parser modes. Verify with `make test-scanner-quality`; see
[sample test/report guidance](docs/SCANNER_QUALITY.md) and
[interpretation and limits](docs/adr/0238-neutral-java-jca-factory-inventory.md).

Pinned local scan policy: `pqcscan scan --policy-profile FILE --policy-digest DIGEST --output NEW_DIR <path>`.
Inspect the canonical digest with `pqcscan policy-digest --profile FILE` after review.
See [policy selection and limits](docs/POLICY_REQUIREMENT_EVALUATION.md); local
selection is not hosted activation, and selected-policy history integration remains open.

Local policy preview: `pqcscan policy-evaluate --profile FILE --report FILE`. See [guide](docs/POLICY_REQUIREMENT_EVALUATION.md) for the two-policy example and explicit local-only limits.

Local scoped quantum-evidence review: `pqcscan quantum-evidence --report FILE`. It can identify a narrowly observed negotiated hybrid TLS exchange, but never grants whole-asset readiness or changes RED/GRAY. See the [positive-evidence guide](docs/QUANTUM_POSITIVE_EVIDENCE.md).

Local npm request/lock comparison: `pqcscan npm-reconcile --manifest path/to/package.json --lock path/to/package-lock.json`. It prints versioned JSON with exact root-record match, conflict or unknown. Both files must be regular files in the same directory. It is an unverified preview, not an installed-package, algorithm-use or posture decision. See the [lockfile guide](docs/LOCKFILE_EVIDENCE.md).

An administrator may explicitly request a governed repository-root npm comparison job. A compatible runner emits signed report 1.6 and the receiver stores it; ordinary scans remain 1.5. This is target-controlled recorded metadata, not installed-package or algorithm-use proof. See [ADRs 0228](docs/adr/0228-receiver-first-npm-record-evidence.md) and [0229](docs/adr/0229-governed-npm-root-pair-producer.md).
An accepted report-1.6 npm comparison now appears in the latest authorized asset detail as bounded target-controlled record evidence, separate from readiness and policy. Historical native scans and imports are labelled explicitly. The view does not show full history, prove installation/use or resolve ranges; see [ADR 0230](docs/adr/0230-minimized-npm-dashboard-projection.md).

Hosted policy-bound jobs require a capable worker to sign both the scan report and its selected-policy decision; the control plane independently recomputes the decision before acceptance. Authorized dashboard reads now project only a minimized accepted decision, distinct from the local CLI preview and built-in PQC posture. See [ADRs 0223–0224](docs/adr/0224-minimized-policy-dashboard-projection.md) and [current status](docs/STATUS.md).

> **Future product name:** ADR 0188 approves **CipherPosture** as the future brand and `cipherposture-platform` as the target repository. The current repository, commands, services, schemas and release identities remain PQCScan until the controlled `PQC-055` compatibility/security migration completes. See [CipherPosture naming migration](docs/CIPHERPOSTURE_NAMING_MIGRATION.md). This planning decision is not a completed rename.

PQC-043C2C includes the directory contract, locally qualified OpenLDAP adapter, candidate administration/test and an evaluation provider-routed LDAP login/session foundation for separate user/private-admin planes (ADRs 0181-0185). ADRs 0190/0191 require exact runtime authority for all external cutovers and expose only candidate-bound availability to the private React UI; transition authority is checked independently. Production sources/listeners remain open and Active Directory remains disabled. See [Directory identity](docs/DIRECTORY_IDENTITY.md).

B3D3 baseline provider administration includes create/test/enable/rollback controls and a [disposable authenticated lab](docs/LOCAL_PROVIDER_TEST_LAB.md) joining the private UI, OIDC and PostgreSQL. B4 now has universal runtime admission plus private status; approved production governance/test sources are next. The [synthetic preview](docs/PROVIDER_ADMIN_UI.md) is separate, and [Current Architecture V140](docs/CURRENT_ARCHITECTURE_V140.html) remains historical.

Current development checkpoint: `PQC-043C2B4D3` is built/local. Provider governance includes exact production-class OIDC/SAML-brokered/LDAP tests, bounded retention/rates/deadlines and three-engine evidence. D1 provides distinct direct-TLS public/private authority. D2 keeps login intent secrets outside PostgreSQL. D3 now keeps provider token bodies behind a separate production material-custody seam, binds usability to the exact active session before cookies, and supports opaque validation/load, revocation, expiry reconciliation and fail-closed rotation. Browser proof, application delete authority and provider fallback remain impossible. Concrete approved external intent/token adapters, deployable gateway composition, native branded-browser approval and live provider qualification remain unbuilt. Authentication policy is separate from cryptographic posture policy and cannot set RED/GREEN. See the [workflow and verification guide](docs/PROVIDER_BROWSER_WORKFLOW.md), [browser support](docs/SUPPORTED_BROWSERS.md) and [maintained architecture](docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html).

For role-based product, administrator, operator, database, identity, KMS, deployment, and developer guidance, start at the [PQCScan documentation home](docs/DOCUMENTATION_HOME.md). It distinguishes built, locally qualified, evaluation-only, production-qualified, and planned capabilities and links to the detailed authorities.

`pqcscan` is a deliberately small, local-first cryptographic inventory and post-quantum readiness scanner. Version 0.24.0 introduced the authenticated organization-scoped HTTP service over the PostgreSQL control plane. Version 0.25.0 requires new leases and results to use the all-of `ML-DSA-65+Ed25519-v1` profile, adds a supervised single-concurrency worker executable and governed local-Git/GitHub acquisition adapters, adds independent operation-aware classical-security and named-standards posture, adds immutable registration-only policy profiles and asset relationships, adds a provenance-labelled gateway for customer-attested PQCScan, SARIF, and CycloneDX evidence, and establishes the fail-closed Kubernetes and keyless signed-image release baselines. New policy, asset-context, and normalized-import records use SHA3-384 content identity through a closed crypto-agile digest registry; SHA-256 remains verification-compatible for historical records. Registered profiles and relationships cannot affect scan findings or readiness. External imports are explicitly partial and cannot produce GREEN. The v1.0 Ed25519 endpoint remains only for already-issued pre-migration leases; the service no longer creates legacy leases. Report schema 1.4.0 remains backward-readable through additive optional fields, including strict typed cryptographic parameters in new reports. Version 0.50.0 added the authenticated evaluation `pqcscan-web` composition. Version 0.51.0 added history/comparison and direct relationships. Version 0.52.0 added the evaluation-only multi-administrator bootstrap/password foundation. Version 0.53.0 added explicit non-fallback OIDC/local web profiles, one-time TLS activation/login forms, bounded Argon2 work and restart-safe opaque local sessions. Version 0.53.1 corrected real-browser form Origin serialization. Version 0.54.0 added the versioned local lifecycle core. Version 0.55.0 added password/recovery and fresh-session rotation. Version 0.56.0 adds governed evaluation peer-administrator inventory/add/disable/remove, current-password step-up, immutable forced-RLS idempotency receipts and final-admin concurrency protection. Version 0.57.0 adds the authenticated role-aware administration shell and fixes the mandatory-audit versus configurable-diagnostics boundary. Version 0.58.0 adds strict role-scoped administration status with honest unknown/not-applicable states. Version 0.58.1 adds the protected one-command local manual-web launcher. Version 0.58.2 fixes HTTP/2 bodyless administration navigation. Version 0.59.0 adds authoritative forced-RLS organization administration inventory. Version 0.59.1 adds the fixed administration login redirect. Version 0.60.0 adds bounded live control-plane and PostgreSQL platform health. Version 0.61.0 adds separately authenticated tenant-free worker and collector freshness from successful workload contact. Version 0.61.1 adds explicit administration scope and a separate evaluation platform-operator login. Version 0.62.0 adds the closed production identity/profile/bootstrap/assurance contract; no production identity adapter is active yet.

The complete relationship vocabulary, inverse meanings, extension process, and safety boundaries are documented in [Asset relationships](docs/ASSET_RELATIONSHIPS.md). An authenticated administrator or future dashboard can obtain the same catalog from `GET /v1/asset-relationship-types`.

Worker deployment now includes a hardened local evaluation profile, a deliberately non-runnable fail-closed [restricted Kubernetes baseline](deploy/worker/kubernetes/README.md), and a production-oriented [Helm packaging foundation](deploy/helm/README.md) with separate namespaced-worker and cluster-admission charts. Protected v0.41.0 and chart 0.5.1 pin the independently verified worker/broker pair. The exact worker image performs same-UID private runtime initialization, while the broker consumes only public enrollment/CRL files through a strict updateable ConfigMap directory. No-remount enrollment/CRL changes, CRL rollback closure, restart/outage recovery, zero provider calls and cleanup pass in the disposable local profile. Site-approved sandbox, encrypted storage, cloud IAM and exact provider egress remain required.

The [worker image release profile](deploy/release/README.md) builds Linux AMD64/ARM64 images with attached SPDX SBOM and BuildKit provenance, signs only the exact GHCR digest through short-lived GitHub Actions OIDC authority, and verifies the workflow/tag/source identity immediately. The first authorized development release, [`v0.25.0`](https://github.com/fkadusei/pqc-compliance-mvp/releases/tag/v0.25.0), was independently verified at its immutable digest. Fail-closed local Kubernetes admission of that private Cosign v3 bundle is now qualified, including unrelated-repository and missing-digest denial. Production controller packaging/availability, air-gap qualification, and independent production release approval remain pending.

Continuous discovery now includes a separate `pqcscan-controller` executable. An organization administrator defines schedules and explicit retirement; the controller has only one organization-bound workload permission to request a server-time visibility transition. It runs one cycle at a time with bounded polling/backoff/shutdown, validates tenant and SHA3-384 response identity, and emits identifier-free operational events. Local evaluation uses [controller.example.json](config/controller.example.json); production-oriented mTLS configuration uses [controller.mtls.example.json](config/controller.mtls.example.json). See [Controller operations](docs/DISCOVERY_CONTROLLER_OPERATIONS.md) and [ADR 0062](docs/adr/0062-authenticated-scheduled-discovery-controller.md). Production workload issuance, signed packaging, authenticated telemetry, and live HA/upgrade/recovery qualification remain open.

## PQC readiness status

- **RED**: recognized quantum-vulnerable asymmetric cryptography is present.
- **YELLOW**: vulnerable and post-quantum algorithms coexist (a transition/hybrid signal requiring review).
- **GREEN**: all recognized inventory is non-vulnerable/PQC, all discovered candidate files are supported, and the scan completed without errors.
- **GRAY**: no recognized crypto, incomplete coverage, or scan errors. GRAY prevents false assurance.

These are inventory/readiness signals, not a certification of compliance.

## Independent classical and standards posture

Every newly generated report makes three decisions visible instead of forcing unrelated risks into one color:

- `readiness_status` marks known quantum-vulnerable observations RED and otherwise remains GRAY until affirmative whole-asset obligations are qualified.
- `classical_posture` flags present-day weak or context-dependent cryptography such as RSA below 2048 bits, undersized finite-field/elliptic-curve parameters, MD5, SHA-1, DES/TDEA, RC4, AES-ECB, AES-CBC without proven integrity context, obsolete TLS, and weak certificate signatures.
- `standards_compliance` records the named policy profile, its version, per-finding status (`DISALLOWED`, `DEPRECATED`, `LEGACY_USE`, `ACCEPTABLE`, or `REVIEW_REQUIRED`), reference, and reason.

The versioned classical baseline is supplemented by operation-specific NIST publications. Every classical finding records a bounded inferred operation and confidence. New signing/encryption is kept separate from verification or legacy reads; uncertain checksum, KDF, MAC, nonce, RNG, and certificate evidence fails to review instead of being labeled safe. Coverage and collection errors remain decision inputs: unknown parameters or incomplete evidence prevent GREEN. RSA-2048 may therefore be classical GREEN while PQC RED. MD5 can be classical RED and DISALLOWED while its PQC field remains GRAY, never an implied quantum approval. See [assessment corrections](docs/ASSESSMENT_AND_REPORTS.md) for current versions and limits.

## Setup and use

For development accuracy checks, run `make test-scanner-quality`. To inspect JSON measurements of the embedded synthetic corpus, run `go run ./cmd/pqcscan-quality`. See [quality definitions, known defects and limits](docs/SCANNER_QUALITY.md). This command accepts no external targets and does not claim enterprise accuracy.

See the [versioned scanner support matrix](docs/SCANNER_SUPPORT_MATRIX.md) for precise detection and fallback limits. Run `pqcscan capabilities` for Markdown or `pqcscan capabilities --format json` for the same compiled catalog. It describes reviewed capabilities; it does not attest that a particular scan used a native parser or establish production ecosystem qualification.

Recent Java/JCA scans inventory selected `MessageDigest` and `SecretKeyFactory`
factory requests, including bounded SHA aliases. A factory request is not proof
that hashing or derivation ran; dynamic selectors, provider behavior, KDF
parameters and generated-key strength remain unknown. Known weak selections retain
their classical failure, while modern/unknown requests do not imply PQC approval.
See the [Java scanner limits](docs/SCANNER_SUPPORT_MATRIX.md#java--jcajce-call-families)
and [measured evidence](docs/SCANNER_QUALITY.md).

Requires Go 1.26.6+ so the scanner, browser transport, templates, ASN.1 and SAML/XML boundaries include the current security fixes.

Python Tree-sitter analysis uses pinned Go-module grammar/runtime sources on cgo-enabled platforms, with a compatible C compiler. No Homebrew grammar or absolute library path is required. Non-cgo builds use the explicit `python-lexical-v1` fallback; native Windows execution still requires platform qualification.

Java, JavaScript/JSX, TypeScript/TSX, C, C++, and C# grammars are pinned Go module dependencies and compile with the official Go Tree-sitter binding when cgo is enabled. They do not require separate Homebrew grammar packages. `CGO_ENABLED=0` builds remain supported and use the portable lexical-semantic adapters for these languages.

```sh
make test
make fuzz
make build
./bin/pqcscan scan --output examples/output testdata/repositories
open examples/output/report.html
```

`make fuzz` runs bounded local campaigns, now including the opt-in local
source-role JSON validator. GitHub's `CI/fuzz` runs on the weekly schedule or
by manual dispatch, not on ordinary pull requests. To request a full CI run
including fuzz on merged `main`:

```sh
gh workflow run CI --ref main
gh run list --workflow CI --event workflow_dispatch --limit 1
```

Manual dispatch starts **all** CI jobs. A skipped or cancelled fuzz job is
not a pass; see [ADR 0262](docs/adr/0262-bounded-fuzz-campaign-reliability.md).

Run the external five-repository acceptance portfolio:

```sh
make portfolio-test PORTFOLIO=/path/to/pqc-test-portfolio
```

Or without Make:

```sh
go run ./cmd/pqcscan scan --output pqcscan-output /path/to/repository
```

Attach optional asset ownership metadata for later dashboard workflows:

```sh
./bin/pqcscan scan --asset-id payments-api --asset-name "Payments API" \
  --platform Kubernetes \
  --owner-name "Application Owner" --owner-email owner@example.com \
  --owner-team Platform --output pqcscan-output /path/to/repository
```

The CLI records ownership only. It does not send email or make network calls.

### Optional local scan history

Pass `--database` to either scanner to save the same normalized report in a local SQLite database:

```sh
./bin/pqcscan scan --database .pqcscan/history.db --output pqcscan-output \
  --asset-id payments-api --platform Kubernetes \
  --owner-name "Alex Morgan" --owner-email alex.morgan@example.com \
  /path/to/repository
./bin/pqcscan history list --database .pqcscan/history.db --limit 20
./bin/pqcscan history show --database .pqcscan/history.db --scan-id SCAN_ID
```

Compare two scans of the same asset:

```sh
./bin/pqcscan history compare --database .pqcscan/history.db \
  --baseline BASELINE_SCAN_ID --current CURRENT_SCAN_ID
```

The JSON comparison reports readiness and asset-metadata changes, added and resolved findings, changed findings sharing the same stable finding ID, and the unchanged count. A finding moved to a different source line receives a different ID and therefore appears as one resolved plus one added finding. See `docs/SCAN_COMPARISON.md`.

History is opt-in. Each scan stores an immutable report and owner/platform snapshot while the asset table tracks the latest metadata. Apply retention deliberately:

```sh
# Keep the newest 25 scans per asset and delete scans older than 180 days.
./bin/pqcscan history prune --database .pqcscan/history.db --keep 25 --older-than 4320h
```

The database and SQLite WAL/shared-memory sidecars are created with mode `0600`; new parent directories are `0700`. Store them in a private directory, exclude them from source control, back them up only under an approved data policy, and remember that owner email is personal data. SQLite history contains findings and evidence already present in JSON reports, never private-key bodies.

### PostgreSQL control-plane development

For the complete local browser/API/PostgreSQL evaluation environment, use the reusable launcher:

```bash
./scripts/start-local-web.sh
```

See [Local authenticated dashboard](docs/LOCAL_WEB_DASHBOARD.md) for first-use activation, status, stop, protected state and local-CA guidance.

PostgreSQL is a separate hosted-control-plane foundation; it does not replace optional local SQLite history. The repository includes a localhost-only PostgreSQL 17 Compose profile, separate administrative and restricted runtime roles, embedded checksummed migrations, a migration utility, and an opt-in live integration suite:

```sh
cp .env.example .env
# Replace both example passwords, then:
docker compose up -d postgres
make build-db
# Export the administrative/test DSNs as documented below, then:
make postgres-migrate
make postgres-test
```

The live test requires the administrative and application DSNs documented in [`docs/POSTGRES_DEVELOPMENT.md`](docs/POSTGRES_DEVELOPMENT.md). It verifies RLS default-deny behavior, governed job/key creation, immutable normalized evidence imports, authenticated HTTP tenant/role binding, exact hybrid key-pair leasing, Ed25519-only downgrade rejection, dual-signature tamper rollback, atomic acceptance, exact retry, retained signatures, and concurrent leasing. Do not point it at production. Browsers and scanner workers never connect directly to PostgreSQL.

Build and run the local-only API after provisioning an organization, creating a private development credential file, and setting distinct operator-owned issuer/receiver database sources as described in [creation database authority](docs/CREATION_DATABASE_AUTHORITY.md):

```bash
make build-db build-api
./bin/pqcscan-db provision-organization --id example-org --name "Example Organization"
PQC_API_CREDENTIALS_FILE=.api-credentials.json ./bin/pqcscan-api
```

See [`docs/CONTROL_PLANE_API.md`](docs/CONTROL_PLANE_API.md) for the complete setup, routes, configuration, and security limitations. Static bearer credentials are for local evaluation only. Portable TLS 1.3 mTLS identity, provider-neutral hot reload, verified non-exportable-signing custody contracts, and concrete AWS plus Google Cloud KMS worker-result adapters are now implemented. The [AWS](docs/AWS_KMS_QUALIFICATION.md) and [Google Cloud](docs/GOOGLE_CLOUD_KMS_QUALIFICATION.md) qualification guides separate permanent cloud-free tests from explicit real-provider gates; authorized live runs are still pending. Production also requires OIDC for users, an approved PKI/SPIFFE issuer and enrollment adapter, concrete custody for the separate GitHub App and TLS keys, and identity/key audit and rollout operations.

### External evidence imports — agentless first slice

Organizations that do not permit PQCScan workers to access their repositories or networks can submit a strict, digest-bound evidence envelope to `POST /v1/evidence-imports`. Reviewed adapters currently understand PQCScan report 1.4, SARIF 2.1.0, and CycloneDX 1.6 JSON. Every record explicitly identifies `EXTERNAL_EVIDENCE_IMPORT`, source product/version/integration, target/revision, `CUSTOMER_ATTESTED` trust, and `PARTIAL` visibility. Native lease-bound hybrid-signed scans remain a separate provenance path.

The gateway ignores imported compliance/severity conclusions, maps only reviewed observations, recomputes deterministic PQC/classical/standards posture, and never lets a partial import produce GREEN. PostgreSQL stores only the bounded normalized projection and immutable digests—not the uploaded payload, raw source messages, or code excerpts. See [External evidence ingestion](docs/EXTERNAL_EVIDENCE_INGESTION.md) and [ADR 0039](docs/adr/0039-external-evidence-ingestion.md).

### Managed worker — controlled evaluation slice

`internal/worker` now connects the hosted contracts without putting provider credentials or private keys into jobs, reports, logs, or PostgreSQL. It validates and leases a repository job, asks a provider-specific adapter to materialize the exact governed commit in a private ephemeral workspace, invokes the same deterministic engine as the CLI, deletes the source workspace, applies the requested evidence policy, creates and hybrid-signs the result envelope, persists the exact signed object to a private durable outbox, and uploads it through the authenticated control-plane API. Pending submissions are retried before new work so randomized ML-DSA signatures are never recreated under the same idempotency key.

`pqcscan-worker` now supervises that path as a separate process with exactly one active lease cycle, bounded jitter/backoff, failure limits, structured secret-safe lifecycle events, durable pending-result recovery, and bounded graceful shutdown. Authenticated heartbeats renew the exact lease without exceeding the job deadline, deliver administrator cancellation, and stop cancelled work. Closed, message-free failure classifications atomically requeue retryable attempts or end them as `FAILED`/`DEAD_LETTERED`; raw provider errors never enter the API, audit log, or PostgreSQL. Operator-owned runtime/workspace/outbox quotas, provider-independent post-acquisition inspection, minimal readiness/metrics, and a hardened non-root evaluation container now bound the executable worker. Acquisition can use either an explicit local Git mapping or the governed GitHub API adapter. The GitHub path uses an operator-approved repository mapping, exact Git objects, redirect refusal, and an opaque short-lived contents-read token obtained through one explicitly selected Unix or mTLS broker contract. Repository credential contract 2.0.0 additionally binds organization, runner, job, lease, attempt, integration, repository, and immutable commit to a 256-bit acquisition capability; PostgreSQL stores only its SHA3-384 digest and rejects expired, cancelled, substituted, or overused authority. The worker never ingests or stores the GitHub App private key. Runner and broker clients use an explicit `mtls` profile that forbids bearer/plaintext fallback and derives exact tenant/role authority from enrolled TLS 1.3 certificates. Provider-neutral lifecycle managers now consume atomically renewed certificate, key, trust, and enrollment snapshots without process restart; the included file adapters do not issue certificates. Core-owned canonical signing plans, pinned public keys, provider-response verification, and opaque TLS signer support form the production custody seam. The explicit `aws_kms` and `google_cloud_kms` worker adapters pin immutable managed signing-key handles, preserve the ML-DSA context through FIPS 204 external-mu, and never store cloud credentials in worker JSON. Use the [AWS](config/worker.aws-kms.example.json) or [Google Cloud](config/worker.google-cloud-kms.example.json) example only with workload identity and exact-key permissions. Both [AWS](deploy/aws-kms/README.md) and [Google Cloud](deploy/google-cloud-kms/README.md) qualification resources and live-gate runbooks are opt-in and do not run from ordinary CI. The Kubernetes baseline now fails closed on sandbox, immutable-image, encrypted-outbox, keyless release identity, and default-deny network requirements, but each environment must still qualify its selected runtime and exact provider/DNS/KMS egress. The first keyless signed development image was released and independently verified as `v0.25.0`, and its private Cosign v3 bundle passed the local admission harness. Concrete GitHub App/TLS custody, external workload IAM, exact provider egress, a production issuer/enrollment integration, released application execution, production controller/air-gap qualification, and authenticated observability remain required before remote deployment. See [Worker operations](docs/WORKER_OPERATIONS.md), [Signing custody](docs/SIGNING_CUSTODY.md), [Workload identity operations](docs/WORKLOAD_IDENTITY_OPERATIONS.md), and ADRs [0048](docs/adr/0048-provider-neutral-non-exportable-signing-custody.md), [0049](docs/adr/0049-aws-kms-hybrid-result-signing-adapter.md), [0050](docs/adr/0050-google-cloud-kms-hybrid-result-signing-adapter.md), [0051](docs/adr/0051-fail-closed-worker-sandbox-and-egress-baseline.md), [0052](docs/adr/0052-keyless-signed-worker-oci-releases.md), and [0053](docs/adr/0053-sigstore-kubernetes-signature-admission.md).

For a GitHub-backed worker, use `config/worker.github.example.json` for the same-host Unix evaluation profile or `config/worker.github-broker-mtls.example.json` with `config/credential-broker.worker-mtls.example.json` for the separate-workload command profile. The broker independently redeems exact lease authority, narrows tokens to one repository and contents-read, uses imported-key KMS App signing, and emits token-free audit. Migrations 024 and 025 record separate secret-free worker and collector AUTHORIZED/ISSUED state before token delivery. Each workload returns its memory-only credential only to the same authenticated broker after acquisition; the control plane matches its fingerprint before the broker performs provider revocation and records CLEANUP_CONFIRMED. A different lease or collector run for the same repository is quarantined until confirmation or provider expiry. Both exact evaluation gates retain AUTHORIZED/ISSUED/CLEANUP_CONFIRMED without token canaries; the worker path also completes the 140-file scan, YELLOW/350 findings, source deletion, hybrid ML-DSA-65 plus Ed25519 signing, durable outbox and PostgreSQL acceptance. Managed result keys, released mTLS workloads and production qualification remain distinct. `make test-signing-custody` is cloud-free; `make test-aws-kms-app-live`, `make test-github-app-live`, `make test-github-collector-live`, and `make test-github-worker-live` are explicit opt-in gates. See [Credential broker operations](docs/CREDENTIAL_BROKER_OPERATIONS.md), [Signing custody](docs/SIGNING_CUSTODY.md), [AWS KMS App qualification](docs/AWS_KMS_GITHUB_APP_QUALIFICATION.md), and ADRs [0090](docs/adr/0090-aws-kms-imported-github-app-signing.md), [0091](docs/adr/0091-immediate-github-collector-token-revocation.md), [0092](docs/adr/0092-immediate-github-worker-token-revocation.md), [0093](docs/adr/0093-secret-free-worker-credential-revocation-ledger.md), and [0094](docs/adr/0094-secret-free-collector-credential-revocation-ledger.md).

ADR 0095 defines two product-level credential-recovery profiles without adding token persistence. `secret_free_expiry_quarantine_v1` names the current built/default worker and collector behavior. `encrypted_revocation_custody_v1` is reserved and unselectable until a separately versioned governance/grant/ledger migration, custody store, crypto-agile adapter, reconciliation lifecycle and exact provider/platform qualification exist. Each future credential binds one immutable server-governed profile; unavailable encrypted custody fails closed and never falls back. See [ADR 0095](docs/adr/0095-explicit-dual-credential-recovery-custody-profiles.md) and [Current Architecture V48](docs/CURRENT_ARCHITECTURE_V48.html).

ADR 0096 adds the worker credential-broker release/admission boundary. Version `v0.39.0` published worker digest `c054ba49…` and credential-broker digest `ca906c58…`; both passed independent Cosign verification and pair admission with unavailable-digest/unrelated-repository denial. Those images predate executable remote mTLS schemas and are historical supply-chain evidence, not deployable pair defaults. See [ADR 0096](docs/adr/0096-worker-credential-broker-release-and-admission.md) and [Current Architecture V50](docs/CURRENT_ARCHITECTURE_V50.html).

ADR 0097 replaces the proposed Kubernetes sidecar with a separate-workload mTLS contract because same-Pod NetworkPolicy and cloud identity cannot isolate scanner authority from App-signing authority. Worker schema 2.0.0 and broker schema 5.0.0 select one Unix or mTLS adapter without fallback. The executable remote path independently pins runner-client and broker-server SPIFFE identities, hot-reloads trust and enrollment, optionally applies a public client CRL, binds certificate tenant/runner to lease authority before provider access, and passes a generated-certificate issue/cleanup command lifecycle. See [ADR 0097](docs/adr/0097-separate-worker-broker-mtls-transport.md) and [Current Architecture V52](docs/CURRENT_ARCHITECTURE_V52.html).

Protected v0.41.0 and worker chart 0.5.1 now close the final local container-track gate. The chart runs the exact worker image for same-UID private runtime preparation and uses updateable public enrollment/CRL mounts; the broker accepts only exact contained Kubernetes atomic links. Both exact digests are independently verified and pinned. The Docker Desktop evaluation profile passes no-remount trust updates and rollback closure without claiming production qualification. See [ADR 0101](docs/adr/0101-runtime-preparation-and-continuous-broker-trust-projection.md), [ADR 0102](docs/adr/0102-matching-runtime-release-and-atomic-public-trust-mount.md), and [Current Architecture V59](docs/CURRENT_ARCHITECTURE_V59.html).

The local broker contract now uses mutual kernel peer authentication in addition to socket permissions and lease authorization. Broker schema 4.0.0 pins the worker UID/GID and adds closed custody selection; the GitHub worker pins the broker UID/GID, and either side rejects a substituted process before HTTP authority is exchanged. Same-user values support local testing; production uses different non-root UIDs and one dedicated socket-access primary group. See [ADR 0047](docs/adr/0047-mutual-local-peer-identity.md).

Windows remains a planned runtime adapter, not a support claim. The complete project now cross-compiles for `windows/amd64` and `windows/arm64` in CI, and the peer verifier/listener contracts reserve a fail-closed named-pipe and service-SID extension path. See [Windows support plan](docs/WINDOWS_SUPPORT.md) and run `make test-platform-builds` locally.

Outputs are `report.json` and `report.html`, created atomically with mode `0600` inside a `0700` output directory. The HTML summary and CLI display PQC, classical, and standards posture separately. Existing report files are not replaced unless `--overwrite` is explicit. The scanner reads supported source files and public certificates from PEM `CERTIFICATE` blocks in `.pem`, `.crt`, and `.cer`; ambiguous `.der` input fails closed without being read. It skips `.git`, dependency trees, and build directories. It does not execute target code or make network calls.

When `--database` is used for a repository, `--owner-name`, a plain `--owner-email`, and `--platform` are required. Governed asset IDs are 1–128 letters, numbers, dots, underscores, or hyphens and cannot differ only by case inside one history database.

### Dependency and manifest inventory

Repository scans inspect these manifests without installing or resolving dependencies:

- Go: `go.mod`
- Node.js: `package.json`
- Python: `requirements*.txt` and `pyproject.toml`
- Java: `pom.xml` and `build.gradle[.kts]`
- .NET: `*.csproj`
- Rust: `Cargo.toml`

Recognized cryptographic libraries are added to the CBOM as `crypto-library-dependency` components with their declared ecosystem, version constraint, scope, and manifest path. Examples include Go `x/crypto`/CIRCL, npm `jose`/`node-forge`, Python `cryptography`/PyNaCl/PQCrypto, Bouncy Castle/Tink, NSec/Sodium, and RustCrypto/ring/rustls families.

A declaration does not create a readiness finding and does not prove an algorithm is used. Source/TLS/certificate evidence continues to drive posture decisions. `package.json` now rejects duplicate/case-confusing keys, overlapping recognized scopes, unsafe requested-version references and malformed fields with failed coverage, not partial CBOM records (ADR 0226). Bounded package-lock v2/v3 records separately inventory recorded versions; requested/recorded reconciliation, installed-state attestation, dependency graphs and vulnerability intelligence are not included.

Coverage separates source files analyzed, dependency manifests analyzed, public certificates analyzed, intentionally ignored documentation/build metadata, unsupported files, unparsed certificate candidates, and failures. Collector counts can overlap—for example, a PEM can be checked for both a private-key marker and a public certificate—so they must not be summed. The legacy JSON `files_skipped` total remains for compatibility, but decision-making should use the explicit collector fields.

Public certificate findings include public-key algorithm and size/curve, signature algorithm, subject, issuer, and validity dates. Only PEM blocks named `CERTIFICATE` are handed to the X.509 parser. Private-key PEM blocks are ignored by the certificate scanner, and repository key findings remain marker-only: key bodies, fingerprints, and private parameters are never included in reports.

### Scan an explicitly authorized TLS endpoint

```bash
./bin/pqcscan tls \
  --endpoint example.com:443 \
  --allow-host example.com \
  --server-name example.com \
  --timeout 5s \
  --owner-name "Alex Morgan" \
  --owner-email "alex.morgan@example.com" \
  --owner-team "Platform Security" \
  --platform "Google Cloud" \
  --output pqcscan-output/example-tls
```

TLS probing never runs as part of `pqcscan scan`. The endpoint must include a port and its normalized host must exactly match a repeated `--allow-host` value. Resolution is pinned before dialing, all returned addresses are validated, non-public/reserved ranges are rejected, TLS 1.2 is the minimum, certificate verification remains enabled, and the timeout cannot exceed 30 seconds. See `docs/TLS_NETWORK_SECURITY.md`.

TLS assets require a named person and valid email plus a platform. `last_scanned` is generated automatically when collection completes; callers cannot override it. Reports separate negotiated key establishment from certificate-chain authentication. Hybrid ML-KEM negotiation with a classical certificate chain resolves YELLOW as a transitional posture.

ADR 0100 established exact released application execution. ADR 0101 builds the runtime/trust commands, and ADR 0102 plus v0.41.0/chart 0.5.1 locally qualify the matching same-image initializer and exact Kubernetes atomic public-trust path. Managed custody/egress and production platform qualification remain separate tracks; the bounded dashboard read/query API is complete and frontend stack/session decisions are now the immediate product slice.

## Suppression authority

New scans do **not** treat `.pqcscan-suppressions.json` inside a scanned repository as an approved exception. The target can edit that file; its owner, justification and expiry fields do not authenticate an organization decision. The default CLI, selected local-policy scan and hosted worker ignore it, including malformed copies. Findings remain active, so a formerly suppressed result may now be RED. Do not rely on old files to reduce posture or action counts.

Historical reports may still show `suppressed` and `suppression_id`; they are retained as history, not automatically re-approved. New hosted result submissions reject all suppression claims until an authenticated, immutable, job-bound exception workflow and receiver recheck are built and independently reviewed. A test-file or debug label is source context only and never an exception. See [ADR 0273](docs/adr/0273-close-target-owned-suppression-authority.md).

## Safety and limitations

- Private-key files are inspected only until a PEM header marker is found. Findings contain the path, line, normalized marker type, and a constant message; encoded bodies are not retained or rendered.
- Opaque `.p12`, `.pfx`, `.pkcs12`, `.jks`, and `.keystore` files are reported as **Detected — content deliberately not inspected**. They produce a marker-only GRAY finding based on file type; PQCScan does not open, decrypt, parse, hash, or retain their container bytes.
- Pattern and lexical fallback detection is intentionally conservative and can produce false positives/negatives. Findings expose detector provenance and confidence so native semantic evidence can be distinguished from fallback observations.
- Python source is parsed by `python-tree-sitter-v1`; syntax-tree comment nodes and standalone string-expression docstrings are removed before rule evaluation.
- Common Python `rsa`, `ec`, `padding`, and `x25519` import aliases are canonicalized for rule matching while displayed evidence remains unchanged. Node-derived multiline call and argument facts are attached to the call's starting line.
- Every candidate file is canonically resolved before opening. Symlinks resolving outside the authorized repository root become structured scan failures and prevent GREEN.
- Candidate files are limited to 2 MiB and the aggregate target to 50 MiB. NUL-containing binary inputs fail closed. Limits are intentionally compile-time constants for the MVP.
- Owner email is report metadata and should be treated as personal data. A future notification service requires authenticated authorization, verified identities, opt-in policy, audit logging, and rate limiting.
- Every JSON report is validated against the embedded schema before being written. A test guarantees the embedded schema matches `docs/schema/report.schema.json`.
- Go source uses `go/parser`/AST to suppress comments, normalize import aliases, and emit full call facts with arguments. Parse failures fall back to MEDIUM-confidence patterns.
- Java, JavaScript/JSX, TypeScript/TSX, C/C++, and C# use native Tree-sitter grammars when cgo is enabled. Only recognized crypto-relevant calls become HIGH-confidence semantic facts; comments, descriptive strings, imports, declarations, and unrelated calls do not create findings. Java typed receivers and static imports, Node `crypto`/JWT imports, C# type/using/local aliases, and a bounded set of validated C `const char*` cipher/group lists are canonicalized. Non-algorithm strings inside native facts are replaced with `<redacted>`. Invalid syntax, parser budgets, or non-cgo builds fall back to the MEDIUM-confidence lexical adapter.
- C/C++ native detection covers reviewed OpenSSL EVP, SSL/TLS, RSA, EC/ECDSA/ECDH, AES, OQS, and named PQC call families. C# native detection covers reviewed `System.Security.Cryptography` RSA, ECDSA/ECDH, and AES-GCM types plus named PQC APIs. It is local semantic extraction, not whole-program data flow: function pointers, reflection, arbitrary wrappers, complex reassignment, and dynamically constructed algorithm names can remain unknown.
- Rust line/block comments and shell, Ruby, YAML, TOML, INI, properties, and OpenSSL-style configuration comments are removed before rule matching. Quoted `#` characters and active configuration directives remain searchable.
- Findings prefer semantic-call evidence and retain a backward-compatible primary `location`. When multiple lines support the same cryptographic use, ordered `locations` are included in JSON and rendered together in HTML. Calls on different lines remain separate; multiple same-rule calls beginning on one line share the MVP's line-level identity.
- Suppressions are deterministic policy inputs, not deletion rules. They exclude matched findings from readiness and active summary counts but preserve the full observation and governance record.
- AES-GCM is acceptable at the algorithm/construction level in the initial classical profile and GREEN in the quantum-readiness dimension, but key size, nonce uniqueness, tag handling, implementation, and organizational policy still require validation. This is not proof that a particular use is safe.
- Coverage reports discovered, scanned, skipped, unsupported, and failed files. Incomplete coverage prevents GREEN but does not mask known RED/YELLOW risk.
- The certificate package buffers only public PEM `CERTIFICATE` blocks. Private-key PEM bodies are discarded without decoding or accumulation. Automatic DER input is rejected as ambiguous. The TLS package runs only through the explicit `pqcscan tls` command and enforces allowlist, address, timeout, SNI, and certificate-verification controls.
- The embedded CryptoDB is versioned and reviewable. AI is not in the compliance decision path.

## Project map

`cmd/pqcscan-web` is the evaluation-only authenticated local web composition. It serves the bounded built React snapshot and existing BFF over loopback TLS 1.3, using real OIDC/PKCE, PostgreSQL session metadata, fixed operator governance and one exact control-plane reader. See [Local authenticated dashboard](docs/LOCAL_WEB_DASHBOARD.md).

The authenticated administration shell and status views are built; broader identity-provider mutation remains planned. ADRs 0113/0164 and [Administration Architecture](docs/ADMINISTRATION_ARCHITECTURE.md) define managed-local-only installation bootstrap, optional later OIDC/SAML/LDAP/Active Directory providers with no fallback, platform-versus-organization authority, secret-reference-only configuration, domain-specific idempotent mutations, MFA/recovery boundaries and the complete `PQC-043C`/`PQC-046`/`PQC-047C` task order.

ADRs 0114/0115 implement the local evaluation identity path. `pqcscan-db provision-local-admin` creates distinct administrator mappings and a private short-lived activation file; migration 029 stores only activation digests or algorithm-labelled salted Argon2id verifiers under forced RLS. Web configuration 1.1 explicitly selects OIDC or local evaluation without fallback; local users activate at `/auth/local/activate` and sign in at `/auth/login` through the existing opaque-session boundary. See [Local Identity Operations](docs/LOCAL_IDENTITY_OPERATIONS.md).

Version 0.29.0 introduced PostgreSQL-coordinated tenant/integration webhook admission and the provider-neutral bounded secret contract. The current post-0.38.0 edge adds migration 023 and authenticated organization-admin activation/emergency revocation with expected-version compare-and-append, immutable secret-free audit/status, historical rollback denial, and request-time reference authority shared by every API replica. GitHub route schema 3.0.0 contains mapping only and rejects static `secret_references`. The concrete `vault_kv_v2_cert` resolver provides certificate-authenticated exact-version external custody without a configured Vault token or development fallback. Live Vault/GitHub qualification remains planned.

`cmd/pqcscan` is the CLI; `cmd/pqcscan-api` is the authenticated HTTP service; `cmd/pqcscan-db` applies migrations and provisions organizations; `cmd/pqcscan-worker` is the supervised evaluation worker; `cmd/pqcscan-credential-broker` and `cmd/pqcscan-collector-broker` isolate GitHub installation-token issuance; `internal/appsigning` owns closed App-custody selection; `internal/keyprovider/awskmsapp` implements imported-key AWS KMS RS256 custody; `cmd/pqcscan-enrollment-projector` continuously projects operator-governed public workload certificates into the API's exact enrollment registry; `internal/cryptoagility` owns the enforced inventory, replacement/migration contracts, and production cryptographic-import gate; `internal/webaccess` owns browser identity/session/custody/gateway contracts; `internal/identityprovider/oidc`, `internal/authintent/memory`, `internal/sessioncustody/memory`, and `internal/webbff` implement the first explicitly evaluation-only OIDC/BFF path; `web/` contains the exact-version React/Vite dashboard workspace, generated API client, design tokens, accessible primitives, presentation mappings, fixtures and Storybook; `internal/secretprovider/vaultkvv2` provides certificate-authenticated exact-version webhook custody; `internal/transporttls` owns strict TLS 1.3 profiles plus provider-neutral atomic certificate/trust lifecycle managers; `internal/enrollment` owns strict public-certificate enrollment projection without private-key access; `internal/providerauth` owns the provider-neutral credential contract; `internal/credentialbroker` owns GitHub App JWT/token issuance and strict handlers; `internal/controlplane` owns authentication, authorization, and DTOs; `internal/engine` orchestrates native collection and deterministic decisions; `internal/discovery` owns authenticated observations and lifecycle evaluation; `internal/evidence` validates external imports; `internal/execution` contains jobs and signed-result contracts; `internal/storage/postgres` provides hosted persistence; and `internal/storage/sqlite` provides optional local history.

The enterprise direction deliberately preserves the original scanner-first design. Open [Current Architecture V153](docs/CURRENT_ARCHITECTURE_V153.html) for the built/local four-family source evidence and fixed [RESTIC-SCANNER-1 milestone](docs/RESTIC_SCANNER_MILESTONE.md) (final review/CI pending; production authority deferred), [Production Identity and Privileged Access](docs/PRODUCTION_IDENTITY_AND_PRIVILEGED_ACCESS.md) for separate user/admin profiles, managed-local users, later provider enablement, IdP-owned assurance, bootstrap and break glass, [Administration Architecture](docs/ADMINISTRATION_ARCHITECTURE.md) for the authority/configuration matrix, [Administration Task Catalog](docs/ADMIN_UX_TASK_CATALOG.md) for stable human and future-agent operations, [Local Identity Operations](docs/LOCAL_IDENTITY_OPERATIONS.md) for the evaluation identity boundary, [Detailed Frontend Architecture](docs/PQCSCAN_FRONTEND_ARCHITECTURE.html), or [Tabbed Production Architecture](docs/PQCSCAN_PRODUCTION_ARCHITECTURE_CURRENT.html) for the full views. V3 through V152 remain historical snapshots. Governance starts with the [Project Charter](docs/PROJECT_CHARTER.md), [Current Status](docs/STATUS.md), [Local authenticated dashboard](docs/LOCAL_WEB_DASHBOARD.md), [Cryptographic agility](docs/CRYPTO_AGILITY.md), and [Traceability](docs/TRACEABILITY.md).

## Broad scanner campaign

`make scanner-campaign-report` scans eight pinned public production-source selections
across all current languages, in native and fallback modes, and prints fresh local
HTML/JSON overview locations. No network, target execution, database or Docker is
required. See [results, limitations and concrete gaps](docs/SCANNER_CAMPAIGN.md).
Finding counts/location probes are not full accuracy; partial source selections
cannot establish whole-repository GREEN. Existing reports are preserved.

For the separate version-varied public negative holdout, run
`make test-scanner-markupsafe-holdout` or
`make scanner-markupsafe-holdout-report`. This scans exact, offline MarkupSafe
2.1.5 and 3.0.4 tracked trees without building or executing them; the report
target writes unique ignored local JSON/HTML files. The source-first catalog,
desired-empty direct-crypto oracle and observed native/non-cgo checkpoints
remain separate. Zero findings with unsupported files or fallback failures is
GRAY, not proof of full coverage or an approved false-positive rate. A
non-author reviewer and representative positive applications are still needed;
see [holdout provenance](testdata/public_holdouts/markupsafe/PROVENANCE.md) and
the [review packet](docs/SCANNER_ORACLE_REVIEW_PACKET.md).

`make test-scanner-quality` also exercises the pinned [restic v0.19.0 public
application source selection](testdata/public_repositories/restic-v0.19.0-source/PROVENANCE.md)
in native and non-cgo modes. Its 544 licensed text files are offline test
data; neither the application nor its backup fixtures are built or run. The
test checks exact source identity, selected reviewed anchors, current
observations, coverage and JSON/HTML safety. The 36 current findings are a
regression baseline, **not** complete crypto inventory: scrypt, Poly1305,
SHA-256 and OpenPGP gaps, test/debug purpose and partial upstream scope remain
visible. Original reviewer worksheets and reports stay local outside Git.

To inspect skipped/ignored names during an authorized local repository scan,
explicitly opt in:

```bash
./bin/pqcscan scan --coverage-paths --output pqcscan-output/restic-coverage-demo \
  testdata/public_repositories/restic-v0.19.0-source/repo
```

This writes a separate mode-`0600` `coverage-paths.json` beside the normal
reports and links it from local HTML. It distinguishes deferred manifest and
certificate candidates from intentional ignores. At most 256 conservative
root-relative names are shown; unsafe or extra names increase `withheld`
without disappearing from aggregate counts. The option can disclose local
repository structure: keep the companion private, do not upload it as a
signed result, and use a new output directory unless deliberately overwriting
all local artifacts. The normal report JSON, history, hosted workers and
posture decisions are unchanged. See [ADR 0260](docs/adr/0260-opt-in-local-coverage-path-detail.md)
and the [standalone schema](docs/schema/coverage-paths.schema.json).

To distinguish a narrow Go test-file fact from unproven build/runtime context
in a local scan, opt in to the separate source-role preview:

```bash
./bin/pqcscan scan --source-roles --output pqcscan-output/restic-roles-demo \
  testdata/public_repositories/restic-v0.19.0-source/repo
```

The private `source-roles.json` companion and local HTML label exact Go AST
findings in `*_test.go` as `GO_TEST_SOURCE`; all other roles are `UNRESOLVED`.
The companion holds at most 512 safe file/line entries, with counts and a
`withheld` total. It may disclose repository structure. It is **not** signed,
not sent to hosted services, and not a production build or purpose verdict.
It never suppresses findings or changes RED/YELLOW/GREEN/GRAY. For pinned
restic, all 36 findings and seven classical-RED calls remain, while the three
reviewed test-only MD5 calls are labeled for human review. Use a new output
directory or explicitly `--overwrite`; a normal scan will not silently retain
an old sidecar. See [ADR 0261](docs/adr/0261-opt-in-local-go-source-role-preview.md)
and the [standalone schema](docs/schema/source-roles.schema.json).

The next, receiver-first [report 1.7 schema](docs/schema/report.schema.json)
defines how only finding IDs and unverified source/build/purpose context
could eventually enter a signed result. It is **not emitted by `pqcscan`
or accepted by current hosted jobs/results**. The local `--source-roles`
companion above remains separate and cannot be uploaded as report 1.7.
No test-file label reduces the seven classical-RED calls or proves a
deployed build. See [ADR 0263](docs/adr/0263-receiver-first-finding-source-context.md)
for the independent-review and compatibility gates before activation.
