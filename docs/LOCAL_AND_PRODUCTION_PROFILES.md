# Local and production profiles

PQCScan keeps one set of versioned jobs, lease authority, scanner behavior, normalized findings, policy decisions, result envelopes, and PostgreSQL transactions across all deployment profiles. Local testing is a permanent supported profile. It is not a second implementation with relaxed authorization semantics.

## What remains identical

- Strict scan-job, repository-credential, report, and hybrid result schemas.
- Governed organization, asset, repository, commit, runner, job, lease, and attempt binding.
- The deterministic PQC, classical-security, standards, evidence, and readiness rules.
- The worker acquisition, private workspace, quotas, cleanup, signing, outbox, heartbeat, cancellation, and upload flow.
- Lease-capability validation, SHA3-384 digest-only persistence, bounded redemption, tenant isolation, and audit decisions.
- The administrator-governed expected-evidence lifecycle and narrow one-organization discovery-controller reconciliation contract.
- Exact-retry and replay/idempotency behavior.
- Browser identity remains server-side: one-time state/login binding, nonce, PKCE S256, governed principal resolution, opaque session/CSRF correlation and no provider-token browser/database persistence.

## Fast local profile — no production services

Run:

```bash
make test-local
```

This uses in-process and loopback mock control-plane/provider servers plus private temporary Unix sockets and files. It exercises the credential contract, active-lease authority propagation, broker authorization, GitHub request narrowing, immutable object acquisition, worker lifecycle, and secret-redaction behavior. It requires Go, but no GitHub account, internet access, cloud account, OIDC provider, KMS/HSM, or production database.

Local Git scanning remains available for repositories already on the machine and does not need a provider credential. The job still identifies a governed repository and immutable commit; operator configuration maps that identity to the local repository.

The frontend foundation remains cloud-free and synthetic:

```bash
make test-frontend
```

This installs the exact Node 24/npm lockfile, checks OpenAPI generation drift, TypeScript, unit/component/contract behavior and browser-authority boundaries, builds the dashboard and Storybook, and audits production dependencies. It uses no IdP, live BFF, customer record, remote asset or hosted deployment. A successful frontend build is not authenticated-browser or production qualification.

`PQC-045B` additionally qualifies the exact evaluation read composition against Docker PostgreSQL: browser-shaped session, BFF role/query allowlist, server-only organization-bound static credential, authenticated control-plane API and forced-RLS summary/detail reads. That credential and adapter are evaluation-only. Production must replace them with approved delegated service identity without changing the browser repository or control-plane authority.

`PQC-047A` uses the same local composition to qualify asset-detail 1.1.0 reviewed enterprise context and bounded latest-evidence algorithm inventory. The database test reads a real immutable attribute set and normalized import/native evidence through forced RLS, verifies owner authority, context minimization and algorithm source/count conservation, then exercises the same object through the BFF. This does not qualify production identity, directory verification, imported-evidence equivalence or browser deployment.

`PQC-047A1` advances detail to 1.2.0 and adds `make test-real-scan-dashboard`. The target scans the repository fixture with the production engine, retains strict typed parameters after raw-fact removal, hybrid-signs and accepts the exact result, reads it through PostgreSQL/API/BFF, and gives that exact sanitized response to the React component test. It proves the displayed RSA sizes and strengths are scan-derived. It is automated local qualification, not an interactive production-like listener; ordinary Vite development remains clearly synthetic.

With the disposable PostgreSQL test DSNs already exported, an operator can substitute an authorized local repository without changing the code or response boundary:

```bash
PQC_REAL_SCAN_REPOSITORY=/absolute/path/to/repository make test-real-scan-dashboard
```

The path must be clean, absolute, canonical and a non-symlink directory. The dashboard response and logs never contain that path or raw semantic facts. The default fixture retains exact 2048/3072 assertions; a custom repository qualifies its own sanitized native result and React rendering without assuming which parameters will be present.

## Local integration profile — real PostgreSQL in Docker

Use only the localhost Docker PostgreSQL profile described in `POSTGRES_DEVELOPMENT.md`:

```bash
docker compose config --quiet
docker compose up -d postgres
make postgres-migrate
make postgres-test
```

The test DSNs must point to the disposable local database. These tests perform real writes and concurrency operations. They verify forced row-level security, active-lease and cancellation checks, digest-only acquisition-capability storage, bounded authorization, audit constraints, authenticated HTTP lifecycles, safe web-session/CSRF metadata and the exact evaluation BFF login/session/logout composition. They must never be pointed at production.

## Production profile — replace adapters, not policy

Production replaces development edges as follows:

| Development/local adapter | Production adapter |
|---|---|
| Private static bearer files | Production-managed local human identity initially; optional later OIDC/SAML/LDAP/AD per plane; implemented TLS 1.3 mTLS for workloads with approved PKI/SPIFFE lifecycle |
| Evaluation OIDC client secret, in-memory login intent and token custody | Current-admin governed provider candidate/test/atomic enablement plus approved client authentication, durable protected intent/token custody, HA/recovery and immutable audit correlation |
| Synthetic React overview and standalone Vite/Storybook outputs | Matched signed `pqcscan-web` Go-BFF/static-asset artifact with approved identity, strict headers/cache policy, compatibility gate and independently qualified deployment profile |
| Loopback HTTP and mutually UID/GID-authenticated Unix socket | Same-host dedicated-UID Unix peer credentials, or authenticated encrypted service transport with workload identity and network policy across hosts |
| Development file signing | Approved purpose-specific KMS/HSM/Vault/platform custody; GitHub App AWS mode uses sign-only imported KMS at runtime plus separately approved import/escrow |
| Stdout/test audit | Durable append-only centralized audit with alerting and retention |
| Mock GitHub provider | Governed GitHub/GHES integration with restricted egress and revocation telemetry |
| Local Docker PostgreSQL | TLS-verified, backed-up, monitored, highly available PostgreSQL |
| Evaluation container | Fail-closed Kubernetes sandbox baseline plus the implemented keyless signed multi-architecture worker image profile and site-qualified signature-admission/runtime/storage/resource/egress overlays |

Production configuration must not silently fall back to a development adapter. Development modes are explicitly named, loopback-only where applicable, permission checked, and documented as unsuitable for remote production scanning.

## Release gate

Every production-hardening change must pass the fast local profile. Changes to migrations, row-level security, leasing, broker authorization, cancellation, or result acceptance must also pass the local PostgreSQL integration profile. Provider-specific live tests are additive; they do not replace deterministic local tests.

Workload-identity changes also pass `make test-workload-identity`, which generates an ephemeral CA and performs a real mutual TLS 1.3 handshake without production services. See `WORKLOAD_IDENTITY_OPERATIONS.md`.
