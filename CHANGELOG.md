# Changelog

## Unreleased

- Added `PQC-047B` and ADR 0112: three new exact BFF operations for bounded immutable history, server-authored same-asset comparison, and current direct one-hop relationships; separate history and relationship role capabilities; strict query/path/response closure; generated OpenAPI methods; runtime chronology/order/provenance/equivalence validation; deterministic fixtures; accessible paginated React views; a ten-test pinned Chromium suite; and a real forced-RLS PostgreSQL/API/session/BFF lifecycle. No migration, report schema, posture rule, graph traversal, raw relationship attribute, browser bearer authority, scan trigger, or new product cryptographic primitive is introduced.
- Added `PQC-047A2` and ADR 0111: evaluation-only `pqcscan-web` with strict non-secret configuration, fixed secret environment boundaries, exact-host TLS 1.3, OIDC code/PKCE/JWKS, static operator governance, PostgreSQL session metadata, bounded memory token custody, exact control-plane reader, secure in-memory Vite bundle and separated static/BFF routing. Full local and opt-in headless-browser lifecycles prove real login, signed ID-token/nonce verification, Secure cookies, PostgreSQL-backed portfolio/detail, CSRF logout, revocation and real React execution. Added algorithm-labelled browser transport. Closed a discovered session gap by requiring live exact custody on every authenticated request. No production identity/custody/proxy/packaging claim is made.
- Added `PQC-049A` and ADR 0110: exact test-only Playwright 1.60.0, axe 4.12.1 and directly pinned Playwright Core 1.60.0; a separate immutable-digest Playwright Noble CI job; a read-only, no-network local Docker runner; production-default same-origin authenticated DTO interception plus visibly separate fixture mode; nine Chromium request-authority/storage/keyboard/axe/responsive/session/error/XSS/detail tests; and five reviewed zero-diff Linux screenshot baselines. The harness found and fixed a serious prohibited-ARIA label on algorithm posture counts. No product runtime dependency, schema, posture, provenance, tenant, credential or cryptographic boundary changed; supported browsers, manual WCAG, real cookie/CSP/OIDC/BFF, multi-tab, performance and production qualification remain open.
- Completed `PQC-045C` without changing posture, provenance, tenant or scan authority: explicit dark/light/high-contrast theme cycling, token-driven navigation, clearer organization/session hierarchy, compact responsive navigation, consistent metric/card/table density, keyboard-scrollable wide evidence tables, bounded typed-parameter rows and text-plus-symbol status presentation. Storybook now retains seven deterministic theme/detail/error states; five reviewed synthetic Chrome reference images with fixed viewports and SHA-256 digests document desktop, compact and algorithm-detail rendering. Exact Playwright pixel comparison, WCAG 2.2 AA, supported-browser, authenticated live-session and security qualification remain `PQC-049A`.
- Added `PQC-047A1` and ADR 0109: optional strict typed cryptographic parameters within backward-compatible report schema 1.4.0; deterministic key-size/estimated-strength/curve/mode/padding/digest/protocol/group/signature/parameter-set/PBKDF2/tag/operation extraction; metadata-only raw-fact removal with typed retention; asset-detail 1.2.0 maximum-64 aggregation and runtime validation; and `make test-real-scan-dashboard`, which proves a production-engine RSA scan reaches hybrid acceptance, PostgreSQL, authenticated API/BFF and exact React rendering with 2048/3072 and 112/128-bit values. The ordinary Vite UI remains explicitly synthetic; interactive live web composition stays planned.
- Added `PQC-047A` and ADR 0108: asset-detail schema 1.1.0 now exposes maximum-100 deterministic latest-evidence algorithm summaries with observed-finding/CBOM-declaration basis, category/use, active/suppressed detections and conserved server status counts, plus seven reviewed currently valid enterprise fields with version/provenance/confidence/validity. Owner authority explicitly remains not directory-verified. Strict server/browser bounds exclude arbitrary attributes, provenance source IDs, paths, snippets, semantic facts, raw findings/CBOM, remediation and private evidence. Docker PostgreSQL and 19 frontend tests pass; styling remains `PQC-045C`.
- Added `PQC-045B` and ADR 0107: exact three-operation session/role/query-bound BFF dashboard read allowlist, organization-bound evaluation upstream credential with no production fallback, bounded no-redirect JSON bridge, real authenticated control-plane/forced-RLS PostgreSQL lifecycle, OpenAPI asset detail, fixture/live frontend repositories with same-origin production default, strict runtime DTO validation, explicit loading/empty/unavailable/expired/no-evidence states, bounded pagination and owner/three-posture/provenance/coverage asset detail. User-reported visual issues are retained separately as `PQC-045C`; production delegated identity, assigned-owner scope, complete browser qualification and matched packaging remain open.
- Added `PQC-045A` and ADR 0106: exact-version React 19.2/TypeScript 6/Vite 8.1 npm workspace under Node 24 build-only governance, checked-in OpenAPI 3.1 and immutable same-origin generated client, semantic light/dark/high-contrast tokens, React Aria primitives, fail-closed status/provenance presentation, deterministic native/import/no-evidence fixtures, responsive synthetic overview, Storybook/a11y configuration and CI generation/type/test/boundary/build/audit gates. The OpenAPI generator's supported TypeScript 5.9 peer is isolated without weakening the TypeScript 6 application. No live customer data, production identity, browser qualification or deployable web artifact is claimed.
- Added `PQC-043B2` and ADR 0105: exact-endpoint evaluation OIDC discovery/JWKS authorization-code plus PKCE-S256, explicit asymmetric ID-token algorithms, bounded no-redirect transport, one-time browser-bound login intent, bounded exact-authority evaluation token custody, fixed Go BFF login/callback/session/logout routes, hardened `__Host-` cookies/security headers/CSRF, current governance revalidation, and forced-RLS session schema 1.1.0 with non-bearer CSRF digest only. Production mode rejects evaluation identity/intent/custody adapters without fallback; loopback TLS and disposable PostgreSQL lifecycles pass, while production identity/custody/proxy/packaging/frontend remain unqualified.
- Corrected the frontend architecture runtime/delivery card to use the planned-gray legend treatment rather than a decorative red border that could be mistaken for RED cryptographic posture.
- Added `PQC-043B1` durable safe web-session metadata: forced-RLS migrations 026/027, exact high-entropy digest locator, secret-free schema, request-digest idempotency, tenant-bound create/load, serializable key-and-custody rotation, revocation, audit and organization cleanup. Disposable PostgreSQL lifecycle passes; no cookie, authorization code, access/refresh/ID token, SAML response, BFF listener, IdP or custody provider is added.
- Built the `PQC-043A` provider-neutral web-access contract: bounded safe session metadata/store and token-custody authority, redacted bearer/callback/authorization values, exact production/evaluation identity and custody selection without fallback, external identity separated from governed tenant/roles, strict gateway host/route/proxy/header/TLS modes, a deterministic six-role scope matrix, and domain-separated opaque session/OAuth-state/OIDC-nonce/CSRF correlation. Registered browser correlation, OIDC code/PKCE and session-token-custody crypto-agility profiles. Cloud-free adversarial and race tests pass; no BFF listener, database migration, provider adapter, token store or frontend is added.
- Accepted ADR 0104 and added a detailed self-contained frontend architecture: static React 19.2/TypeScript 6.0/Vite 8.1, Node 24 LTS build-only, Go BFF with server-only token custody and PostgreSQL-first session metadata, OIDC-native/SAML-brokered identity, gateway-neutral route classes, OpenAPI-generated client, React Aria/PQCScan-owned design system, compile-time modules, safe branding/localization, no offline evidence cache, WCAG 2.2 AA, privacy-safe telemetry and one matched signed artifact across SaaS/on-premises/air-gapped profiles. This is a decision/documentation slice; no frontend, BFF, session, identity or custody implementation is claimed.
- Completed the bounded `PQC-044` read/query foundation: inventory schema 1.1.0 exposes minimized latest posture/provenance and closed type/platform/owner-team/source/status filters; cursors bind resource, snapshot, filters, asset and evidence; findings, CBOM, history, one-hop relationships and audit can continue beyond the 100-record response cap; exact history comparison is no longer limited to the first page; and server-computed portfolio counts include explicit no-evidence buckets. No new cryptography, migration, browser authority, raw evidence, recursive traversal or freshness guess was introduced.
- Added bounded one-hop asset relationship and minimized organization audit projections. Relationship attributes, recursive traversal, raw audit details and actor identifiers remain excluded.
- Added bounded immutable evidence history and same-asset posture comparison. Native/import chronology remains visible, cross-source comparisons are explicitly non-equivalent, and no raw report or finding body enters the comparison response.
- Added a bounded dashboard artifacts projection for the latest validated evidence: maximum 100 sanitized findings and CBOM components, explicit totals/truncation and no evidence snippets, paths, semantic facts, remediation text or report payload.
- Extended `PQC-044` with authenticated asset detail: separate server-authored PQC/classical/standards statuses, bounded coverage, owner contact and explicit latest native-versus-import provenance. Native hybrid-signed evidence and customer-attested partial imports pass non-equivalence transitions in PostgreSQL; no freshness classification or browser score is introduced.
- Added ADR 0103 and the first `PQC-044` vertical slice: `GET /v1/dashboard/assets` returns a versioned, minimized, tenant-scoped asset inventory with fixed ordering, bounded keyset cursor pagination and stale-snapshot closure. Owner email, posture, evidence, findings, CBOM, relationships, audit and mutations remain excluded. Added a non-authoritative dashboard reference review that retains useful presentation ideas while rejecting browser policy/scoring, local asset persistence and unbounded graphs.

- Reconciled the remaining current-state container references with protected v0.41.0, chart 0.5.1 and ADR 0102 while preserving v0.40.0 as historical evidence only. No implementation or qualification boundary changed.

- Published protected v0.41.0 from merged commit `2747788c…`, independently verified exact worker digest `cf2ae750…` and broker digest `1b7b4bba…`, confirmed Linux AMD64/ARM64 with SPDX 2.3 and BuildKit SLSA provenance, and pinned both in chart 0.5.1.
- Locally qualified the exact pair on Docker Desktop with same-image runtime init, node-generated identity, mTLS role/tenant denial, no-remount enrollment and Vault-signed CRL updates, lower-CRL rollback closure, broker restart/outage recovery, fresh worker enrollment without broker remount, zero provider calls, secret-safe output and complete cleanup. This is evaluation evidence, not production qualification; the immediate product edge moves to dashboard query APIs.

- Added ADR 0102 and prepared source 0.41.0 plus digest-empty worker chart 0.5.0 as the final container-track release candidate. The chart uses the worker image itself for same-UID `init-runtime`; broker public enrollment/CRL return to an updateable directory mount; the 0.41 enrollment loader accepts only exact contained Kubernetes atomic links with before/after stability checks, while the existing CRL loader and lifecycle retain atomic-link checks plus number/content rollback denial. Empty digest defaults prevent deployment before matching artifacts are verified.
- Confirmed `v0.41.0` is unused, the release environment still permits only `v*.*.*` tags, creation remains maintainer-restricted, and update/deletion/non-fast-forward remain denied without bypass. No tag, image, signature or live no-remount result is claimed by candidate preparation.

- Added ADR 0101 plus source-built `pqcscan-worker init-runtime` and `pqcscan-enrollment-projector project-broker-trust` commands. Runtime preparation creates only distinct same-owner `0700` leaves and refuses unsafe existing paths. Continuous public trust enforces exact tenant/runner scope, monotonic generation/CRL, UTC freshness, optional CA-signed CRL, SHA3-384 source/output state, bounded last-known-good and terminal authority withdrawal.
- Added strict broker trust plan/bundle schemas, examples, adversarial/restart/tamper tests, crypto-agility mappings and Architecture V57. Chart 0.4.1 remains pinned to v0.40.0 and is tested not to invoke the unreleased commands; matching release, Helm integration, durable state and live no-remount rotation remain next.

- Added ADR 0100 and a disposable exact-release execution harness. The pinned v0.40.0 worker and broker images now start as separate Docker Desktop Kubernetes workloads with node-generated identities; exact runner mTLS, tenant/role denial, one broker restart, total broker outage/recovery, worker restart/re-enrollment, controlled trust remount, zero provider calls, secret-safe logs and complete application/volume/request/Secret/runtime cleanup pass under evaluation-only controls.
- Advanced the worker chart to 0.4.1 after live execution exposed two packaging defects. Worker/broker JSON and mandatory public enrollment now use fixed-key regular `subPath` mounts accepted by the strict released loaders; optional CRL mounting is explicit. The harness preserves private workspace/outbox validation with an evaluation-only `0700` initializer. Stable trust subPaths require broker remount, so released runtime preparation and continuous validated public-trust projection remain next.

- Added ADR 0099 and worker chart 0.4.0 node-generated certificate packaging. A mutually exclusive Kubernetes-only cert-manager CSI mode requests exact ECDSA P-384 runner-client, broker-client and broker-server identities through three ServiceAccount-bound policies and distinct client/server issuers. Fresh leaf keys remain on-node; the chart creates no Issuer, Certificate, Kubernetes Secret, trust bundle or key body. Default Secrets Store behavior remains unchanged. Helm lint plus positive and adversarial renders pass; exact released-image execution remains next.

- Recorded the protected `v0.40.0` development release at commit `111210b3…`. Worker run `32884447446`, worker-broker run `32884447410`, and discovery run `32884447463` completed. Independent Cosign verified worker digest `8eb06113…` and broker digest `3d2461f6…` with exact workflow/tag/source/commit and broker-role claims plus offline transparency inclusion. Both contain Linux AMD64/ARM64, SPDX 2.3 SBOM and SLSA BuildKit provenance. Docker Desktop pair admission accepted both and denied unavailable substitutions plus an unrelated repository. Worker chart 0.3.1 now pins the exact pair; no application workload executed.

## 0.40.0 - 2026-08-25

- Added ADR 0098 and worker Helm chart 0.3.0 separate-workload packaging. Two role-pinned Deployments and token-free ServiceAccounts use three distinct CSI identity handoffs, a distinct public enrollment/CRL ConfigMap, ClusterIP-only broker Service, broker topology/PDB controls, encrypted worker outbox and default-deny selector/port-bound control-plane, broker and platform-DNS policy. Both digest defaults are mandatory and empty because admitted v0.39.0 predates executable remote mTLS; default rendering fails until a matching command-capable pair is supplied. Strict test-digest renders reject placeholder/mutable/role-swapped images, shared identity/config authority, broad networks, public-service forms and fixed OpenShift UIDs. This is local render qualification, not application execution.
- Added executable separate-workload worker credential-broker mTLS wiring under ADR 0097. Worker schema 2.0.0 and broker schema 5.0.0 select one closed Unix or mTLS adapter; legacy schemas remain Unix-only and cannot be mixed. The remote path hot-reloads complete certificate/trust/enrollment state, optionally consumes a public CRL, pins runner-client and broker-server SPIFFE identities independently, listens on an explicit IP/port, and has no bearer/plaintext/redirect/adapter fallback. A generated-certificate command lifecycle issues and revokes one token without audit leakage. At that slice, Kubernetes packaging and released-image execution remained open.
- Added ADR 0097 and the separate-workload worker credential-broker mTLS transport contract after rejecting same-Pod packaging as unable to preserve network/cloud-IAM separation. Added runner-only certificate authentication before body reads, exact certificate tenant/runner versus lease binding, cleanup pre-authentication, a strict bounded HTTPS worker client, no bearer/redirect/plaintext fallback, generic errors and adversarial/race tests. That initial contract slice added no command listener, deployment or provider authority.
- Recorded `v0.39.0` release evidence at commit `cc8cf6d`: worker, worker credential-broker and three discovery workflows published five AMD64/ARM64 digests with SBOM/provenance and keyless signatures. Independent Cosign verification passed all five; local fail-closed admission accepted the worker/broker pair and three discovery roles while denying five unavailable substitutions and unrelated repositories. No application workload execution is claimed.

## 0.39.0 - 2026-08-25

- Added the worker-side credential-broker OCI supply-chain contract under ADR 0096: a minimal non-root image, dedicated tag-only `worker-image-release` workflow, AMD64/ARM64 SBOM/provenance, keyless Cosign v3 `credential-broker` claim, exact verifier, separate worker-broker admission policy, pair-only live-harness input and wrong-repository/workflow/role/mutable-reference tests. Added Current Architecture V49. The image builds locally but no digest is published, signed, admitted, packaged or executed.
- Accepted explicit dual credential-recovery profiles in ADR 0095: secret-free expiry quarantine remains the only built/default behavior, encrypted recovery is a reserved unselectable future profile, and each future issuance binds one immutable server-governed profile with no blending or fallback. Documented the separate custody-store/reconciler seam, migration and crypto-agility requirements, pre-seal crash limitation, provider/deployment qualification matrix and Current Architecture V48. No runtime field, token/ciphertext store, encryption key, adapter, API, migration or provider access was added.
- Added collector credential parity for the secret-free revocation lifecycle: forced-RLS migration 025, AUTHORIZED before provider access, ISSUED fingerprint/expiry before delivery, four-record exact-run ceiling, cross-run repository quarantine, broker-owned fingerprint-preauthorized GitHub cleanup, CLEANUP_CONFIRMED/NOT_ISSUED audit, strict API contracts, and failure-closed observation gating. The exact KMS/GitHub collector gate retained the three-event lifecycle with no token canary and completed observation/dispatch. Added ADR 0094 and Current Architecture V47; the encrypted-custody decision remains.
- Added the planned organization frontend/dashboard workstream as `PQC-042`–`PQC-050`: stack/session ADR, authenticated query APIs, portfolio/asset/admin/provenance experiences, frontend security, accessibility/E2E/performance testing, and signed multi-profile packaging. Updated M4 roadmap, frontend trust boundaries, threat model and traceability without selecting a stack or claiming implementation.
- Reconciled the maintained TODO queue with canonical status: closed three completed workload-enrollment parent items, consolidated duplicate Vault/webhook work, removed the duplicated later-MVP implementation tree, retained only unique deferred product work, and added a governance regression check. No implementation or qualification boundary changed.
- Added shared broker custody selection and an imported-key AWS KMS GitHub App RS256 adapter with exact Region/ARN/GitHub fingerprint, EXTERNAL/non-expiring/single-Region signing metadata, DIGEST/algorithm binding, local provider-signature verification, closed errors, and no development-file fallback.
- Advanced Unix-socket broker configuration to schema 4.0.0 and collector-broker configuration to 2.0.0; production mTLS examples use AWS KMS and contain no App private-key or AWS credential field. Added an explicit KMS-only live gate.
- Added review-first retained `Origin: EXTERNAL` CloudFormation, separate importer/runtime roles, strong import wrapping, cfn-lint/Guard/tests, ADR 0090 and Current Architecture V40. GitHub-generated key import/escrow remains an external custodian boundary; no live import, KMS signing or GitHub qualification is claimed.
- Retained and reviewed an AWS service-validated CREATE change set planning exactly one imported-RSA KMS key with the approved distinct role parameters before execution.
- After explicit approval, executed that exact change set and verified one retained customer-managed RSA-2048 `SIGN_VERIFY` key in disabled `PendingImport` state, with EXTERNAL origin, single-Region metadata, exact separate broker/importer principals, and DIGEST/RS256-only broker signing authority. Read-only GitHub verification matched the App ID, client ID, owner and permissions; no private key, import, KMS signature or installation token was involved.
- Hardened imported-key authorization before custody work: custodian metadata and import permissions are separate, and the live no-replacement KMS policy now permits `ImportKeyMaterial` only with `KEY_MATERIAL_DOES_NOT_EXPIRE`. Updated Guard/Go coverage, ADR 0090 and Current Architecture V42; the key remains disabled in `PendingImport` with no material accessed.
- Completed the separate qualification import with protected escrow confirmation, enabled EXTERNAL/non-expiring RSA-2048 metadata, exact GitHub/KMS fingerprint pairing and sanitized CloudTrail correlation. The dedicated broker role passes KMS signing. Added an opt-in live GitHub gate that validates one exact private repository, contents/metadata read-only token authority, 204 revocation, bounded propagation and final 401 denial while retaining only request IDs. Added Current Architecture V43; governed collector acquisition and full operational qualification remain.
- Added immediate GitHub collector token revocation after exact ref I/O with bounded cancellation-independent cleanup, one safe retry, closed 204/401/403 outcomes, and FAILED coverage when cleanup cannot be confirmed. A disposable live gate passed PostgreSQL authority, control-plane and broker authorization, KMS/GitHub exact commit resolution, 204 revocation, durable normalized observation, COMPLETE coverage, post-completion credential denial and immutable scan-job dispatch. Added ADR 0091 and Current Architecture V44; scan-worker execution and crash-safe revocation recovery remain.
- Added immediate worker revocation for every distinct token issued during bounded GitHub commit/tree/blob acquisition, with a four-token refresh ceiling, cancellation-independent per-token cleanup, safe retry, and cleanup-failure priority. The full governed evaluation path scanned 140 files at commit `b638e83…`, produced YELLOW with 350 findings, removed source before hybrid signing, durably staged and atomically accepted the report, cleared the outbox, and denied credential replay. Added ADR 0092 and Current Architecture V45; secret-free uncertainty quarantine, the encrypted-custody decision and released production qualification remain.
- Added forced-RLS migration 024 and the secret-free worker credential lifecycle: AUTHORIZED before provider access, ISSUED fingerprint/expiry before delivery, a four-record exact-authority ceiling, cross-lease repository quarantine, expiry release, pre-revocation fingerprint authorization, broker-owned GitHub cleanup, and immutable CLEANUP_CONFIRMED/NOT_ISSUED audit. Ambiguous issuance remains quarantined and no token is stored. Registered the SHA3-384 correlation profile, added ADR 0093 and Current Architecture V46; collector parity, exact live requalification and the encrypted-custody decision remain.
- Added authenticated append-only webhook-secret activation and emergency revocation with schema 1.0.0 requests, tenant-unique replay identity, expected-version compare-and-append, bounded previous overlap, historical reference/version rollback denial, fixed reason codes, SHA3-384 request/event identities, and secret-free audit/status.
- Added forced-RLS migration 023 with INSERT/SELECT-only runtime grants and changed GitHub route configuration to schema 3.0.0 mapping only. Every API replica now derives active/previous references from PostgreSQL at request time; missing, expired, revoked, malformed, or unavailable authority fails closed without static/development fallback.
- Docker-PostgreSQL tests retain exact/changed replay, competing rotation, tenant isolation, immutability, audit canaries, cross-replica active/previous HMAC acceptance, and immediate post-revocation denial. Added ADR 0089 and Current Architecture V39; live Vault/GitHub and production user identity remain unqualified.
- Added a master production-qualification plan, reusable restricted evidence template, exact status/stop/requalification rules, and future live runbooks for Vault webhook custody, GitHub, Kubernetes/OpenShift, PostgreSQL HA, workload PKI/external CAs, OIDC/SAML, and air-gapped deployment. The runbooks prepare repeatable testing but do not claim live or production qualification.
- Added secret-safe collector lifecycle events and dependency-aware controller/collector readiness. Failed authenticated cycles close readiness under capped backoff; a fresh successful cycle restores it without changing scan, provider, tenant, or posture authority.
- Extended the real four-service local gate to stop and restart PostgreSQL beneath running processes, prove API liveness plus API/controller/collector unready state, retain supervision, and resume authenticated no-work cycles without application restart.
- Extended the live CSI lifecycle drill to inject collector-broker process loss and restart under normal-service topology, proving transport-failure observability and broker-path recovery without collateral controller/collector restart and without provider issuance.
- Corrected the live signer-recovery evidence boundary: unauthorized broker probes are rejected before signer access, so signer loss/restoration/rotation remains focused evaluation-adapter evidence until an authorized no-provider live probe is built.
- Hardened the public-certificate revocation drill for odd-length hexadecimal serial representations by normalizing them to complete octets before the Vault API call.
- Added local two-replica controller, collector, and broker rolling replacement with independent same-role certificates, atomic bounded enrollment drift, stale-identity closure, surviving-replica continuity, replacement recovery, and PostgreSQL outage recovery across both replicas.
- Replaced the sequential collector lease assertion with a simultaneous PostgreSQL race that requires exactly one immutable server-selected authority and one closed no-work result.
- Added ADR 0085 and Current Architecture V35; Kubernetes Deployment/PDB/node behavior, authorized live signer recovery, provider redemption, database failover, and production qualification remain open.
- Added an exact governed no-provider signer-recovery phase: altered authority is denied before signing, valid authority reaches a strict loopback denial server, signer loss stops before provider access, and restoration/rotation recover without broker restart or token issuance.
- Added strict test-only governance-fixture and denial-server helpers with private atomic authority output, exact RS256/repository/read-scope validation, adversarial tests, and secret-safe fixed output.
- Added ADR 0086 and Current Architecture V36. V36 introduces a required legend explaining green, yellow, and gray box borders; governance now requires this legend in future current-architecture snapshots.
- Added the versioned product cryptographic-use catalog with authority, profile/schema, algorithm state, replacement boundary, migration plan, downgrade behavior, and production source mappings.
- Added a Go import gate that fails when new production code imports standard cryptography, `x/crypto`, or CIRCL without a reviewed catalog mapping; unsafe catalog mutations and tenant-selected/fallback behavior fail closed.
- Added the crypto-agility contract, ADR 0087, backlog item `PQC-041`, and Current Architecture V37 while retaining fixed enrollment-fingerprint and provider-protocol algorithms as explicit migration debt rather than overstating replaceability.
- Added the concrete `vault_kv_v2_cert` webhook-secret resolver with exact opaque-reference mappings, certificate authentication, bounded memory-only token lifecycle, exact KV version/field checks, deleted/destroyed denial, fresh secret copies, and no development fallback.
- Added strict API adapter configuration, cloud-free concurrency/refresh/denial/adversarial tests, a secret-free deployment example, and ADR 0088. Authenticated activation/emergency revocation operations and live Vault qualification remain open.
- Added ADR 0084 and Current Architecture V33. PostgreSQL stop/start is locally qualified; failover, in-flight work, broker/signer recovery, HA, and production operations remain open.

- Credential broker GitHub App signing is now recovery-capable in the evaluation flow: development key files are reloaded on each signing call, JWT verification is rechecked against the freshest signer public key, and key unavailability is fail-closed with clean recovery after restoration or rotation.
- Added broker resilience checks to the local CSI lifecycle drill and `internal/credentialbroker` regression tests, including signer-loss rejection, signer restoration recovery, and key rotation recovery before authorizing the same exact collector request pattern.
- Added focused tests to prove rotated credentials cannot validate against stale public key material and that missing signer material fails closed.

- Added a provider-neutral, atomic public X.509 CRL lifecycle with bounded reload and last-known-good use. API and collector-broker ingress preserve normal chain verification, require a CRL signature from the verified issuer, reject listed leaf serials, and fail client-certificate handshakes closed for wrong-issuer, invalid, expired, unavailable, or stale revocation data.
- Extended the external-Vault CSI drill to retain the current collector certificate in process memory, revoke its exact public serial, refresh the API and broker CRLs atomically, deny both fresh TLS paths, and prove the separately enrolled controller continues without exporting a workload key or creating a Kubernetes Secret.
- Added ADR 0083 and Current Architecture V32. Dependency recovery, authenticated revocation publication/telemetry, released-image rollout, HA, and production custody remain open.

- Extended the live CSI lifecycle to the broker's separate client-only and server-only certificates. An in-Pod collector probe proves collector-to-broker and broker-to-API mTLS before and after fresh-key rotation and old-enrollment removal.
- Kept the exact closed `not_authorized` outcome, issued no provider credential, exported no workload private key, and created no Kubernetes Secret.
- Added ADR 0082 and Current Architecture V31. Application revocation, dependency recovery, released-image rollout, HA, and production custody remain open.

- Joined the real discovery controller and repository collector to live cert-manager CSI identities in the disposable external-Vault drill. Both workloads remain running across fresh-key renewal, explicit old/new public enrollment overlap, old-fingerprint removal, and forced fresh TLS connections.
- Kept workload private keys inside their Pods, created no Kubernetes Secret, checked service logs for key/token canaries, and added portability and governance contract tests.
- Added ADR 0081 and Current Architecture V30. Broker dual-purpose rotation, application revocation consumption, signer/database recovery, released-image rollout, HA, and production custody remain open.

- Added a disposable long-running authenticated service-traffic gate for the real API, controller, repository collector, and collector broker. Repeated mTLS no-work cycles, exact collector-versus-controller broker role handling, PostgreSQL readiness, secret-safe output, and bounded shutdown pass locally.
- Added ADR 0080 and Current Architecture V29. The gate uses evaluation PKI and credentials and does not claim joint CSI renewal, application revocation consumption, provider redemption, HA, or production custody.
- Added a separate long-running workload-enrollment projector. An operator-governed strict plan names exact SPIFFE identities and one bounded public-certificate overlap; certificate content cannot select tenant or role. The projector reads no private keys and atomically publishes the existing control-plane registry schema.
- Docker Desktop locally qualified repeated enrollment projection from the three CSI-issued client identities, deterministic SHA-384 public fingerprints, exact role matching, controller-as-collector denial, and zero Kubernetes Secrets. Added ADR 0079 and Current Architecture V28.
- Added secret-safe `identity-check` commands to the controller, collector, and collector-broker; exact client/server SPIFFE, EKU and broker Service DNS validation; bounded CSI `..data/<same filename>` atomic-link loading; and strict read-only `fsGroup` key handoff modes.
- Docker Desktop locally qualified the three real Linux binaries against four live node-generated CSI mounts and denied controller-to-collector role substitution. The harness stages executables only in memory-backed Pod volumes, creates no Kubernetes Secret, and does not require GitHub App custody or provider egress.
- Added ADR 0078 and Current Architecture V27. Long-running service execution, authenticated enrollment synchronization, renewal, application revocation consumption, signer recovery, released-image execution, HA and production custody remain open.
- Split discovery client and broker-server certificate authority into two mandatory distinct cert-manager Issuer names and non-overlapping Vault roles/paths. The chart rejects absent or equal authorities; the server role permits only server authentication for credential-broker SPIFFE URIs.
- Extended the disposable Vault drill to issue and verify the exact broker server certificate in addition to fresh client identities, while retaining CRL revocation, signer-outage closure, cleanup, and zero Kubernetes Secrets. Aligned application configuration examples with the CSI mount filenames.
- Added ADR 0077 and Current Architecture V26. Real application Pod mounts, enrollment synchronization, renewal, application revocation consumption, signer recovery, HA, and production custody remain open.

## 0.38.0 - 2026-08-16

- Extended the tag-only discovery release matrix to the fixed collector-broker image with Linux AMD64/ARM64 builds, SPDX SBOM, maximum provenance, GitHub OIDC Cosign v3 signing, exact role claims, and immediate verification.
- Added an independent broker admission policy and verifier, and tightened every discovery image glob to exact `repository@sha256:` form so the collector prefix cannot accidentally admit the collector-broker repository.
- Published, signed, independently verified, and locally admitted all three `v0.38.0` discovery images with unavailable-digest and unrelated-repository denial evidence.
- Extended the secret-safe live admission harness to require controller, collector, and broker digests together. Added ADR 0076, Current Architecture V24, synchronized governance records, and cloud-free validation. Publishing, independent verification, and live broker admission remain open.

## 0.37.0 - 2026-08-16

- Added a role-specific non-root collector-broker image and strict third-workload Helm contract with an immutable digest, independent ServiceAccount and configuration, disruption budget, topology spread, internal mTLS Service, and default-deny networking.
- Added exact node-generated `credential-brokers` SPIFFE request policies with independent ECDSA P-384 server-only and client-only leaves for the broker's two mTLS directions; controller and collector identities remain client-only, and cross-role policy use remains closed.
- Added ADR 0075 and synchronized architecture, threat, traceability, status, TODO, validation, and current-flow records. This is render qualification only: the broker image is not signed/admitted, the local Vault role does not yet issue the server identity, and live enrollment, App custody, provider egress, renewal, revocation, recovery, and HA remain open.

## 0.36.0 - 2026-08-16

- Added a disposable external local PKI drill using digest-pinned Vault 1.21.4 with verified TLS, tmpfs state, an internal ECDSA P-384 evaluation CA, exact Kubernetes TokenRequest authentication, separate short-lived TokenReview authority, one-path ACL, and a URI-only one-hour signing role.
- Locally qualified two fresh exact-role public certificate issuances, chain and SPIFFE URI verification, public CRL revocation, signer-outage closure, cleanup, and absence of Kubernetes Secrets. Test leaf keys are sent to `/dev/null`; CA key custody remains inside disposable Vault memory.
- Added bounded redacted failure classification, ADR 0074, Current Architecture V22, contracts, and synchronized architecture, threat, traceability, status, queue, roadmap, and validation records. CSI-mounted application enrollment, automatic renewal, application revocation enforcement, signer recovery, production custody, HA, OpenShift, and production qualification remain open.

## 0.35.0 - 2026-08-16

- Pinned cert-manager approver-policy v0.27.0 by chart archive SHA-256 for the Docker Desktop profile, restricted its controller to cert-manager Issuer and ClusterIssuer signer names, and installed two replicas with a disruption budget and topology spread.
- Added a disposable live policy drill proving exact controller approval, controller-to-collector role-confusion denial, and absence of an issued certificate when the external issuer is unavailable. Generated leaf keys are discarded directly and never stored or logged.
- Fixed a Helm rendering defect where validation expressions emitted text ahead of `apiVersion`, and added a regression gate plus Kubernetes server-side dry-run coverage.
- Added ADR 0073, Current Architecture V21, workload-identity contracts, and synchronized architecture, threat, traceability, status, queue, roadmap, and validation records. External signer custody, trust, issuance, exact enrollment, renewal, revocation, outage/recovery, OpenShift, and production qualification remain open.

## 0.34.0 - 2026-08-16

- Added a mutually exclusive strict cert-manager CSI discovery-workload mode with required exact issuer and organization identity, fixed role SPIFFE paths, on-node ECDSA P-384 PKCS#8 keys, client-auth-only one-hour certificates, twenty-minute renewal, fresh renewal keys, and fixed application file names.
- Enabled CSI mounting-Pod token requests and granted only the controller and collector ServiceAccounts namespaced CertificateRequest creation plus one separate exact `CertificateRequestPolicy` use binding.
- Bound approval to exact issuer, namespace, authenticated ServiceAccount username, role URI, usage, key type/size and duration; rejected missing authority and unqualified OpenShift mode and created no Kubernetes Secret, issuer, trust bundle, certificate or private-key material.
- Added ADR 0072, Current Architecture V20, Helm and workload-identity regression gates, and synchronized security, traceability, status and queue records. External signer, pinned approver installation and live lifecycle qualification remain open.

## 0.33.0 - 2026-08-16

- Selected node-generated cert-manager CSI for PQCScan workload leaf identities, pinned cert-manager v1.20.3 and CSI driver v0.16.0 chart archives, disabled automatic approval, and locally registered the provider on every Docker Desktop node.
- Verified that the provider-only profile contains no Issuer, ClusterIssuer, Certificate, CertificateRequest, or generated private-key material. ADR 0071 requires a separately reviewed external signing issuer and explicit request policy before issuance.
- Added a Docker-Desktop-only, digest-pinned Secrets Store CSI Driver 1.6.0 installer and live verifier with mounted-file rotation enabled, Kubernetes Secret synchronization and provider token requests disabled, and contract tests.
- Locally verified three healthy node DaemonSet instances, the CSI driver and provider-class CRDs without installing a provider, `SecretProviderClass`, certificate, or private key; ADR 0070 records the privileged node boundary and absence of production qualification.
- Added a separate TLS 1.3-only `pqcscan-collector-broker` executable with strict configuration, independently refreshed server and control-plane mTLS identities, and no bearer/plaintext fallback.
- Required an exact fingerprint-enrolled `repository-collector` SPIFFE peer and bound certificate-derived organization/collector identity to immutable run authority before control-plane authorization, provider access, or audit.
- Extracted the strict atomically replaced enrollment-registry file source for reuse by the API and broker, added adversarial role/tenant/collector/config tests, ADR 0069, Current Architecture V17, and synchronized architecture/governance records.
- The broker remains evaluation only with `development_rsa_file`; broker image packaging/signing/admission, approved CSI issuance, non-exportable App custody, restricted egress, and live renewal/revocation/HA qualification remain open.

## 0.32.0 - 2026-08-16

- Added one secret-safe live admission harness for the worker or controller-and-collector pair, with exact repository/digest validation and joint discovery qualification.
- Bound private Cosign bundle retrieval to each exact GHCR repository and the fixed namespaced read-only registry Secret already required by its workload chart; credentials remain outside policy values and workload mounts.
- Locally admitted both signed `v0.31.0` discovery digests and denied each unavailable digest plus an unrelated repository under fail-closed policy-controller configuration.
- Added Current Architecture V16 and synchronized design, threat, status, traceability, TODO, roadmap, validation, and admission operations documentation. Approved workload enrollment, broker peer identity, policy-controller HA/recovery, OpenShift, air-gap, and production qualification remain open.

## 0.31.0 - 2026-08-16

- Added a tag-only two-role discovery image release workflow with fixed controller/collector repositories and Dockerfiles, multi-architecture builds, SPDX SBOM, maximum provenance, and GitHub OIDC keyless Cosign v3 signing.
- Bound signatures and independent verification to exact source, commit, release ref, workflow identity, and workload role; rejected mutable, alternate-repository, malformed, and role-confused references.
- Extended the cluster admission chart with separate enforce-mode controller and collector policies while preserving the independently governed worker policy and values-closed authority.
- Added ADR 0068, Current Architecture V14, tests, and synchronized architecture, threat, status, traceability, TODO, roadmap, validation, and operations documentation.
- Published and independently verified signed controller and collector digests from `v0.31.0`; live admission, approved enrollment, broker peer identity, and multi-replica failure/recovery remain unqualified.

## 0.30.0 - 2026-08-16

- Added separate minimal non-root controller and collector container build contracts.
- Added identifier-free collector liveness/readiness endpoints with explicit non-loopback authority.
- Added strict Kubernetes/OpenShift Helm packaging with independent identities, CSI enrollment handoffs, two-replica minimums, disruption budgets, topology spread, immutable image digests, restricted pods, and default-deny networking.
- Added ADR 0067, Current Architecture V13, deployment tests, and synchronized architecture, threat, traceability, status, roadmap, TODO, and validation records.
- Packaging is locally render-qualified only; signed published images, admission, approved issuer/CSI integration, broker peer identity, live HA/recovery, and provider egress qualification remain open.

## 0.29.0 — 2026-08-16

- Added tenant/integration-scoped PostgreSQL rate authority shared across API replicas, with atomic bounded admission, fixed retry guidance, rollback/storage failure closure, forced RLS, and no request, repository, asset, signature, credential, or secret persistence.
- Replaced inline GitHub webhook secrets with a provider-neutral resolver contract and versioned references. Rotation permits one previous version for an explicit overlap of at most 24 hours; expired, missing, malformed, or unavailable custody fails closed and secret copies are zeroed after verification.
- Added the explicit evaluation-only `development_file` resolver, migration 022, concurrency/rotation/adversarial/PostgreSQL tests, ADR 0066, Current Architecture V12, and synchronized architecture, threat, traceability, status, TODO, API, and validation records. Concrete production secret custody, authenticated rotation administration/telemetry, and live GitHub qualification remain open.

## 0.28.0 — 2026-08-16

- Added administrator-only identifier-free 24-hour collector telemetry and exact-run fixed-code inspection without provider payloads, repository/asset labels, credentials, signatures, source, paths, or raw errors.
- Added append-only idempotent failed-run recovery that preserves the source outcome, requires unchanged current lifecycle/dispatch scope, denies retirement and overlap, and creates a fresh five-minute authority for the same collector and exact target.
- Added forced-RLS migration 021, immutable audit, least-privilege grants, adversarial/API/PostgreSQL tests, ADR 0065, Current Architecture V11, and synchronized design/status/traceability/TODO/operations records. Production distributed rate enforcement, webhook secret custody/rotation, authenticated telemetry transport, packaging/HA, and live recovery qualification remain open.

## 0.27.0 — 2026-08-16

- Added the authenticated repository collector runner with a distinct one-organization principal/SPIFFE path, server-selected five-minute run authority, strict control-plane client, one-run supervised executable, and authenticated normalized observation upload.
- Added immutable forced-RLS migration 020 for exact collector authority and closed COMPLETE/FAILED coverage, independent credential-broker redemption, a collector-specific GitHub App issuer/cache contract, role-confusion and substitution denial, and Docker-local replay/RLS/completion/expiry qualification.
- Added ADR 0064, Current Architecture V10, configuration/build gates, and synchronized HLD, LLD, threat, traceability, status, TODO and validation claims. Production collector/broker packaging and peer identity, workload issuance, authenticated telemetry, HA, and live GitHub qualification remain open.

## 0.26.0 — 2026-08-16

- Added the first provider-neutral approved repository-collector core with bounded expiring governance authority, exact organization/integration/scope/run/asset/repository/ref binding, and closed COMPLETE/FAILED coverage.
- Added a bounded GitHub ref adapter with fixed governed mappings, HTTPS/explicit-loopback transport, redirect refusal, unique-JSON validation, short-lived credential injection, exact ref/commit validation, and secret-safe errors.
- Added distinct `repository-collector` provenance to the normalized observation/lifecycle contract and migration 019 without weakening immutable RLS persistence or the existing webhook path.
- Added ADR 0063, threat/traceability/status updates, and cloud-free adversarial tests. A deployable collector workload, production credential source, durable coverage history, and live GitHub qualification remain open.

## Unreleased

- Decomposed planned enterprise policy management, TrustStore/KeyStore and native Windows certificate-store inventory, and CycloneDX/SARIF/other interoperability exports into stable `PQC-026` through `PQC-040` backlog items with explicit security and acceptance boundaries. No implementation or current-edge claim changed.

- Added the authenticated scheduled-discovery controller: a distinct organization-bound workload principal and SPIFFE path, workload-only `204`-aware reconciliation API, strict tenant/digest-validating HTTP client, private rotating evaluation credential adapter, TLS 1.3 mTLS lifecycle profile without bearer fallback, single-cycle supervisor with capped jitter/backoff and bounded shutdown, secret-safe JSON events/probes/metrics, strict configuration examples, command/build gates, adversarial authority/response/concurrency tests, ADR 0062, and controller operations guidance. The controller has no provider, scan, policy, retirement, remediation, or PostgreSQL authority and reuses the existing serializable append-only transaction for HA safety.

- Added scheduled discovery visibility lifecycle: append-only organization-administrator cadence/integration/scope configuration, deterministic server-time `AWAITING`/`CURRENT`/`STALE`/`MISSING` evaluation, explicit closed-reason terminal retirement, recovery after new evidence, retirement-safe observation and pending-intent rejection, SHA3-384 identities, forced-RLS migration 018, strict authenticated API routes, adversarial/race/migration/integration coverage, ADR 0061, and Current Architecture V7. `MISSING` means expected evidence is absent and cannot erase findings, claim asset deletion, or produce GREEN. Migration 018, transition/recovery/retirement behavior, pending-intent rejection, RLS, immutability, governed dispatch, and authenticated API lifecycles passed against disposable PostgreSQL 17.

- Added authenticated continuous-discovery ingress and bounded dispatch recovery: provider-neutral adapters, strict GitHub HMAC-SHA-256 verification, unique-JSON and exact installation/repository mapping, 64 KiB bodies, bounded concurrency, authenticated-only tenant quotas, fixed secret-safe responses/counters, strict private evaluation configuration, deterministic capped backoff, append-only fixed-code attempts, immutable dead-letter outcomes, forced RLS migration 017, adversarial/unit/migration tests, ADR 0060, and Current Architecture V5. Migration 017 and the complete governed dispatch/storage/authenticated lifecycle passed against disposable PostgreSQL 17.

- Added governed continuous-discovery dispatch with append-only per-asset repository/policy/rules/evidence/execution configuration, exact current asset/owner and active compatible policy resolution, one immutable deterministic `ScanJob` or fixed closed rejection per intent, SHA3-384 duplicate identity, forced RLS, immutable audit, retry-safe concurrency, migration 016, cloud-free adversarial/race coverage, and a Docker-local PostgreSQL lifecycle gate. Provider observations remain unable to choose job authority, credentials, URLs, paths, or policy.

- Added a versioned project-governance and drift-control foundation: authoritative charter/status/traceability documents, synchronized Current Architecture V3, a recovered and synchronized four-tab production-architecture companion, decomposed implementation-versus-production-qualification TODOs, expanded repository instructions, two validated repository-local development skills, a portable governance test, an explicit CI/Make gate, and ADR 0058. Skills define procedures and link to repository truth rather than duplicating evolving architecture facts.

- Added continuous-discovery durability with immutable forced-RLS PostgreSQL observations, verified normalized records, tenant/asset serialization, exact delivery replay, deterministic chronology, and an atomic immutable `PENDING` scan-intent outbox for `NEW`/`CHANGED` only. The durable path stores no raw provider body, credential, clone URL, source code, or private key and does not create underspecified scan jobs. Provider webhook verification, governed intent dispatch, rate limits, and later lifecycle states remain follow-up work.

- Fixed concurrent exact discovery delivery acceptance so a PostgreSQL serializable-snapshot uniqueness race is retried and then classified as an exact replay, while changed-content delivery reuse remains a hard conflict.

- Serialized the two Docker-local PostgreSQL integration-test packages because they intentionally share one development database; this removes cross-package test interference without reducing concurrency coverage inside either lifecycle test.

- Added a cloud-free continuous-discovery foundation with strict repository-event and tenant-bound observation schemas, authenticate-before-normalize identity stamping, immutable repository/ref/commit validation, SHA3-384 observation/state identities, exact replay idempotency, conflict and chronology rejection, deterministic `NEW`/`CHANGED`/`UNCHANGED` reconciliation, bounded simulation storage, adversarial/fuzz tests, ADR 0056, and operations documentation.

- Added a review-first AWS development-account CloudFormation baseline with a parameterized USD 20 monthly budget, actual and forecast email notifications, retained private CloudTrail storage, multi-region management-event logging, log-file validation, cloud-free guardrail tests, and documented cost, identity, retention, and deployment boundaries. The baseline does not enable paid security services, create IAM users/access keys, or deploy automatically.

- Added a modular fail-closed Sigstore Kubernetes signature-admission overlay that pins the worker release workflow identity, corrects the deployment's GHCR repository, opts in only the worker namespace, uses an operator-provided pull credential without mounting it, and includes contract plus disposable-cluster qualification tests.

- Clarified opaque PKCS#12 and Java-keystore findings as **Detected — content deliberately not inspected**, with explicit evidence that PQCScan did not open, decrypt, or collect the container and safer metadata-source remediation guidance.

## 0.25.0 — 2026-08-15

- Added a tag-only, environment-gated GHCR release workflow for Linux AMD64/ARM64 worker images. The workflow narrows the Docker context, pins every third-party action and base image, attaches SPDX SBOM plus maximum BuildKit provenance, publishes no `latest` tag, and emits an immutable manifest-list digest.
- Added keyless Cosign signing through GitHub Actions OIDC with no persistent signing key, exact workflow/tag identity and issuer verification, signed repository/commit/ref annotations, main-ancestry enforcement, a strict local verification script, cloud-free release-policy tests, ADR 0052, and release operations guidance. Kubernetes signature admission and an authorized first release remain pending.

- Added a fail-closed Kubernetes worker sandbox baseline with restricted Pod Security labels, an operator-supplied hardened RuntimeClass, non-root execution, runtime-default seccomp, read-only root, no privileges/capabilities/host access/ambient service-account token, bounded resources, memory-backed workspaces, an encrypted outbox storage-class requirement, and immutable image-digest pinning.
- Added default-deny ingress/egress with only an exact labelled control-plane/TCP-8443 exception, contract tests that reject broad CIDRs and weakened pod controls, `make test-deployment-policy`, CI enforcement, ADR 0051, and deployment/operations guidance. Site-specific provider/DNS/KMS egress qualification, the first authorized signed image, and signature admission remain separate production gates.

- Added an explicit Google Cloud KMS worker-result adapter for exact `PQ_SIGN_ML_DSA_65_EXTERNAL_MU` and `EC_SIGN_ED25519` CryptoKeyVersions. Startup pins parent purpose, provider-generated origin, enabled state, algorithm, protection level, public format and checksum; signing requires CRC32C-confirmed requests/responses and final local hybrid verification.
- Moved the FIPS 204 external-mu transformation into a provider-neutral package shared by AWS and Google adapters. Added strict no-fallback worker configuration, Application Default Credentials, SDK cleanup, cloud-free adversarial/conformance coverage, focused race and Windows cross-build gates, and an opt-in real-provider test that fails on missing configuration.
- Added a destruction-protected Terraform qualification scaffold with two signing-only keys, an exact four-permission custom role on those keys, no service-account-key creation, a cloud-free guardrail test, ADR 0050, qualification/operations guidance, and updated HLD/LLD/deployment/TODO documentation. An authorized live Google Cloud qualification is not yet claimed.

- Added mutual worker-to-credential-broker Unix peer authentication. The broker rejects unexpected worker UID/GID credentials before HTTP parsing, and the worker rejects a substituted broker immediately after connect and before sending lease authority.
- Added a provider-neutral peer-verifier/listener contract with Linux `SO_PEERCRED`, macOS/FreeBSD `LOCAL_PEERCRED`, generic closed errors, unsupported-platform refusal, separate production UID/shared-group socket permissions, adversarial tests, strict broker schema 3.0.0 configuration, and ADR 0047.
- Reserved an explicit fail-closed Windows peer-identity extension, added a full-project `windows/amd64` cross-compilation CI gate, and documented the future named-pipe, service-SID, SDDL, impersonation, anti-squatting, and real-Windows test requirements without claiming runtime support.

- Added provider-neutral TLS and workload-enrollment lifecycle sources with complete-snapshot validation, pre-expiry refresh, bounded last-known-good behavior, atomic publication, exact SPIFFE identity and trust-domain pinning, and fail-closed expiry or staleness.
- API server certificate, client trust, and fingerprint enrollments now reload without restart; worker and broker clients use renewed certificate, private-key, server-CA, and server-name snapshots on new connections. Fingerprint removal and revoke-all are enforced on workload requests without an API restart.
- Added short-lived generated-CA rotation, trust-root change, overlap, revocation, malformed-renewal, provider-outage, concurrency, strict configuration, and local-file replacement tests plus `make test-certificate-lifecycle`, operations guidance, and ADR 0046. The file source consumes renewal material but does not issue certificates; approved production issuance/enrollment and non-exportable custody remain.

- Added portable TLS 1.3 mutual authentication for runner and credential-broker control-plane clients with exact server trust/name validation, no ambient proxy or bearer fallback, and stable permission-checked certificate/key loading.
- Added strict enrolled workload identities that derive tenant and runner/broker role from one verified SPIFFE URI SAN plus an exact SHA-384 certificate fingerprint. Workload routes reject mixed bearer/mTLS authority, extra SANs, wrong EKU, expired/unverified certificates, tenant substitution, and role confusion.
- Added generated-CA end-to-end and adversarial tests, focused `make test-workload-identity` validation, mTLS configuration examples, operations guidance, and ADR 0045. Production still requires an approved issuer/enrollment integration, non-exportable TLS/result/App keys, and user OIDC.
- Fixed the tracked executable mode of the PostgreSQL initialization script so a genuinely fresh Docker volume creates the restricted runtime role and applies all checksummed migrations before integration tests run.

- Added repository credential contract 2.0 with exact organization, runner, job, lease, attempt, integration, repository, immutable-commit, and 256-bit acquisition-capability binding. PostgreSQL persists only the SHA3-384 capability digest, enforces active/unexpired/uncancelled authority and a 32-use ceiling, and audits authorization/denial without secrets.
- Added a separately authenticated credential-broker control-plane authorization endpoint, worker authority propagation, full-lease provider-token cache isolation, cancellation denial, strict role/tenant enforcement, migrations 013–014, ADR 0044, and adversarial/live PostgreSQL coverage.
- Added a permanent `make test-local` cloud-free release gate plus documented local/production adapter profiles. The same schemas, authorization, scanner, policy, and result logic run locally; production replaces only development identity, transport, key-custody, audit, provider, database, and packaging adapters.

- Added `pqcscan-credential-broker`, an isolated Unix-socket GitHub App installation-token service. Governed mappings bind integration/repository IDs to one installation and numeric repository; every provider request explicitly contains one repository ID and contents-read permission.
- Added a replaceable RS256 App-digest signer, GitHub-compliant bounded JWT claims, exact returned permission/repository verification, memory-only token caching, bounded concurrency/HTTP, fail-closed token-free audit, strict configuration, build target, mock end-to-end worker/broker/provider coverage, ADR 0043, and an operations guide.
- Added the explicit evaluation-only `development_rsa_file` broker signer with bounded stable `0600` key loading and weak/wrong/symlink/public-file rejection. GitHub mandates RSA App JWTs; PQCScan results remain hybrid ML-DSA-65 plus Ed25519. Production non-exportable App custody and authenticated broker peers remain required.

- Added a governed `github_api` repository acquisition adapter alongside `local_git`. Operator-owned integration/repository mappings select the provider repository; jobs cannot supply URLs, accounts, paths, tokens, or permissions.
- Added a closed contents-read credential contract and strict private Unix-socket broker client. Opaque short-lived tokens are validated, cached only in memory, refreshed near expiry, withheld from errors/logs/storage, and never require the worker to ingest a GitHub App private key.
- Added exact Git commit/tree traversal and streamed blob object-identity verification with redirect, truncation, substitution, traversal, symlink, submodule, duplicate, quota, and secret-leak adversarial tests; added GitHub.com/GHES-compatible base URLs and a closed reviewed API-version set, ADR 0042, and updated architecture/operations/threat documentation. The production token-issuer service and workload-authenticated broker channel remain follow-up work.

- Added an operator-owned worker resource policy with a per-job runtime ceiling plus workspace and outbox count/byte quotas bounded by compiled maxima. Local Git extraction and a provider-independent post-materialization walk enforce the workspace limits before scanning.
- Added the paired secret-safe `RESOURCE_GOVERNANCE/JOB_RUNTIME_EXCEEDED` failure classification and PostgreSQL constraint migration; runtime exhaustion closes and retries the attempt without persisting local errors.
- Added minimal API and worker liveness/readiness/metrics endpoints that suppress dependency errors and exclude tenant, asset, owner, repository, job, lease, credential, target, and raw-error labels.
- Added a digest-pinned, non-root, read-only hardened evaluation worker image/Compose profile with dropped capabilities, no-new-privileges, bounded CPU/memory/PIDs, no-exec tmpfs workspace, explicit mounts, contract tests, ADR 0041, and updated operations/architecture/threat documentation.

- Added authenticated lease heartbeats that bind tenant, runner, job, lease, and attempt; renew monotonically without exceeding the immutable job deadline; and reject stale, substituted, inactive, or expired authority.
- Added administrator cancellation requests with immediate queued-job cancellation and heartbeat-delivered running-job cancellation. Cancellation atomically closes the active lease, records terminal reason/time, emits actor/runner audit events, and causes the worker to stop without uploading a result or reporting a failure.
- Added a closed, message-free worker failure contract covering acquisition, scan, cleanup, construction, signing, and outbox stages. PostgreSQL stores only safe classifications, closes the exact lease, requeues eligible attempts, and deterministically transitions exhausted retryable work to `DEAD_LETTERED` or non-retryable work to `FAILED`.
- Added worker heartbeat supervision, pending-result lease renewal, cancellation-aware cleanup, structured retry/failed/dead-letter lifecycle events, migration/RLS/idempotency tests, adversarial raw-error rejection, and live HTTP/PostgreSQL lifecycle coverage plus ADR 0040.

- Added an authenticated external evidence gateway for organizations that prohibit scanner agents or network access. Strict digest-bound envelope schema 1.0.0 supports PQCScan report 1.4, SARIF 2.1.0, and CycloneDX 1.6 JSON through reviewed adapters.
- Added explicit `EXTERNAL_EVIDENCE_IMPORT` acquisition, source product/version/integration, target/revision, `CUSTOMER_ATTESTED` trust, and `PARTIAL` visibility provenance. Imported source status is informational; deterministic PQC/classical/standards posture is recomputed and imported evidence cannot produce aggregate GREEN.
- Added normalized-only PostgreSQL persistence with SHA3-384 identity, governed same-tenant asset binding, forced RLS, INSERT/SELECT-only grants, immutable idempotent replay, conflict rejection, and actor audit. Uploaded payloads, raw messages, code excerpts, and private-key canaries are not persisted.
- Added authenticated registration/read routes, strict schema drift tests, source-status override, unknown-rule, target/tenant, future-time, secret-canary, replay, migration, and live HTTP/PostgreSQL coverage plus ADR 0039 and operations/architecture documentation. Signed importer identity, quarantine/DLP, vendor-specific mappings, comparable coverage, portfolio queries, and UI badges remain.

- Added `pqcscan-worker`, a supervised single-concurrency process around the existing lease/acquire/scan/clean/sign/outbox/upload runner. It uses bounded jittered polling, capped exponential backoff, a consecutive-failure exit gate, one-active-cycle enforcement, bounded graceful shutdown, and structured lifecycle events that never include raw provider/transport errors.
- Added an explicit local-Git repository adapter for controlled evaluation, on-premises mirrors, and air-gapped testing. Governed integration/repository IDs map to startup-configured paths; jobs cannot provide a URL or path. Exact commits are verified and materialized without Git metadata through direct bounded tree/blob extraction that rejects traversal, links, submodules, devices, expansion, ambient Git configuration, and repository-controlled `export-ignore` omission.
- Added private rotating bearer-token and development-only hybrid signing-seed files, a no-overwrite credential bootstrap that emits only public registration material, strict versioned worker configuration, private workspace enforcement, worker build target, operations guide, threat-model updates, and ADR 0038. Production provider credentials, workload identity/mTLS, non-exportable key custody, heartbeat/cancellation/failure APIs, sandboxing, metrics, and packaging remain required.

- Added immutable asset attribute-set and directed relationship schema 1.0.0 with bounded organization-namespaced values, actor/source provenance, validity windows, strict unknown-field rejection, same-tenant governed-asset references, and SHA3-384 content identity.
- Added a reviewed 30-type relationship catalog spanning dependency, communication, data, deployment, security, operations, continuity, composition, and business context. The authenticated catalog API and plain-language documentation expose stable forward/inverse meanings and the reviewed extension process.
- Added INSERT/SELECT-only PostgreSQL storage with forced RLS, immutable version conflicts, idempotent exact retries, actor audit, exact read APIs, migration and adversarial tests. Relationships remain descriptive control-plane context and cannot change scanner evidence, readiness, target authorization, job scheduling, or notification behavior.
- Added strict policy-profile schema 1.0.0 for platform, regional, industry, and organization authorities. Profiles contain only bounded selectors and typed requirements; scripts, regexes, templates, queries, arbitrary operations, and unknown fields are rejected.
- Added immutable tenant-scoped PostgreSQL policy-profile registration with deterministic crypto-agile digests, effective/expiry dates, advisory/enforced intent, exact compatibility gates, forced RLS, INSERT/SELECT-only runtime grants, actor audit, idempotent exact retries, and content-conflict rejection. New profiles use SHA3-384; the closed registry retains SHA-256 verification compatibility and permits reviewed SHA-384/SHA3-512 migration targets without accepting arbitrary algorithms.
- Added authenticated administrator registration/read endpoints. Profiles remain explicitly `REGISTERED` and cannot yet activate, attach to jobs, alter the NIST baseline, or claim compliance.
- Added bounded operation and inference-confidence annotations to classical assessments. The immutable profile revision `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.1.0` distinguishes new generation/signing/encryption from verification, decryption, and legacy-read exceptions without changing PQC status.
- Upgraded CryptoDB to 1.5.0 with context-gated PBKDF2, HMAC, general-purpose PRNG, static nonce/IV, and AES-GCM parameter evidence. Unrelated PRNG simulation and ordinary buffer allocation do not match the security-context rules.
- Added deterministic PBKDF iteration, GCM tag, SHA-1/RSA/TDEA legacy-use, checksum uncertainty, and HMAC review decisions; ambiguous evidence fails to GRAY/review rather than becoming acceptable.
- Added shared public-certificate validity and key-usage facts plus report-time contextual evaluation. No private-key input path or ambient policy clock was added.
- Added independent classical-security and named-standards posture while preserving existing PQC readiness. The injected `NISTBaseline` annotates findings and derives fail-closed aggregate decisions with operation-specific NIST references.
- CryptoDB 1.4.0 introduced DSA, finite-field DH, MD5, SHA-1, DES/TDEA, RC4, AES-ECB, AES-CBC, and legacy TLS evidence. Repository, public-certificate, and TLS findings supply key-size, signature, and negotiated-protocol facts to the independent evaluator.
- Added boundary-aware CryptoDB tokens so obsolete identifiers such as Python `PROTOCOL_TLSv1` are detected without treating `PROTOCOL_TLSv1_2` or `PROTOCOL_TLSv1_3` as legacy protocols.
- Added additive report schema 1.4.0 classical/standards objects, three-dimensional CLI and dark-mode HTML presentation, independent history comparison fields, synthetic weak-crypto fixtures, and regression tests proving the classical evaluator cannot change PQC status or ingest private-key bodies.
- Fixed the worker test clock so lease/deadline tests remain valid regardless of wall-clock execution time.

- Added the shared repository-worker orchestration boundary: lease validation, governed immutable target acquisition, reusable-engine execution, evidence-policy enforcement, source cleanup before publication, result-envelope validation, hybrid signing, and receipt validation.
- Added a strict authenticated worker HTTP client with HTTPS-by-default, explicit loopback-only plaintext development, bounded timeouts/responses, redirect refusal, and unknown-field/trailing-JSON rejection.
- Added a private durable file outbox that stores the exact complete dual-signed submission before upload and retries it without re-signing randomized ML-DSA claims; bounded regular files, atomic rename, directory sync, identity-derived names, orphan cleanup, and symlink/public-file rejection fail closed.
- Added injected provider acquisition and key-custody interfaces. Jobs never carry clone URLs, credentials, or local paths; `MemoryHybridSigner` is limited to local development/tests while production KMS/HSM/Vault custody remains pending.
- Added ADR 0032 and worker security tests for identity substitution, symlink containment, cleanup-before-upload, metadata redaction, UTF-8-safe bounds, exact retry, outbox permissions, HTTP credential forwarding, and no-work behavior.

- Added additive hybrid result-submission schema 1.1.0 with the required `ML-DSA-65+Ed25519-v1` all-of signature profile.
- Added real FIPS 204 ML-DSA-65 signing and verification through pinned Cloudflare CIRCL v1.6.3, with fixed domain separation and the existing Ed25519 component over identical canonical claims.
- Added strict schema/round-trip, component tamper, envelope tamper, profile substitution, signer-order, race, non-cgo, and documented-schema drift coverage.
- Added ADR 0030 and documented the controlled migration from the transitional v1.0 API/PostgreSQL path to multi-key registration and atomic hybrid acceptance.
- Added algorithm-bound Ed25519 and ML-DSA-65 public-key registration across the API, execution model, and PostgreSQL migration, rejecting unsupported, mismatched, truncated, and private-key-sized inputs.
- Added immutable key rotation by new key ID plus tenant-scoped, server-timestamped, idempotent revocation with one administrator-bound audit event and live integration coverage.
- Changed new job leases to require the exact ordered `ML-DSA-65+Ed25519-v1` public-key pair named by the authenticated runner; inactive, expired, revoked, missing, reordered, or algorithm-substituted keys fail closed.
- Added `POST /v1/runner/results/hybrid` and deterministic all-of acceptance using authoritative lease/job/key state, while retaining the legacy endpoint only for pre-migration Ed25519 leases.
- Added PostgreSQL profile and signer bindings for leases, results, and receipts, including algorithm-bound composite foreign keys and one serializable transaction for full hybrid submission, receipt, lease closure, terminal job state, and audit event.
- Added downgrade, signer substitution, component tamper, revocation, randomized re-signing/idempotency conflict, exact retry, migration, API authority, and live PostgreSQL lifecycle coverage.
- Added ADR 0031 for runner-requested exact-pair leasing, database algorithm binding, legacy drain behavior, and exact signed-object retry semantics.

## 0.24.0 — 2026-08-10

- Added an executable standard-library HTTP control-plane service over the PostgreSQL repository with explicit admin and runner route boundaries.
- Added an authentication interface plus a permission-checked, hashed static-bearer adapter for local evaluation; documented OIDC and workload-identity/mTLS production adapters as required follow-up.
- Derived organization, requesting actor, and runner identity from authenticated principals; job IDs/timestamps and governed asset-owner snapshots are server-authored.
- Added strict bounded JSON, explicit stable response DTOs, generic error envelopes, request IDs, no-store/security headers, server timeouts, and loopback-only default binding.
- Added organization provisioning to `pqcscan-db`, a public-key-only runner registration route, leased job delivery, and signed result acceptance routes.
- Added atomic actor-bound audit events for provisioning, asset governance, job creation, runner-key registration, leasing, and result acceptance.
- Added adversarial authorization/body-limit tests and an opt-in live authenticated HTTP-to-PostgreSQL lifecycle test, plus API operations documentation and ADR 0029.

## 0.23.0 — 2026-08-10

- Added the organization-scoped PostgreSQL hosted schema for organizations, governed assets, jobs, leases, runner public keys, signed results, idempotency receipts, and audit events.
- Added forced row-level security and organization-bearing composite relationships that prevent cross-tenant asset/job/lease/key/result linkage.
- Added embedded, advisory-lock-serialized, SHA-256-checksummed migrations plus separate administrative and restricted runtime roles and a `pqcscan-db migrate` utility.
- Added registered-runner, version-compatible job leasing with one active lease, monotonic attempts, `FOR UPDATE SKIP LOCKED`, deadline bounds, and bounded retries for serialization/deadlock aborts.
- Added atomic signed-result persistence that locks authoritative state and commits the full signed submission, immutable report/envelope, receipt, closed lease, terminal job transition, and audit event together.
- Added a localhost-only PostgreSQL 17 Compose evaluation profile, operator documentation, ADR 0028, unit/race tests, and an opt-in live integration test for RLS, tamper rollback, exact retry, cleanup, and concurrent leasing.

## 0.22.0 — 2026-08-10

- Added strict signed `ResultSubmission` schema 1.0.0 around the existing result envelope.
- Added Ed25519 claim signing over lease identity/attempt, idempotency key, key ID, signature time, and canonical envelope digest.
- Added fail-closed acceptance checks for tenant/job/runner/key binding, active lease and deadline chronology, registered-key validity/revocation, schema and runner compatibility, and server-authored receipt time.
- Added exact-retry handling that returns the original receipt while rejecting idempotency-key content changes and new deliveries to terminal jobs.
- Documented the required atomic receipt/job transition and the planned crypto-agile path to ML-DSA or hybrid workload signatures.

## 0.21.0 — 2026-08-10

- Extracted repository and TLS orchestration from the CLI into a reusable, publication-independent engine shared with future workers.
- Added injected clock, scanner, and suppression dependencies for deterministic execution and testing.
- Kept local path/output validation, JSON/HTML publication, and optional SQLite persistence in the CLI adapter.
- Added engine contract tests for report equivalence, scanner routing/order, coverage merge, suppressions, ownership immutability, hybrid TLS conclusions, cancellation, and failure paths.
- Preserved report schema 1.4.0 and deterministic RED/YELLOW/GREEN/GRAY policy behavior.

## 0.20.0 — 2026-08-09

- Added pinned native Tree-sitter adapters for C, C++, headers, and C# with portable lexical fallback.
- Added reviewed OpenSSL EVP/SSL/TLS and .NET RSA/ECDSA/ECDH/AES-GCM call extraction, plus named PQC call support.
- Added bounded C# alias/local canonicalization and privacy-safe C `const char*` cipher/group propagation.
- Upgraded CryptoDB to 1.3.0 with OpenSSL provider/cipher and active .NET operation patterns.
- Added synthetic fixtures, invalid-source/non-cgo cases, lookalike and secret-canary regressions, expanded fuzz seeds, and external portfolio differentials.

## 0.7.0 — 2026-08-09

- Validates every JSON report against embedded Draft 2020-12 schema 1.4.0 before writing.
- Added a drift test ensuring the embedded and documented schemas are identical.
- Added seeded Python parser and private-key body fuzz targets; short campaigns completed over 400,000 executions without a scanner failure or secret leak.
- Added a Go standard-library AST detector with comment suppression, import-alias normalization, and call/argument facts.
- Added the locally cached `github.com/google/jsonschema-go` validator dependency and raised the minimum Go version to 1.23.

## 0.6.0 — 2026-08-09

- Added Tree-sitter-derived Python call spans, normalized multiline call/argument facts, and alias-aware matching.
- Added optional asset ID, name, owner name, owner email, and owner team metadata; the CLI sends no notifications.
- Added 2 MiB per-file and 50 MiB aggregate scan limits plus binary NUL detection.
- Added owner validation, multiline fact, binary/limit, and existing security regression coverage.
- Upgraded the report schema to 1.4.0.

## 0.5.0 — 2026-08-09

- Added canonical Python import-alias facts without rewriting source evidence.
- Added `semantic_facts` to report schema 1.3.0.
- Canonically resolves every candidate file and rejects symlinks escaping the authorized repository root.
- Added end-to-end alias detection and symlink-escape regression tests.

## 0.4.0 — 2026-08-09

- Integrated Tree-sitter runtime 0.26.12 and Python grammar 0.25.0 through the detector boundary.
- Added syntax-tree filtering for Python comments and standalone docstrings while preserving line offsets.
- Added lexical fallback for parse failures, non-cgo builds, and non-macOS platforms.
- Added multiline parsing tests and verified both cgo and `CGO_ENABLED=0` test builds.
- Updated portfolio acceptance to require `python-tree-sitter-v1` provenance.

## 0.3.0 — 2026-08-08

- Added a language detector adapter with stable provenance fields.
- Added Python syntax-aware lexical classification that suppresses comments and module/function docstrings.
- Added `detector` and `evidence_kind` to report schema 1.2.0 and HTML output.
- Added detector unit tests and portfolio assertions preventing Python descriptive-comment regressions.
- Added a maintained development TODO queue and ADR 0006.

## 0.2.0 — 2026-08-08

- Corrected false GREEN behavior with coverage-aware policy evaluation.
- Expanded classical and PQC patterns across Python, Go, Java, JavaScript, C/OpenSSL, .NET, and TLS configuration.
- Added common configuration, manifest, shell, and key-container handling.
- Added safe marker-only private-key findings; key bodies are not included in JSON or HTML.
- Added rule ID/version provenance, coverage schema, report JSON Schema, and HTML coverage metrics.
- Added a five-repository acceptance harness and verified target statuses and canary checks.
