# PQCScan developer guide

**C9C:** preserve pre-parser JWT argument masking, exact top-level module
ownership, conservative file-wide shadow/write/escape closure and strict closed
CryptoDB profiles. Never infer selected algorithms from verify allowlists or
library defaults; preserve explicit JWT header precedence. Factories remain
UNKNOWN/LOW and cannot approve actual-property policy requirements. Test same-line
identity, malformed/budget failures, metadata pruning and JSON/HTML canaries in
native and fallback modes. New JWT collectors/JS lexical filtering are v4; other
native JS stays v3 and TS keeps limited legacy behavior. [ADR 0252](../adr/0252-bounded-javascript-jwt-source-evidence.md).

**C9B:** `java-hash-factory` and `java-secret-key-factory` use closed per-rule
CryptoDB profiles and Java v5 provenance; existing Java rules retain v4 identity.
Retain exact JCA import/qualified-name admission, conflict closure, minimized
facts, strict public selector vocabulary, `SHA`/`SHA1` normalization, unknown
dynamic/custom selectors, separate PBKDF2 PRF digest and no strength/runtime
claims. Update the classical profile for MD5/SHA-1 and obsolete DES/TDEA without
marking any factory as completed hashing/derivation. Keep stored/report schemas
unchanged and old rule-pinned jobs deliberate. Test both native and `CGO_ENABLED=0`
modes, the independent fixture oracle, campaign anchors and metadata-only policy.
[ADR 0251](../adr/0251-java-kdf-hash-factory-evidence.md) is the contract.

**C9A:** Go AST v4 admits only exact unshadowed crypto/rsa signature calls.
Do not print key/data/signature arguments or enclosing wrappers. The closed
CryptoDB profile, ordinal IDs, strict pruned metadata and PSS sign/verify hash
differences must remain consistent. Test `make test-scanner-quality` and
`TestGoRSA*` suites. [ADR 0250](../adr/0250-go-rsa-signature-source-evidence.md)
records the limits; no key/strength/entropy or compiler/runtime inference is added.

**C8C4C:** `csharp_receiver.go` supplies same-file nullable/private-readonly
declaration context, never values. Qualified field access cannot borrow a local
binding. Consumers preserve conditional UNKNOWN/LOW and field MEDIUM roles after
pruning; semantic-budget reporters must close file coverage. Test
`make test-scanner-quality`; [ADR 0249](../adr/0249-bounded-csharp-receiver-context.md)
records unsupported classes/state and the v9 compatibility boundary.

**C8C4B:** `csharp_using.go` admits only bounded same-file directive scope; never
propagate globals across arbitrary repository files. Shared inventory uses v8,
while v6/v7 request guards remain compatible. `csharpPrunedHMACFactoryDigest`
preserves only exact v7/v8 digest-only UNKNOWN/LOW factory metadata. Test
`make test-scanner-quality`; [ADR 0248](../adr/0248-bounded-csharp-using-scope.md)
defines bounds, downgrade/ambiguity closure and remaining compiler/project gaps.

**C8C4A:** `manifest/dotnet_framework.go` publishes only closed declarations in
existing `Component` fields using `dotnet-build-context-v1`; algorithm arrays are
empty. Do not use these records for availability/strength/posture decisions or
source-to-project binding. Per-project failures are atomic, imports never followed.
Run `make test-scanner-quality` and manifest/engine/report tests. See
[ADR 0247](../adr/0247-declared-dotnet-framework-context.md) for limits/extensions.

**C8C3:** `csharp_static.go` supplies fixed key/data-free static profiles under
exact ownership/shape admission. Separate rules/ordinals isolate co-located calls;
no buffer size becomes key/tag/strength evidence. Closed digests/roles survive
metadata-only evaluation; old v6 construction metadata stays compatible. Test
`make test-scanner-quality`; [ADR 0246](../adr/0246-csharp-static-mac-and-sha3-inventory.md)
records unsupported named/async/full overloads and wider framework qualification.

**C8C2 consumer contract:** closed constructor profiles keep legacy numeric
parameters as configuration when Use is factory/invalid-factory/generation-request.
Never approve actual-key/tag/work-factor requirements from them. Keep constructions
and operations independently identified even on one line, preserve closed roles
after pruning, and never retain key/password/salt argument data. Current C# dashboard
projection intentionally excludes request numbers pending a basis-aware DTO.
Run `make test-scanner-quality`; [ADR 0245](../adr/0245-csharp-construction-and-request-semantics.md)
defines the selected scope and remaining framework/overload qualification.

**C8C1 direct PBKDF2:** `csharp_pbkdf2.go` reads exact owned static API shapes
without target execution. A closed profile retains only bounded literal iterations
and approved public digest labels. Each direct call gets separate ordinal identity,
including identical same-line calls; generic de-duplication must not merge them.
Run `make test-scanner-quality` for both modes. Nested private arguments and
metadata-only policy conservation are checked. [ADR 0244](../adr/0244-csharp-direct-pbkdf2-inventory.md)
records unsupported mixed arguments, constants/wrappers and framework qualification.

**C8B hash/RNG inventory:** `csharp_inventory.go` reuses bounded receiver and
type/alias/namespace ownership checks. Fixed rules distinguish factories from
source generation; arguments/entropy remain absent. Closed declared-digest and
weak co-location labels must survive metadata-only policy re-evaluation. The
unchanged nine-site oracle matches in both modes; no full-framework qualification
follows. Run `make test-scanner-quality` and `make scanner-campaign-report`.
See [ADR 0243 and primary API references](../adr/0243-csharp-hash-rng-inventory.md).

**C# HMAC v3 (ADR 0242):** `csharp_hmac.go` projects fixed key-free factory,
typed-local source operation and unresolved-candidate profiles through both parser
modes. Never turn construction or declared type into actual digest/key strength.
Preserve candidate uncertainty, per-rule isolation and known weak selections.
`campaign_inventory_before_c8a.json` protects prior observations, not correctness;
adjudicated false-positive removals require explicit source-backed exceptions.
Run `make test-scanner-quality` / `make scanner-campaign-report`; C8B/C8C and
independent framework qualification remain open. [Decision and API references](../adr/0242-csharp-hmac-inventory-and-operation-boundaries.md).

**Broad campaign (ADR 0241):** `make test-scanner-campaign` exercises eight pinned
public source selections in both modes; `make scanner-campaign-report` prints
unique local HTML/JSON locations. Expected source anchors are authored before
scanning; location candidates are not correctness or full recall. Keep desired
oracles, observed output, per-mode failures and tuning-reserved selections separate.
No target compilation, dependency installation or network occurs in tests. See
[campaign, exact gaps and next waves](../SCANNER_CAMPAIGN.md).

**C# whole-repository oracle (ADR 0240):** the fixed Otp.NET snapshot and strict
`dotnet_otp_desired.json` were pinned before scanning. Keep nine direct APIs,
wrapper/byte-request/negative roles and licensing separate from the observed
three-constructor checkpoint; never regenerate expectations from output.
The original checkpoint had six misses and overstated operation; C8A now records
one additional computation and corrects construction context, leaving five
hash/RNG sites missing. Source/oracle, safe coverage/repeatability and JSON/HTML
checks remain. No .NET SDK/restore/build/reference traversal is needed.
Run `make test-scanner-quality`; C8A/C8B must change interpretation only with
reviewed versions and native/fallback adversarial evidence. See [ADR 0240](../adr/0240-dotnet-whole-repository-evidence.md).

**Bounded Java configuration (ADR 0239):** `java_configuration.go` is a data-only
ASCII token/scope reader shared by both parser modes, not a compiler. It resolves
selected typed final values/pure private static returns and one safe same-method
init request. Preserve type/write/shadow/alias/escape/control-flow and resource
closure; never evaluate arbitrary expressions or copy string/key arguments.
Strict public fact metadata projects through CryptoDB/classical policy to
existing fields. Factory Use/RuleID, UNKNOWN operation and no estimated strength
must survive worker/dashboard paths; min-actual-key requirements remain UNKNOWN.
Tests include adversarial tables, unchanged public oracles, an original synthetic
demo and real no-egress HTML-browser checks. Versions and compatibility are in
[ADR 0239](../adr/0239-bounded-java-factory-configuration.md). C7C remains open.

**Java factory admission (ADR 0238):** `java_factories.go` wraps both default Java parsers with exact/conservative factory admission and argument-free RuleFacts. Two distinct CryptoDB families preserve unresolved MAC and symmetric-key factories; reviewed literal HMAC forms retain the specific rule without duplication. Unknown operation remains LOW confidence and all posture dimensions GRAY. Syntax/Unicode/budget failure lowers file coverage through the existing fixed parser error. `public_repository_java_test.go` matches all six unchanged separately authored anchors in both modes, with four source-file CBOM entries and no dependencies. Run `make test-scanner-quality` and retain the desired oracle/source bytes; do not regenerate them from observations. Bounds, compatibility and unresolved static imports/parameters/provider/build semantics are in [ADR 0238](../adr/0238-neutral-java-jca-factory-inventory.md). Next C7B traces reviewed local configuration, not whole-program analysis.

**JavaScript HMAC module context (ADR 0236):** repository source reads now defer admitted regular `.js`/`.jsx` files into a bounded in-memory map before analysis. `detector.NewJavaScriptModules` takes data only, resolves selected static local CommonJS/default-ESM exports, and wraps the existing native/lexical analyzers with minimized HMAC facts. Do not add filesystem, package-manager or network reads to this resolver. Preserve marker exclusion, snapshot/token/call/depth limits, cancellation and conflict denial. Hashes on factory consumers remain unknown; a caller argument alone does not prove a selected digest. Run `make test-scanner-quality` plus affected scanner/report safety gates. See [ADR 0236](../adr/0236-bounded-javascript-local-module-hmac-resolution.md), [support matrix](../SCANNER_SUPPORT_MATRIX.md) and [quality evidence](../SCANNER_QUALITY.md).

**Accepted npm presentation (ADR 0230):** asset detail 1.4 now requires a separate npm assessment on latest evidence. `Store.GetDashboardAssetDetail` reads accepted versions and report in one forced-RLS snapshot; `dashboard.ProjectNativeNPM` revalidates and projects only safe first-100 scalar claims with explicit total/truncation. Browser code strictly checks source/state/count/reason and renders inert neutral text. Keep historical/import states distinct and do not expose top-level slots, raw lock metadata or the signed envelope. Receiver marker conservation ensures UNKNOWN/CONFLICT cannot be presented with a false complete GREEN report. History/pagination remain a separately versioned task.

**Npm evidence boundaries (ADRs 0227–0229):** the local `npm-reconcile` CLI lives in `internal/app`; strict parsing/comparison live in `internal/scanner/manifest`. Normal scans still emit 1.5. Job 1.2 alone requests bounded root-pair capture and report 1.6; the runner must advertise exact npm and policy-result capabilities, and the receiver/profile must accept 1.6. No fallback or target-selected mode. UNKNOWN/CONFLICT adds fixed incomplete-scan evidence. A recorded match never proves installation, algorithm use or posture. See [the local guide](../LOCKFILE_EVIDENCE.md).

**PQC-052D2A direct manifest boundary:** `parsePackageJSON` now uses the shared bounded duplicate-aware JSON walk before exact-case dependency-section projection. A recognized crypto package with ambiguous scope, unsafe name/version or opaque reference closes the file; no partial direct record escapes. `package-lock.json` remains a separate recorded-version source. Preserve the fixed error, failed coverage and no-algorithm-inference tests when extending D2B; never match a direct request to a nested lockfile copy by name alone. See [ADR 0226](../adr/0226-strict-npm-direct-manifest-projection.md) and the [test guide](../LOCKFILE_EVIDENCE.md).

**Scoped quantum-evidence preview (ADR 0225):** `internal/quantumevidence` consumes only `policyeval.ParseReport`-validated report 1.5 input, enforces exact TLS provenance and emits embedded-schema 1.0 JSON with fixed `NOT_GRANTED` approval. The CLI reads one bounded stable regular file and prints no paths, raw evidence or policy. Do not reuse this unsigned local result in hosted acceptance, PostgreSQL or the BFF; a later signed version needs receiver recomputation. See the [guide](../QUANTUM_POSITIVE_EVIDENCE.md) and real TLS/CLI tests.

**Policy read projection (ADR 0224):** `dashboard_policy.go` selects only accepted scalar metadata under the existing tenant/asset read transaction. `ProjectNativePolicy` rejects inconsistent new decisions and distinguishes historical native from imports; no profile body or decision matrix enters the BFF response. Asset detail 1.4, history 1.1 and comparison 1.1 require `organization_policy`; generated TypeScript and runtime decoding follow the JSON Schema. Do not turn scoped policy PASS into built-in PQC GREEN or compute policy outcomes in React.

**Hosted policy boundary (ADRs 0222/0223):** `execution.PolicyReadRequest` / `LeasedPolicy` 1.0, `postgres.ResolveLeasedPolicy`, `POST /v1/runner/policy` and `worker.HTTPControlPlane.ResolvePolicy` form the lease-bound read path. New job 1.1 requires result envelope 1.1 with policy decision 1.3. The worker verifies the embedded SHA-256 ruleset pin and job/registry policy digests, preflights supported requirements, evaluates the final metadata-safe report and hybrid-signs both. `Store.AcceptHybridResult` reloads the exact tenant profile and `execution.AcceptHybridResultSubmission` recomputes the decision before atomic acceptance. Legacy jobs/results remain 1.0; the lease capability prevents old runners taking new work. See `TestHostedPolicyDecisionSignedAndAccepted` and [ADR 0223](../adr/0223-signed-hosted-policy-execution.md).

Policy-aware HTML now includes **View evaluated policy — exact snapshot**. New result 1.2 captures the definition used, not the latest file; older results state when it is unavailable. Treat full policy text as internal information. See [policy guide](../POLICY_REQUIREMENT_EVALUATION.md).

Selected local policy checks now appear directly in report.html, with policy version, required/observed values and explanations. See [policy report guide](../POLICY_REQUIREMENT_EVALUATION.md). Built-in assessment stays separate; local sidecars are not imported into hosted history, while accepted hosted decisions have the distinct minimized view above. Multi-policy composition remains open.

Normal repository scans can now use an explicitly digest-pinned local policy; see [selection guide](../POLICY_REQUIREMENT_EVALUATION.md). Local file selection is not organizational approval, and policy sidecars are not yet persisted with scan history.

Local policy requirement testing is now executable: see [policy preview guide](../POLICY_REQUIREMENT_EVALUATION.md). It reads saved artifacts only; PASS is not posture approval, activation or signature verification.

**Assessment update:** See [corrected assessment and reports](../ASSESSMENT_AND_REPORTS.md). New native reports use schema 1.5/evaluator v2; review receiver compatibility before rollout, preserve history and rescan old approvals. Organization-policy registration is still not uploaded-policy execution.

D1's npm lockfile adapter projects exact case-sensitive fields into fixed lock-entry CBOM types; never copy URLs, integrity/script content or target-controlled algorithms/authority fields into results. Keep duplicate/type/path/size/depth/cancellation tests, no-partial-result failure and deterministic version ordering. The source scanner must delegate lockfiles to this adapter. See ADR 0216 and [local checks](../LOCKFILE_EVIDENCE.md).

C3's [acceptance checkpoint](../SCANNER_ACCEPTANCE_CHECKPOINT.md) explains the existing real-scan-to-React harness and its limits. The backend response is real; React renders captured bytes through a test transport. Do not relabel this as released-worker acquisition, authentic artifact-pin verification or a live browser session.

C2B's native local-wrapper analyzer is intentionally one-hop and shape-bounded: one plain parameter, one returned RSA primitive and one visible top-level literal caller. It records local-call provenance/caller line and leaves strong traces review-only because external callers are not covered. Do not generalize this into function-wide value certainty. Mutation, multiple callers, decorators/async, expressions, nested/cross-file calls and caps must fail to unknown. See ADR 0215 and the positive/negative/budget tests.

C2A adds native Python direct RSA/EC function-import bindings with a 64-candidate cap and file-wide ambiguity rejection. Rule-specific facts preserve only bounded literal key_size keywords; public exponents, expressions and multiple-call lines cannot invent size. Python v2/matrix 1.3.0 and classical profile 1.3.0 label the changes. Keep fallback and wrapper gaps explicit; see ADR 0214.

C1B registers `aes-block` and `gcm-block` in CryptoDB 1.6.0 with GRAY PQC evidence. Go AST v3 requires exact imports and never treats constructor coexistence as dataflow proof. Classical profile 1.2.0 leaves unknown mode/block for review while retaining short-tag rejection. Preserve these boundaries when adding future linkage/key-size analysis; see ADR 0213. Corpus 1.3.0 intentionally introduces generic AES into the desired vocabulary.

PQC-052C1A adds an optional `detector.RuleFilter` for Go RSA/DSA. Preserve exact import/shadow checks and use only returned rule-specific facts for matching/evidence; never reattach unrelated same-line text. `go-ast-v2` and matrix 1.1.0 distinguish new evidence. Lexical fallback is not import-verified. AES mode work remains C1B; see ADR 0212.

PQC-052B2D adds `TestRepositoryShapedGroundTruth` and `testdata/repositories.json`: three original Go/Python/JavaScript multi-file layouts executed only as scanner inputs. Desired findings/parameters are separate from observed checkpoints; the Python cross-module key size remains unresolved. Keep per-file matching, unexpected-evidence checks, path/count/size bounds and native/non-cgo validation. These scenarios are outside the 39-case JSON metrics and do not replace independent review or representative-repository qualification.

PQC-052B2C resolves the B2B metadata questions: preserve Python's version operator, use Maven's default `compile` scope, and leave explicit scopes unchanged. Quality corpus is 1.2.1; measurement schema is 1.2.0. Preserve separate declaration metrics, null denominators and incomplete source coverage. Seven test-only certificate/TLS scenarios use in-memory signers/transport and public PEM, never serialized private keys; they are not additional JSON corpus samples. See [measurement definitions](../SCANNER_QUALITY.md) and ADR 0211.

PQC-052B2A corpus 1.1.0 adds two embedded licensed Go examples. Preserve `internal/scanquality/public/go/` revision/license notices and source-kind labels; expected public call locations are authored separately from observed baselines. Do not execute fixtures or interpret six successful example detections as ecosystem qualification. See ADR 0209.

Choose checks using [risk-based validation](../TESTING_STRATEGY.md). Scanner-only changes do not require unrelated dashboard/browser suites locally; shared contracts and browser-visible changes do. GitHub still runs broad CI until the tracked change-aware workflow is implemented.

Use `make test-scanner-quality` for PQC-052B1 native/non-cgo measurement checkpoints and `go run ./cmd/pqcscan-quality` to inspect per-profile results. Author expected observations from source intent before running; never generate the oracle from scanner output. Review any checkpoint change, including improvements. Missing parameters count against accuracy; untested profiles and zero denominators remain explicit. See [quality definitions and defects](../SCANNER_QUALITY.md).

PQC-052A capability changes require updating `internal/supportmatrix/matrix.json` and regenerating `docs/SCANNER_SUPPORT_MATRIX.md` with the capabilities command; source/test/version/extension drift tests run with the package suite. Claims are bounded and unmeasured until PQC-052B. Python uses module-backed `go-tree-sitter`/Python grammar under cgo with no OS-specific paths; non-cgo fallback remains explicit. Native Python CI tests must run rather than skip. See ADR 0207.

For PQC-026A/B, follow [cryptographic policy design](../CRYPTOGRAPHIC_POLICY_DESIGN.md) and ADR 0206. First separate reusable typed evidence normalization from policy evaluation; prove execution of the exact selected profile rather than echoing its job reference. Preserve explicit unknown/error/applicability semantics, deterministic context/time, tenant boundaries and original assessments. Authentication and cryptographic policies are separate contracts. These are implementation requirements, not an existing customer-profile evaluator.

ADR 0204 adds `internal/webdirectruntime`; ADR 0205 adds its explicit `NewAuthenticatedGateway` constructor without weakening `New` direct mode. Never infer gateway identity from headers. Gateway delivery must prove TLS 1.3 client-certificate trust, exact plane-specific SPIFFE and pinned SHA-384 leaf identity before binding request-local gateway context. Supply exact production provider/readers/governance sources, the restricted app DB and transferred D4A store; the constructor creates all D2/D3 stores and rejects injected alternatives. Preserve app-role preflight, frozen adapter wrappers, user/admin cookie namespaces, fresh post-create Bind time, joined D4B readiness, bodyless/cookieless probes, one-shot lifecycle and terminal Vault destruction. Run `make test-web-direct-runtime`, `make test-web-gateway-runtime` and `make postgres-test`. See [Direct web runtime](../DIRECT_WEB_RUNTIME.md) and [Authenticated gateway and matched web packaging](../AUTHENTICATED_GATEWAY_AND_WEB_PACKAGING.md).

ADR 0203 adds `internal/webcustody`. Compose D4B only from an exact D4A profile plus the production D2/D3 stores; do not accept tenant/reference/material input in the cycle. Preserve profile-first checking, both-ledger attempt after one ledger failure, zero-pending result validation, immediate readiness closure, serialized cycles, current-profile recheck, frozen profile-age contract and bounded cancellation/backoff. Status/events must remain free of tenant, reference, material, counts and raw errors. Run `make test-web-custody-supervisor`. D4C owns listener/runtime construction; do not register a route here.

ADR 0202 implements `internal/materialcustody/vaulttransitkv` for both D2 and D3 material contracts. Call `Preflight` before use and keep readiness closed unless the exact `aes256-gcm96`, non-exportable/non-backupable Transit key and one-version CAS-required KV profile verify. Supply only the reviewed TLS 1.3 certificate-authenticated transport; never add a static token, plaintext loopback mode, arbitrary path/decrypt/list API or fallback. Preserve canonical full-authority AAD, create-only writes, strict own-envelope decoding, D2 delete-before-decrypt at-most-once semantics and D3 decrypting validation. Register any algorithm/profile change in `internal/cryptoagility` before code. Run `make test-web-material-custody`; see [Vault web material custody](../VAULT_WEB_MATERIAL_CUSTODY.md).

ADR 0201 defines D3. Production BFFs must select `sessioncustody/production.Store`, whose scope exactly matches D2 and the configured organization/plane/origin/provider. Never implement production `TokenCustody` by storing bodies in PostgreSQL, browser storage or process fallback. External adapters implement `SessionTokenMaterialCustody` and must enforce the complete safe authority. Preserve authorize-before-put, active-session-verified Bind, bind-before-cookie, BOUND-only validation/load, session-revoke-before-delete, exact-reason cleanup, 30-second abandoned-bind reconciliation and fail-closed rotation. Loaded bundles must match stored token type/sorted scopes/expiry. Keep migrations 084-085 forced-RLS/indexed, authority-immutable, lifecycle-only UPDATE, app no-delete and audit-coupled. Run `make test-session-token-custody` and `make postgres-test`; test material custody is not provider qualification.

ADR 0200 defines D2. Use `webaccess.AuthenticationIntentMaterialCustody` only behind `authintent/production.Store`; never serialize `AuthenticationIntentMaterial` into PostgreSQL, JSON, logs or audit. A production ledger and custody adapter must have distinct production descriptors and exact immutable scope. Preserve authorize-before-put, READY-only claim, claim-before-take, one-use take, no-cancel bounded cleanup and expiry reconciliation. PostgreSQL implementations must keep migrations 082/083 append-only, forced RLS, immutable authority, lifecycle-only UPDATE, app no-delete and matching audit. Production BFF configuration must match the store's organization/plane/origin/provider exactly. Run `make test-authentication-intent-custody` and `make postgres-test`; a fake production-class test adapter is evidence of contract behavior, not external custody qualification.

ADR 0199 adds `internal/webdelivery` as the only D1 composition for the future direct public/private ports. Supply fully constructed handlers and TLS configurations; do not let the package read secrets, select tenants/providers or trust proxy headers. Preserve the exact `production_user`/`production_admin` profiles, distinct addresses/origins/leaf certificates, TLS 1.3, Host checks, cross-plane route/cookie closure and pair lifecycle. Add every private provider route to `IsProductionProviderPath` so it cannot bypass `ProductionProviderBoundary`. Run `make test-web-delivery`. D2/D3 custody and D4 executable/gateway composition must remain separate adapters rather than conditional shortcuts in this package.

ADR 0198 requires B4D production compositions to wrap the complete private provider mux with `NewProductionProviderBoundary` and use `NewProductionProviderIngressAdmission`. Do not mount individual routes outside the wrapper. Preserve fixed operation classification, current session reauthorization, RLS rate rows, 2-30 second outer deadline and callback GET exception; callback POST remains admitted. `RetainProviderHistory` is an administrative-DSN function, not a `Store` method or browser API. It uses only fixed table/key names, server time, bounded batches and safe stage errors. After frontend changes, the pinned container must pass Chromium, Firefox and WebKit through `test:admin:supported-browsers`; Playwright engines do not establish native vendor support.

ADR 0197 adds `internal/providertestsource.Resolver`. Production compositions must pass the same resolver object as the `BrowserProviderTestSource` admitted by `NewProductionProviderBrowserStore` and to `providertestflow.NewProduction` or `directorytestflow.NewProduction`. Its fixed production sources receive only a secret-free exact binding and must return the same binding plus a short-lived authority and matching authenticator. Never accept source names, callback, trust, credential reference, tenant, plane or proof fields from the browser. Never implement direct `TestProvider` execution; interactive flow must claim durable authority first. The production HTTP constructors register handlers only and do not satisfy private-network listener or live-provider qualification.

ADR 0192 makes browser-governance and provider-test adapter class part of deployment authority. Evaluation code must call `NewBrowserGovernance` with evaluation-class sources. Production must call `NewProductionBrowserGovernance` with four distinct production-class descriptors, then `NewProductionProviderBrowserStore` with a fifth non-colliding production-class test source; wrong-class, duplicate, typed-nil or missing identities close. Policy and approval are separate interfaces. Required approval re-resolves the exact group and fresh approver grant. Implementations must honor the five-second context and must not derive descriptor, tenant, subject, group, policy or approval from browser data.

ADR 0193 implements `ProductionAdministratorGrantSource` and `ProductionBrowserSessionCustody`. Preserve canonical operation-time input, forced-RLS current binding/candidate/group checks and exact external request fields. Managed local accepts only `PostgresManagedBrowserSessionSource`; external custody uses `SelectTokenCustody` in production mode by the stored adapter name. A nil external grant resolver is valid only for managed-local-only operation and must deny after external cutover. Never infer grant from `roles_json`, load token bodies for validation, or add a fallback adapter.

ADR 0194 adds migrations 075-076 and durable readers; ADR 0195 adds migrations 077-078 and the only supported authoring path. `UpsertOrganization` keeps two version-1 baseline rows/audits atomic and idempotent. `ProviderBrowserStore` serializes immutable proposal/approval/apply/initialization with advisory locks, never table updates. Always recompute `BrowserPolicyDigest`, bind approval to exact proposal/actor/command/current policy/time and use `ProviderPolicyHandler` only on the private mux. Do not create a generic settings writer, accept tenant/actor/approval from JSON, bypass target-session safety or let proposed policy authorize itself. Evaluation PostgreSQL readers are explicitly evaluation-class and cannot enter production construction.

The generated frontend contract comes from `docs/openapi/provider-policy.openapi.json`; run `npm run api:admin:policy:generate` after intentional contract changes. This domain is authentication governance, not CryptoDB/posture policy, and introduces no OPA/Rego execution.

ADR 0196 and migration 079 add exact-current active filtering, semantic duplicate reuse, append-only actor withdrawal and a bounded derived history projection. Keep the existing active endpoint compatible, derive lifecycle status on the server and never implement edit, reset or cancel as policy or proposal deletion. Withdrawal and activation must share the tenant advisory lock so only one terminal outcome can commit.

ADR 0191 adds the private informational runtime-status contract. `ReadProviderRuntimeStatus` must repeat current administrator authority, reload the exact forced-RLS candidate and return only candidate/profile/version, availability and safe timestamps. Do not expose `SourceID`, configuration digest, endpoint, raw errors or credentials. The React client must validate every field and disable transitions on loading/error/unavailable. Never pass status into a mutation: ADR 0190 independently resolves fresh capability inside the serializable cutover.

ADRs 0181/0182 add `internal/identityprovider/directory` and the generic `LDAPTransport`. It returns only after LDAPS/StartTLS verification, resolves exact CA/service credentials through separate interfaces, honors size-limit-two/no-referral user lookup, performs bounded stable group-UUID lookup, exposes fresh security state and closes after each authentication. ADR 0189 adds exact mixed-endian GUID, binary SID, required account-state and capped `tokenGroups` interpretation behind the same connection. The exported constructor still rejects Active Directory and simple bind returns no channel-binding evidence. Adapters must not log `Attempt.Login`, retain password material, return raw LDAP errors or add endpoint/provider fallback. Run `make test-directory-identity` for cloud-free/race tests, `make test-openldap-directory` for generic LDAP and `make test-samba-directory` for isolated AD-shaped compatibility.

ADR 0186 replaces the external root wire dependency with the source-pinned `internal/thirdparty/go-ldap-v3` subset derived from go-ldap 3.4.14. Its bind surface contains only non-empty simple bind; NTLM, MD4, DIGEST-MD5, GSSAPI, anonymous/unauthenticated bind and unrelated write/password-change code are absent. Only reviewed files inside the governed directory adapter/tests may import it; the offline gate carries the exact allowlist. Its simple-bind API briefly requires a Go string during request encoding, so callers must preserve the existing custody callback, synchronous operation and no-retention/no-log boundary. Run `make test-directory-dependency-profile` after any directory or dependency change. A fork refresh requires complete upstream diff/license/checksum review, the dependency/symbol gate, real OpenLDAP and Samba regression, and vulnerability review; never copy upstream `bind.go` wholesale.

ADR 0183 adds the LDAP candidate configuration union and migrations 071/072. Preserve nested `directory.schema_version`, profile-disjoint fields, exact old federated JSON/digests, nullable SQL scanning, forced RLS and Active Directory rejection. Run the generated OpenAPI checks, frontend component/browser tests and the PostgreSQL provider-management lifecycle. Do not add a password to `providermanagement.Configuration`, OpenAPI `Configuration`, candidate columns or generic mutation bodies; ADR 0184 keeps credential testing in a separate memory-only form contract.

ADR 0184 implements that separate form through `internal/directorytestflow`, `DirectoryProviderTestHandler` and migration 073. Preserve the exact seven-field URL-encoded parser, 4 KiB/1,024-byte limits, mutable-body clearing, zeroable password, server-derived `directory-source-sha3-384-v1`, durable claim-before-bind, exact candidate-to-adapter comparison and proof-only save retry. Persist only stable UUID/group kinds and timestamps. Do not log the login, body, peer address or provider errors; do not route LDAP through generic `execute/test`; do not permit activation before a login/session route is qualified. `make test-openldap-directory` now includes the real-wire coordinator proof test.

ADR 0185 adds `internal/directorylogin` and the evaluation handlers. Preserve exact active-route and adapter matching, stable-fact-only governance, USER/ADMINISTRATION role separation, distinct route/cookie names, one-use form binding, safe parser, per-use session authority and no fallback. `RuntimeCapability` is deployment-owned, exact and at most five minutes old; never accept it from browser/tenant input. `postgres.New` must remain deny-by-default while explicit capability construction can authorize cutover. The React control now consumes only the ADR 0191 private status projection; production composition remains open. `make test-openldap-directory` now includes real routed login/session coverage.

OpenAPI generation retains `openapi-typescript` 7.13.0/Redocly 1.34.19 but the root lockfile directly pins and overrides their transitive `js-yaml` to patched 4.3.2. Do not remove that override until the generator's own exact dependency is upgraded and full generation/audit checks pass.

ADR 0180 completes baseline transition controls over existing B3D2 routes. Never obtain expected versions from form fields or build approval evidence in the browser. Preserve full result cross-checks and exact command retries. USER success refreshes; ADMIN success/access loss clears metadata and must not select a login fallback. Run frontend transition tests and the full provider lab; external-provider replacement/restoration parsing is covered by client fixtures, with existing PostgreSQL backend coverage.

Run `make test-provider-full-browser` for the joined real-React/OIDC/PostgreSQL gate. See [Local provider-testing lab](../LOCAL_PROVIDER_TEST_LAB.md) for dependencies and manual mode. The Go test is opt-in under `postgres_integration`; Node receives only disposable inputs over stdin and reports phase/path/status diagnostics without credential/query values. The lab injects one completion failure and controlled expiry, retaining production contracts but not claiming production fixture governance.

Compose `providertestflow.NewEvaluation` with the real PostgreSQL browser backend and an exact candidate authenticator resolver, then mount the isolated `NewPrivateProviderTestMux` with private static UI. Pin the resolver's callback to `/admin/provider-test/callback`. Start accepts the strict Test command; completion accepts only URL-encoded code/state under current session/CSRF. Never deserialize a proof from the browser. Migration 070 commits the trusted original-proof digest, normalized test record and B3D2 receipt atomically. See ADR 0178 for original verification time versus record time and save-only retries.

ADR 0177 adds guarded `BeginProviderTestAttempt`/`ClaimProviderTestAttempt` to the PostgreSQL browser workflow. Supply a strictly parsed test command and server-generated OAuth-state digest at start; callback claim requires matching raw state plus the original current session/CSRF and command. Never perform provider exchange until claim commits. Raw intents need separate approved custody; claimed state grants no test success, and verified completion must still connect to B3D2.

ADR 0176 adds `providermanagement.VerifyTestCeremony`. Supply only a server-resolved candidate, its exact configured authenticator and an exclusively claimed ceremony, with `Intent.RequestID` equal to the test ID and whole-second UTC test time. Resolve trust/custody/callback configuration before calling it. It projects verified facts but neither authorizes administrators nor persists/claims ceremonies. Integrate durable retry and B3D2 handoff before registering browser routes.

B3D3's `web/apps/provider-admin` workspace is separate from the public dashboard. Generated read/mutation types and runtime validation are both required. Create uses B3D2 confirm/execute through a closure-held bearer; never expose it in component props, logs, JSON bodies or storage. `crypto.randomUUID()` is registered only for idempotency. Trust/custody references follow ADR 0175. Test/Enable/Rollback and private Go composition remain unfinished.

For migration-065 compatibility, follow [ADR 0172](../adr/0172-provider-migration-065-backfill.md). Do not expand the pinned exception into a generic checksum bypass. `make postgres-test` includes an isolated upgrade regression that requires administrator `CREATEDB` privileges and removes only its own generated database.

Wire provider mutations through the [guarded workflow](../PROVIDER_BROWSER_WORKFLOW.md), not raw store primitives. `BrowserGovernance` requires independent current group, live custody and current policy/approval sources. Never substitute stored role text or a client evidence ID for those sources. The private handler requires exact TLS/Host/Origin, session/CSRF, deadlines and one-use command-bound confirmation. Production source implementations remain B4.

ADR 0190 makes `NewWithProviderRuntimeCapabilities` mandatory for every external enablement and any rollback that restores an external provider. Implement schema-1.1 sources as deployment metadata only: return the exact OIDC, SAML-brokered or LDAP runtime profile for the candidate/plane/version/SHA3-384 configuration digest and honor the five-second context. Never derive capability from candidate JSON, test proof, provider response, browser state or target content. `postgres.New` must remain fail-closed. Exact receipt replay must stay ahead of source resolution, and a failed resolution must not modify candidate, binding, session, receipt or audit state.

Provider route and browser-authority reads now use repeatable-read snapshots. A local route must match the binding's exact version; external authority must match an active candidate and administration binding. The managed-local domain branch rejects new operations after external admin cutover. Keep these checks in shared persistence, not only the HTTP client. External-group/custody and replay review remain open.

- **Audience:** contributors, integrators, plugin/provider authors, security reviewers, and release engineers
- **Applies to:** source `0.100.0`
- **Status:** Built development guide
- **Last reviewed:** 2026-09-09

## Before changing the product

Read [Project charter](../PROJECT_CHARTER.md), [Status](../STATUS.md), and the repository `AGENTS.md`. Then read the relevant [HLD](../HLD.md), [LLD](../LLD.md), [Threat model](../THREAT_MODEL.md), [Traceability](../TRACEABILITY.md), schema, operations guide, and ADRs.

The core invariants are:

- only deterministic, versioned policy decides cryptographic posture;
- incomplete or untrusted evidence cannot become GREEN;
- private-key bodies and secrets never enter the platform;
- discovery is read-only and remediation is a separate future trust boundary;
- tenant, actor, policy, owner, provider, credential, and network authority come from authenticated governance state;
- strict schemas, bounded inputs, provenance, replay/idempotency, forced RLS, and closed errors are preserved;
- local/cloud-free behavior remains first class;
- all product cryptography is versioned and replaceable through the crypto-agility registry.

## Repository map

| Area | Purpose |
|---|---|
| `cmd/` | CLI and deployable process entry points |
| `internal/` | Scanner, policy, API, identity, persistence, workers, providers, and governance packages |
| `schemas/` and `docs/schema/` | Versioned machine and human schema contracts |
| `cryptodb/` | Deterministic cryptographic detection/rule data |
| `config/` and `configs/` | Strict non-secret examples and schemas |
| `deploy/` | Review-first infrastructure and packaging foundations |
| `web/` | React/TypeScript dashboard workspace and tooling |
| `testdata/` | Synthetic fixtures; never real secrets or customer data |
| `docs/adr/` | Architecture Decision Records |
| `docs/qualification/` | Exact live-provider/platform qualification runbooks |

The detailed package and interface map is in [Low-Level Design](../LLD.md).

## Build and test

The minimum Go version and optional Tree-sitter dependencies are maintained in the [README](../../README.md). Common gates are available through `make`.

For every change, run the proportional tests plus:

```bash
make test-governance
make test-local
make test-platform-builds
go vet ./...
go mod tidy -diff
git diff --check
```

Persistence, discovery, identity, browser, Kubernetes, signing, and live-provider changes have additional focused gates documented in the repository release-validation skill and [Validation record](../VALIDATION.md). A skipped or environment-blocked test is not a pass.

## Adding or changing a scanner detector

1. Define the bounded evidence and operation semantics.
2. Keep target code inert: never execute, import, resolve, or make implicit network calls.
3. Strip comments where required and avoid findings from documentation/examples unless explicitly governed.
4. Emit normalized findings through existing interfaces.
5. Keep private-key detection marker-only; never parse or fingerprint private material.
6. Add positive, negative, comment, malformed, oversized, path-containment, and secret-canary fixtures.
7. Update the [README scan guidance](../../README.md#setup-and-use), [CryptoDB rules](../../internal/cryptodb/rules.json), [report schema](../schema/report.schema.json), and coverage behavior.

## Adding a policy or standard

Policy must remain deterministic, versioned, immutable, explainable, and separate from AI. Define precedence, effective dates, thresholds, unknown behavior, exceptions, and migration compatibility. Ambiguous evidence becomes review/GRAY, never GREEN. See the [policy-profile schema](../schema/policy-profile.schema.json), [ADR 0035](../adr/0035-immutable-organization-policy-profiles.md), and [ADR 0034](../adr/0034-operation-aware-classical-policy.md).

Organization or regional policy composition is planned; do not encode one customer’s mutable policy directly into scanner logic.

## Adding a provider adapter

Implement behind the existing provider-neutral contract. Pin the exact provider class, authority, endpoint, algorithm, purpose, identity, tenant, and response. Do not add fallback from a secure provider to file or memory custody. Keep credentials outside configuration and reports. Add substitution, wrong-tenant/role, expiry/revocation, replay, malformed/oversized response, provider outage, cancellation, and secret-canary tests.

For cryptographic providers, register the product use in `internal/cryptoagility` with algorithm-labelled profile, authority source, replacement boundary, migration plan, and downgrade closure. See [Key management and KMS](../admin/KEY_MANAGEMENT_AND_KMS.md).

### Identity-provider management contract

Source 0.100.0 includes `internal/providermanagement` as the shared domain boundary and `postgres.Store` plus migrations 059-063 as the durable boundary for later OIDC and SAML 2.0 configuration. Private browser and approved automation adapters must call the same `Service`; neither may create a second provider lifecycle or write provider tables directly. Construct `Authority` only from a currently authenticated, revalidated organization-administrator principal. Never deserialize tenant, actor, role, credential version, lifecycle version, or revocation authority from the request body.

Provider-specific test adapters implement `Tester` and return only `TestProof`. Raw authorization codes, ID/access/refresh tokens, SAML assertions, passwords, client secrets, cookies, and private keys cannot cross that interface. Persistence implements `Store`, repeats tenant and actor checks in the same transaction, verifies exact idempotency and expected versions, and returns data that the service validates defensively. Optional policy facts remain server-stored `PolicyEvidence`; clients submit only its opaque safe identifier.

Run `make test-federated-identity` and `make postgres-test`. ADRs 0165-0171 are authoritative. Private provider reads use `ProviderManagementHandler` and `AuthorizeProviderRead`; never register them on the public mux or pass cookie bodies into domain authority. Mutations require the separate one-use intent boundary in B3D2.

## Changing persistence or APIs

- Add an append-only checksummed migration; never edit an applied migration.
- Preserve organization-bearing keys, forced RLS, restricted grants, immutability, and actor audit.
- Version transmitted/stored schemas and define compatibility intentionally.
- Reject unknown fields, mixed authority, changed idempotency content, and ambiguous legacy behavior.
- Update OpenAPI, generated/static contracts, negative tests, operations documentation, and migration/rollback guidance.
- Browsers, workers, and collectors access PostgreSQL only through authenticated application boundaries.

## Frontend development

The browser is a presentation client over bounded authenticated BFF routes. It never computes posture, connects to PostgreSQL, runs scanners, selects tenant/policy/provider authority, accepts secret bodies, or caches evidence offline. The selected stack and boundaries are documented in [Frontend architecture](../PQCSCAN_FRONTEND_ARCHITECTURE.html). Use the protected local environment in [Local web dashboard](../LOCAL_WEB_DASHBOARD.md) for manual evaluation.

## Documentation and completion

Follow [Documentation standards](../DOCUMENTATION_STANDARDS.md). A slice is complete only when code, schemas, migrations, tests, threat boundaries, audience instructions, status, traceability, TODOs, changelog, validation, and architecture agree. Use charter status vocabulary and record limitations separately from completed implementation.

## External references

- [Go documentation](https://go.dev/doc/)
- [PostgreSQL documentation](https://www.postgresql.org/docs/current/)
- [OpenAPI Specification](https://spec.openapis.org/oas/latest.html)
- [CycloneDX](https://cyclonedx.org/)
- [SARIF 2.1.0](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)

External standards inform implementation; PQCScan’s versioned contracts and ADRs remain the product authority.
