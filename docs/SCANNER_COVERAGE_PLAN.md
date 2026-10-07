# Scanner and asset coverage plan

Date: 2026-09-22. Status: planned scope and acceptance criteria, not new scanner capability.

Accepted planning boundaries are recorded in [ADR 0206](adr/0206-scanner-first-evidence-and-policy-boundaries.md). Customer-policy execution and governance are specified in [Cryptographic policy design](CRYPTOGRAPHIC_POLICY_DESIGN.md); policy registration is not enforcement. This plan is the shared scope reference, not a conversation transcript.

## Execution priority

C9A completes bounded direct Go RSA signature source evidence (ADR 0250), with
four newly represented pinned JWT-Go locations. C9B completes bounded Java generic
KDF/hash factory evidence and common SHA aliases (ADR 0251), representing five
previously missing Spring Security sites in both modes. C9C adds bounded owned
jsonwebtoken/jws requests and streaming factories, representing three pinned
source calls in both modes without guessing selectors/key strength (ADR 0252).
ADR 0253 / C9D adds typed HMAC/RSA-OAEP WebCrypto from fresh fixtures without
tuning against reserved jose or claiming actual key properties. ADR 0254 / C9E
then adds bounded C/C++ OpenSSL RSA allocation/context/configuration versus
generation source roles and removes reviewed lexical exception-message extras.
The first B2G6 preparation adds eight original no-crypto applications and a
blind review manifest. Both modes originally revealed one Python quoted-string
false RED; B2G6B masks that inert text and preserves real calls/closed lexical
coverage. B2G6C1 pins two complete MarkupSafe versions as an untuned negative
holdout, exposing unsupported files and conservative non-cgo f-string failures.
B2G6C has a frozen non-author source-first and Stage 2 review of the pinned
restic v0.19.0 Go/root selection. The review verifies 36 real Go findings in
both modes and records material scrypt/Poly1305/SHA-256 omissions plus
test-only MD5 action-count disagreement. The original scope was misstated:
536 Go plus four root files is 540, but sparse patterns admitted three scanned
CI workflows and one ignored nested README, making 544 files in the actual
input. A separate frozen non-author addendum finds zero direct crypto in those
workflows, one delegated external provenance-signing flow and exact counter
reconciliation for this specimen. Binary/archive fixtures remain excluded;
OpenPGP verification is an in-cell source gap, while TLS configuration and
per-cell thresholds require explicit decisions. Fresh positive applications,
approved customer-representative evidence and independent language/build
variants remain required.

ADR 0259 now makes the exact 544-file restic selection repeatable offline:
per-file source identities, selected reviewer-backed anchors and separate
native/non-cgo observations are regression inputs, not an accuracy threshold.
The frozen workflow addendum has non-line-exact citations needing a separate
reviewer correction. ADR 0260 now offers explicit local-only, bounded
root-relative skipped/ignored identities as a private companion, not as
signed report or hosted UI evidence. Versioned source-role/purpose, hosted
path-disclosure authorization and correct production action counts remain
open.

Full OpenSSL and other language-cell qualification remains open.
Go receiver/alias/dataflow/key/build and
wider .NET/other-language independent qualification remain tracked rather than implied.

C8C4C completes selected nullable/private-readonly source context, retaining
conditional/field uncertainty and closing semantic-budget coverage (ADR 0249).
The C9A and C9B repairs are complete. Wider .NET properties/
DI/cross-file/selector/build/overload and independent qualification remain tracked
under parent C8C4, rather than keeping every further .NET expansion in this slice.

C8C4B adds scoped same-file global/namespace imports and selected type aliases;
conditional/ambiguous directives close, no imports cross unproven project files.
Strict pruned HMAC factory metadata retains weak failure/review (ADR 0248). Next
C8C4C measures selected nullable/local or field receiver context. DI/cross-file/
implicit imports/compile membership/full overloads and qualification remain open.

Current C8C4A adds declared `.csproj` framework tokens only, with conditional/
expression/import/selection/multiple-property warnings and no algorithm or
effective-build approval (ADR 0247). Next C8C4B addresses bounded global using/type
context. Parent C8C4 retains fields/DI/cross-file/async/overload/source-binding and
independent qualification; the public campaign's existing gaps remain visible.

PQC-052B1 established the original 31-case synthetic foundation. The [current quality record](SCANNER_QUALITY.md) has 39 JSON cases, fifteen separately scored synthetic multi-file repositories (eight are no-crypto applications), four earlier pinned whole public Go/JavaScript/Java/.NET candidates, two newly pinned whole MarkupSafe versions from one correlated family, and eight additional selected public-source projects. B2E measured local type-name and fallback string false positives; C4 corrected those bounded cases without changing desired answers. B2F adds file/aggregate/cancellation enforcement and an unapproved [oracle review packet](SCANNER_ORACLE_REVIEW_PACKET.md). B2G1 adds `google/uuid` direct hash use with incomplete coverage; B2G2A exposed native five-miss versus lexical 12-candidate HMAC divergence in `browserify/createHmac`, later narrowed by C6A/B. Non-author adjudication and approved representative samples remain gates before per-ecosystem thresholds.

`PQC-052A` now provides the [versioned support matrix](SCANNER_SUPPORT_MATRIX.md) and capabilities command (ADR 0207). Next are `PQC-052B` measurements and evidence-driven `PQC-052C` improvements. `PQC-043C2B4E` is paused at the merged D4D checkpoint. Provider operations, production configuration/source loading, signed web publication and live qualification remain unfinished; resuming them requires an explicit priority review after the scanner demonstration milestone.

The first milestone combines an honest support matrix, an executable reviewed corpus and repeatable actual-scan results. The matrix must distinguish filename recognition, lexical fallback, semantic API extraction, parameter extraction and measured ecosystem qualification. The current eight language targets do not imply comprehensive ecosystem coverage.

## Repository language expansion — PQC-052H

These are proposed adapters, not supported-language claims. The exact delivery order depends on reviewed fixtures, customer needs and implementation evidence. Narrow new adapters may proceed after the common measurement foundation exists; universal qualification of all existing languages is not a prerequisite for beginning one.

| Group | Language | Proposed initial scope |
|---|---|---|
| Early expansion | Kotlin | JVM JCA/JCE, Bouncy Castle and Android key references |
| Early expansion | Rust | RustCrypto, ring, rustls, OpenSSL bindings and Cargo evidence |
| Early expansion | PHP | OpenSSL, Sodium, digest/password APIs and Composer evidence |
| Early expansion | PowerShell | .NET crypto, certificate/signing commands and TLS settings |
| Follow-on | Swift | CryptoKit, Security, CommonCrypto and Keychain references |
| Follow-on | Ruby | OpenSSL, digest/password APIs and Gem evidence |
| Follow-on | Scala | JVM crypto and Java interoperation |
| Follow-on | Bash/POSIX shell | Bounded OpenSSL, SSH, GPG and signing command interpretation |
| Mainframe track | COBOL, PL/I, JCL and REXX | Cryptographic calls, key references, batch and configuration context |
| Specialist | Ada/SPARK | Reviewed bindings and foreign-function crypto calls |
| Specialist | Objective-C | Security framework and CommonCrypto |
| Specialist | Dart | Reviewed crypto packages and native bridges |

Every adapter requires explicit library/API/version scope, reviewed positive/negative cases, parameter accuracy, missed-detection measurement, deterministic output, resource bounds and private-material exclusion. Configuration sources include OpenSSL, web proxies, JVM security properties, SSH and crypto-relevant build flags.

## Asset coverage inventory

Each future matrix entry must name the collector/version, authorized scope, safe fields, required permissions, evidence class, limits, failures, test evidence and qualification state. These rows describe target scope; existing partial support is identified explicitly.

| Asset family | Objects and evidence | Collection approach and current boundary | Tracking |
|---|---|---|---|
| Source repositories | API calls, operations, parameters and dependencies | Existing bounded adapters/direct manifests; deepen and measure coverage | PQC-052A–F |
| Public certificates and TLS endpoints | Public keys, signatures, validity, chains and protocol evidence | Existing bounded certificate/TLS scanners; qualify each observable property | PQC-004/005, PQC-056 |
| Compiled binaries and libraries | Crypto imports/symbols, identifiers, dependencies, embedded public certificates | Planned static inspection; presence is not execution | PQC-056 |
| Container images and deployed packages | Libraries, settings, public anchors, relevant image layers | Planned bounded filesystem/layer analysis | PQC-056 |
| Databases and data platforms | TLS, TDE/column encryption, functions and provider references | Planned read-only metadata/configuration adapters; no customer row content | PQC-056 |
| Storage and backups | Volume/object/backup encryption, wrapping references, replication/recovery settings | Planned provider/configuration metadata; distinguish protection of data from protection of keys | PQC-056 |
| Network/security appliances | VPN/IPsec, SSH/TLS profiles, public certificates and enabled algorithms | Planned approved exports or scoped management APIs | PQC-056 |
| Load balancers, API gateways and service meshes | Frontend/backend TLS, mTLS, trust bundles and connection-specific evidence | Planned configuration adapters; existing TLS scanning covers only explicitly probed endpoints | PQC-056 |
| Software/firmware signing systems | Signing profiles, public verification material, timestamping and consumers | Planned CI/service metadata and signed-artifact inspection | PQC-056 |
| PKI and identity infrastructure | CA hierarchies/templates, trust anchors, SAML signing/encryption and JWKS public keys | Planned discovery adapters; product login support is not an inventory collector | PQC-033, PQC-056 |
| Brokers and integration platforms | Transport/message protection, keys and client authentication references | Planned configuration/provider adapters | PQC-056 |
| Endpoints and device fleets | OS/application stores, disk-encryption configuration, TPM key metadata | Planned customer-controlled collection/exports | PQC-033–035, PQC-056 |
| Mobile, embedded, OT and IoT | Boot/update trust, device certificates, firmware constraints and crypto APIs | Planned source/firmware/vendor evidence; active probing needs explicit authority | PQC-052H, PQC-056 |
| Mainframes | ICSF references, AT-TLS, public certificates, calls, copybooks and batch consumers | Planned offline exports first; live metadata later | PQC-052H, PQC-032–036, PQC-056 |
| KMS/HSM/Vault and opaque stores | Key algorithm/size/use/state/rotation/exportability, public certificates and opaque references | Planned metadata inventory; product custody adapters are not asset collectors | PQC-032–036 |
| Partner/SaaS connections | External TLS, federation/public verification material and supplier evidence | Existing authorized endpoint/import foundations; dedicated mappings planned | PQC-025, PQC-056 |
| Archived encrypted/signed artifacts | Format/algorithm identifiers, chains, retention and verifier dependencies | Planned approved metadata or bounded public-artifact inspection; no general decryption | PQC-056 |

Cross-cutting targets include standby/disaster-recovery systems, infrequent jobs, historical verification paths and old backups. Inventory both producers and consumers/verifiers. A short observation window cannot establish that an unobserved path is dead or safe to remove.

Evidence concepts to formalize in later schemas: present, declared/configured, runtime-observed, provider-reported, reviewed assertion and unknown. These are design concepts, not newly introduced API enums. They must retain provenance, observation time and scope. Supported algorithms, enabled algorithms and negotiated algorithms are distinct facts. Inspect each TLS hop independently.

## Mainframe acceptance scope

Start from approved source and configuration exports without requiring an installed agent. Qualify fixed-format source, continuation lines, encodings such as EBCDIC with explicit conversion provenance, copybooks/includes, indirect calls, JCL procedures/symbols and multi-job dependencies. REXX orchestration and ICSF metadata need their own scope and fixtures. Preserve unresolved references. Key labels cannot authorize key-token or secret/private-value retrieval. Native authorization and live provider integration require separately reviewed adapters and representative mainframe evidence.

## Sensitive-store collection and approvals — PQC-032–036

Planned requirements: dedicated metadata-operation allowlists, customer-controlled least-privilege provider permissions, workload identity, bounded scope/expiry, cancellation and safe audit. Secret-value reads, private/symmetric-key export, decrypt/sign, rotation, disablement and deletion are prohibited collector operations. Public material and permitted metadata only. An opaque file that cannot safely expose metadata remains explicitly uninspected.

Optional m-of-n approvals apply to sensitive enrollment, scope expansion and selected one-time scans. Routine scheduled inventory may use bounded revocable standing authorization. Quorum size and the initial provider remain undecided. Approval is distinct-person governed authorization, not key-share collection or vault unsealing; it cannot override provider denial. Bind approvals to tenant, operation, target scope, collector/version, permitted fields, destination, limits and expiry. Changed requests invalidate approvals. Revalidate approver eligibility, prevent prohibited self-approval and replay, protect approval-policy/group changes, and preserve expiry/cancellation/audit behavior. Integrate existing PAM/provider approval where appropriate without assuming a vendor-specific feature is portable.

Before implementation, a dedicated ADR must settle authorization state, threat model, provider capabilities, failure behavior and schema. Required tests include cross-tenant denial, changed/expired/replayed requests, duplicate/removed approvers, provider denial, partial collection, audit outage, and unexpected confidential provider fields. No production secret retrieval is a test prerequisite.

## Enhancements retained from design review

- Inventory acceptable cryptography separately from policy failures; preserve all relevant occurrences.
- Provide an evidence drill-down: source, extractor/version, operation/parameters, time, coverage and policy citation.
- Classify production/test/generated/vendor context only with supporting evidence; uncertainty remains visible.
- Summarize repeated algorithms without collapsing distinct keys, certificates or use sites.
- Extend history with introduced/changed/resolved evidence and lost coverage; absence does not prove removal.
- Use PQC-053 for verified relationships, consumers and ownership. Proposed AI edges are non-authoritative; existing citations alone do not prove their claims.
- Use PQC-037–040 for versioned standard export projections and disclosure controls, preserving source inventory and policy separation.
- Keep migration-difficulty estimates and simulation separate from execution. Include consumer compatibility, data retention, hardware/vendor constraints, verify-before-sign rollout and bounded artifact-size tests.
- Optional AI receives minimized authorized context and fixed follow-up operations. It cannot suppress evidence, manufacture coverage, choose collection authority or determine posture.
- Differentiate through measured accuracy, permission previews, first-class coverage, mainframe support, customer-controlled disclosure and traceable decisions. These are product goals, not verified market-uniqueness claims.

## Demonstration acceptance

Run a reviewed portfolio through the real scanner and report expected versus actual algorithms, operations, key sizes/parameters and findings. Include RSA-1024, RSA-2048/3072, ECC signing/agreement, AES-GCM, weak constructions, PQC identifiers, misleading comments/lookalikes and deliberate ambiguity. Report precision/recall and parameter correctness per supported profile; no aggregate may hide an unsupported ecosystem. Repeat scans deterministically, exercise bounds/cancellation and secret canaries, and label incomplete coverage.

Then exercise actual scan → deterministic policy → signed acceptance → PostgreSQL → dashboard. Keep fixture-only UI clearly distinguishable from actual scan evidence. This is a controlled demonstration milestone; production claims still require PQC-052G and the applicable deployment qualification plan.
