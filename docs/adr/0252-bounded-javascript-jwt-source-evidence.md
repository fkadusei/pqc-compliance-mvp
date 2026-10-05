# ADR 0252: bounded JavaScript JWT source evidence

Date: 2026-10-05
Status: accepted for PQC-052C9C; locally qualified samples, not ecosystem qualification

## Context

The unchanged JSONWebtoken campaign selection had three missing JWS calls in
native mode. Fallback instead reported five algorithm-list/curve-map declarations.
Neither mode provided a dependable source-operation inventory. Token, payload and
key arguments also must not become report content during this repair.

The [node-jws API](https://github.com/auth0/node-jws) distinguishes synchronous
sign/verify from streaming createSign/createVerify factories. Its verify call takes
an explicit algorithm argument and ignores the token header's algorithm. The
[node-jsonwebtoken API](https://github.com/auth0/node-jsonwebtoken) distinguishes a
verification allowlist from a selected algorithm. Its [sign implementation](https://github.com/auth0/node-jsonwebtoken/blob/master/sign.js)
allows a supplied header to override the initial algorithm header. These are
source-request semantics, not proof that a dependency is installed or a call succeeds.

## Decision

Add `javascript-jwt-signature` for .js/.jsx, with one bounded tokenizer/ownership
admission shared by native and fallback parsers. Admit exact top-level imports of
`jsonwebtoken` or `jws` and selected namespace/default/named/destructured aliases.
File-wide duplicate, shadow, write, property mutation, escape or eval/with ambiguity
denies ownership. Do not infer dynamic imports, computed members, cross-file JWT
bindings or whole-program dataflow. TypeScript keeps its explicitly limited legacy
behavior and receives no new ownership claim.

Before other analyzers run, mask complete candidate call arguments while preserving
line structure. Retain only closed method/role/selector/provenance profiles; key,
token, payload, callback and nested-expression contents are opaque. decode/isValid
are masked without emitting cryptographic-operation findings. Preserve separate
identities for separate same-line calls and isolate JWT facts from generic rules.

Recognize only literal HS256/384/512, RS256/384/512, PS256/384/512, ES256/384/512
and none. Dynamic/unsupported selectors become `unknown`, never raw source text.
JWS verify uses argument two; JWS sign uses inline header.alg; createVerify uses
inline algorithm. JWT sign uses inline algorithm unless an explicit header overrides
it; ambiguous headers/spreads/duplicates fail closed. JWT verify's allowlist is not
selected-algorithm evidence. Do not infer the default HS256 choice.

Direct calls carry MEDIUM signing/verification source roles; explicit HS signing
is message authentication, not a public-key signature. Streaming factories and
invalid-arity candidates carry UNKNOWN/LOW operation. Declared digest/padding may
be retained, but no key size, curve, strength, tag length or runtime approval is
inferred. Exact pruned metadata is revalidated against rule/collector/use/label.
Factories cannot satisfy actual-property organization-policy requirements; explicit
prohibitions still apply. Known RS/PS/ES requests retain quantum risk RED; unsigned
none is classical DISALLOWED/RED. Modern MACs, unknown selectors and unknown key
contexts remain GRAY/review. No new source finding becomes GREEN.

## Bounds and compatibility

Admission is bounded by existing 2-MiB files, 65,536 tokens, 64 bindings, 1,024
candidate calls, 16 KiB per call and delimiter depth 256. Malformed/budget failures,
unsupported Unicode preprocessing or JWT template execution close file coverage.
No target code executes and no dependency/network acquisition is added.

CryptoDB 1.19.0, classical profile 1.17.0, matrix 1.25.0 and desired corpus 1.3.1
version this interpretation. New JWT observations use JavaScript native/lexical v4.
Unrelated native JS stays v3; JS lexical v4 also filters inert quoted data and
non-crypto call facts, replacing two independently desired-empty false positives.
TypeScript is unchanged. Source 0.100.0, report 1.5.0, schemas, database, dependencies,
authority and network behavior are unchanged. Historical reports/rule-pinned jobs
are not silently upgraded; compatible hosted registration remains deliberate.

## Evidence and remaining work

The independent 18-call fixture yields two classical RED and sixteen GRAY results;
six explicit asymmetric requests have quantum risk RED, twelve remain quantum GRAY.
Both modes represent sign.js:232 (factory), sign.js:246 (sign) and verify.js:165
(verify) in the unchanged pinned campaign. All selectors there remain unknown and
key strength absent. Five prior fallback declaration false positives are removed
only through exact source-backed adjudication; the historical snapshot stays frozen.
Other campaign locations/counts are conserved. JSON/HTML canaries, metadata pruning,
alias/shadow/escape/arity/selector/budget tests and factory-policy denial are covered.

Full JS/TS library/version/build/runtime and non-author qualification remain open.
Next PQC-052C9D adds typed WebCrypto using fresh development fixtures, not tuning
against the reserved jose selection. C9E and B2G6 remain separate.
