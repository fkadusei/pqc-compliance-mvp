# ADR 0253: bounded typed WebCrypto source evidence

Date: 2026-10-05
Status: accepted for PQC-052C9D; locally qualified samples, not ecosystem qualification

## Context

The scanner had no owned SubtleCrypto source profile. Generic JavaScript and
TypeScript patterns could mistake an algorithm declaration for an operation or
conflate a key-generation request with an actual key property. The W3C
[WebCrypto API](https://www.w3.org/TR/webcrypto/) assigns distinct method
capabilities to HMAC and RSA-OAEP: HMAC supports sign/verify and RSA-OAEP
supports encrypt/decrypt, while both support generateKey/importKey. The API
shape alone cannot prove provider choice, key contents, implementation, or
successful runtime use.

## Decision

Add a separate `javascript-webcrypto-source` CryptoDB rule and one shared
bounded admission pass before native Tree-sitter or non-cgo lexical parsing.
The pass accepts exact `crypto.subtle`, `globalThis/window/self.crypto.subtle`,
exact `node:crypto`/`crypto` `webcrypto` bindings, and selected immutable
top-level aliases assigned from an owned SubtleCrypto receiver. A TypeScript
type annotation is never sufficient without the owned assignment. Selected
root shadow/reassignment, direct property or method writes, alias escape and
recognized dynamic object mutation close selected ownership. Computed access, arbitrary imports and
cross-file aliases do not acquire authority.

Recognize only generateKey, importKey, sign, verify, encrypt and decrypt.
Closed literal HMAC and RSA-OAEP algorithm names are source selectors. A
SHA-1/256/384/512 hash is retained only when declared in a generateKey or
importKey descriptor; operation arguments cannot establish a key's hash.
Dynamic and malformed selected requests retain UNKNOWN/LOW context. A closed
list of other named algorithms remains with the prior scanner behavior and receives no new
WebCrypto claim. Mask the complete selected call arguments before ordinary
parsing. No key bytes, JWK body, payload, ciphertext, signature, private
material or raw unsupported selector enters a finding.

One finding per call carries an ordinal identity, an argument-free closed fact,
a source-request label and an explicit role. Generate/import remain UNKNOWN/LOW
operations. HMAC sign/verify and RSA-OAEP encrypt/decrypt have only MEDIUM
source-operation confidence. Requested `length` and `modulusLength` are not
reported as actual key bits or security strength. RSA-OAEP requests retain
quantum RED. Declared SHA-1 receives classical YELLOW review; other classical
outcomes remain GRAY without actual key/runtime evidence. The organization
policy evaluator returns UNKNOWN for all positive WebCrypto source-property
requirements, even if a metadata field is forged; explicit deny still fails.
Pruned report metadata must revalidate the closed algorithm/hash label, role,
detector version, quantum flag and typed parameters.

## Bounds and compatibility

Reuse the 2-MiB source limit, 65,536-token/256-delimiter tokenizer and
1,024-call/16-KiB-call budgets. Selected malformed or over-budget source
closes file coverage. The pass has no filesystem, network, dependency or target
execution authority. Both parser modes use the same admission; their unrelated
detector identities stay unchanged. The rule uses JavaScript v5 or TypeScript
v2 only for new WebCrypto observations.

CryptoDB 1.20.0, matrix 1.26.0, classical 1.18.0 and desired corpus 1.3.2
version this interpretation. Source 0.100.0, report 1.5.0 and all persisted,
signed, tenant, execution and network contracts remain unchanged. Historical
results are not rewritten; re-scanning may add source observations.

## Evidence and remaining work

Fresh HMAC/RSA-OAEP JavaScript and TypeScript files yield thirteen separate
owned findings and zero lookalike findings. A four-case separately authored
quality addition measures positive and negative paths in both modes. Same-line
calls retain distinct IDs. JSON/HTML canaries, metadata pruning, shadow,
mutation, malformed, call-count and input-size tests exercise the selected
boundary. The eight unchanged public campaign selections are rerun without
rewriting their historical oracles or tuning against reserved jose. Changes in
unadjudicated reserved-source counts are observations, not accuracy claims.

Template interpolation and escaped identifier spellings gain no new typed
WebCrypto claim. Reflective mutation outside the recognized forms, dynamic
algorithm objects, additional algorithms/methods, arbitrary
same-file dataflow, actual key attributes, runtime behavior, independent
accuracy review and JavaScript/TypeScript ecosystem qualification remain open.
PQC-052C9E addresses OpenSSL next.
