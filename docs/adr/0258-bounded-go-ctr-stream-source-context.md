# ADR 0258: Bound Go CTR stream source context without assuming safe encryption

Date: 2026-10-06
Status: accepted for PQC-052C9G; broader Go and runtime qualification remain open

## Context

The independently reviewed, complete `gorilla/securecookie` v1.1.2 source
tree contains two `crypto/cipher.NewCTR` plus `XORKeyStream` regions at
`securecookie.go:402-403` and `:420-421`. The earlier Go detector reported
neither region. The reviewer scored each constructor plus keystream call as
one logical unit and preserved unknown block algorithm, IV properties,
runtime direction and execution. Source function names `encrypt`/`decrypt`
are context, not cryptographic authority. MAC interface computation and an
indirect AES factory remain separate reviewed gaps.

## Decision

Add one rule-specific Go AST source observation for exact, unshadowed
`crypto/cipher.NewCTR(block, iv)` calls. A constructor receives one finding.
Its fixed role is `ctr-stream-construction-source` unless the immediately
following statement in the **same lexical block** calls
`stream.XORKeyStream(dst, src)` on the exact local variable created by a
one-LHS/one-RHS `:=` assignment. In that narrow shape its single finding is
`ctr-stream-transform-source`; the keystream call is not counted again.
Nested `if`/other blocks are reviewed independently, so securecookie's
conditional decrypt branch can be linked without asserting that branch ran.
Assignment, aliasing, non-adjacent call, nested/ambiguous receiver, function
value, dot import and unrelated package lookalikes do not gain transform
authority. A standalone or invalid-arity NewCTR call cannot prove a transform.

All block, IV, keystream, key and wrapper arguments are masked before generic
fact printing. The selected `XORKeyStream` call is also opaque. A closed,
argument-free fact contains only the fixed API, role, `block=unknown`,
`iv=unknown`, `direction=unknown` and provenance; a strict CryptoDB reader
rejects substitutions. Per-call ordinals preserve distinct same-line
constructors. More than 1,024 selected Go source calls fails file coverage.
Malformed-source lexical fallback has no authority for this rule.

The rule labels the selected **CTR mode** but not its block algorithm; it is
not an AES-CTR assertion. Neither the reviewed IV helper nor input slice is
resolved as safe/unsafe IV provenance by the scanner. A stream transform
source region does not prove encryption rather than decryption, nonce
uniqueness, independent authentication, runtime use, key size or FIPS status.
Classical/standards interpretation is GRAY/review. The current typed report
parameter contract permits GCM/CBC/ECB but not CTR; this slice intentionally
adds no new typed cipher-mode field or schema value. Mode is carried only by
the closed algorithm label/fact until a separately reviewed schema change.

Only this rule receives `go-ast-v6`; previous Go v4 and RNG/subtle v5 facts
retain their detector labels. CryptoDB 1.23.0, matrix 1.30.0 and classical
profile 1.21.0 version the interpretation. Source 0.100.0, report 1.5.0,
job/database schemas, dependencies, tenant/policy/network authority and
historical reports are unchanged. Rule-pinned hosted jobs still require
explicit compatible rule registration.

## Evidence and limits

The pinned public source test now records two CTR source findings in both Go
builds, increasing securecookie from six to eight observations without new
sample extras, failed files or GREEN posture. Exact import/alias/shadow,
same-block/nested-block/mutation, same-line identity, opaque canaries,
malformed fallback, 1,024-call bounds, classical uncertainty and engine
JSON/HTML checks exercise the boundary. Broader synthetic quality cases and
profile counts remain unchanged apart from version labels.

One public library is not a Go ecosystem rate or production qualification.
Future C9H handles MAC `hash.Hash.Write`/`Sum` ownership and logical-unit
conservation; IV provenance, indirect AES/block linkage, other stream forms,
build selection and customer applications remain separate work.
