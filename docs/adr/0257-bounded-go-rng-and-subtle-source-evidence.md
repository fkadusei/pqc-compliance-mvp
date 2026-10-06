# ADR 0257: Bound Go crypto/rand-read and constant-time-comparison source evidence

Date: 2026-10-06
Status: accepted for the first independently measured securecookie Go repair;
broader Go qualification remains open

## Context

An independent source-first review of all 14 pinned `gorilla/securecookie`
v1.1.2 files found the scanner's original four HMAC/AES construction
observations true and zero extras, but identified four missing runtime
operation classes. This slice addresses only direct `crypto/rand` reads and
`crypto/subtle.ConstantTimeCompare`; MAC interface computation, CTR streams,
linked IV purpose and an indirect AES factory remain separate work. The
reviewer decision is retained locally outside Git; its source and finding
claims do not become a general Go accuracy threshold or tuning authority.

## Decision

Add two closed CryptoDB rules and exact Go AST admission for:

- unshadowed, exact `crypto/rand.Read(b)`,
  `crypto/rand.Reader.Read(b)` and `io.ReadFull(crypto/rand.Reader, b)`;
- unshadowed, exact `crypto/subtle.ConstantTimeCompare(a, b)`.

Normal aliases are accepted only when the imported path is exact. Dot imports,
function-value aliases, local receiver shadows, wrong arity, unrelated
`math/rand`/third-party lookalikes and invalid-Go lexical fallback cannot
produce these rules. No package loading, target import, compilation, execution
or network access is added. A maximum 1,024 admitted calls per file closes
semantic coverage on overflow. Distinct same-line calls retain independent
ordinal identities rather than being deduplicated by line.

Arguments, buffer contents, keys and enclosing wrapper bodies are opaque.
Only fixed API/role/provenance strings enter facts, evidence, JSON/HTML,
policy and CBOM. Even malformed selected calls mask their arguments without
claiming a valid operation. A call to `crypto/rand.Reader` is source evidence
of an API read, not proof of entropy quality, generated key strength, IV
uniqueness or runtime success. A `ConstantTimeCompare` call is source evidence
of the comparison API, not proof of equal-length checks or correct surrounding
authentication. Both rules remain quantum GRAY, classical/standards review,
and cannot create GREEN or a weak-algorithm verdict.

Version only the new rule-specific Go collector as `go-ast-v5`; unchanged Go
facts retain `go-ast-v4`. CryptoDB 1.22.0, support matrix 1.29.0 and classical
profile 1.20.0 identify new interpretation. Source version 0.100.0, report
1.5.0, job/database schemas, dependencies, tenant/policy/network authority and
historical reports remain unchanged. A rule-pinned hosted job needs deliberate
compatible rule registration; the new rules do not override its authority.

## Evidence and limits

The reviewed `securecookie` tree is pinned byte-for-byte with its original
license and a test-only canonical source hash. Both parser builds now add the
runtime comparison at `securecookie.go:384` and crypto/rand read at `:517` to the
prior four findings, with no new sample extras, no failed files, one
unsupported file and GRAY posture. Synthetic alias/shadow/arity/lookalike,
same-line, wrapper privacy, budget, parser-fallback, policy and JSON/HTML
tests bound the behavior. Unchanged broader corpus answers are retained;
version labels advance without rewriting desired answers.

This is a narrow sample-level repair, not independent approval of the new
detector's complete behavior, Go-wide precision/recall, deployed entropy,
production runtime or cryptographic compliance. Next slices separately
address CTR stream mode and MAC interface computation, with independent
negative examples and explicit source-versus-runtime limits.
