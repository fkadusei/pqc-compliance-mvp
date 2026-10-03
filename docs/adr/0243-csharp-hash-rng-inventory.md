# ADR 0243: C# hash factory and cryptographic RNG inventory

Date: 2026-10-03
Status: accepted for PQC-052C8B; ecosystem qualification remains open

## Decision

Extend the existing bounded C# projection/receiver checks rather than introduce
a compiler, runtime collector or new dependency. Inventory MD5/SHA-1/SHA-2 and
generic HashAlgorithm factories; RNG Create/Fill/static GetBytes and selected
local/parameter/using GetBytes/GetNonZeroBytes. Factories are not operations.
Record public declared selectors, never key/buffer values, lengths as entropy,
implemented DRBG, runtime execution or safe-purpose approval.

API basis: [Microsoft SHA256 factory](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.sha256.create)
and [RandomNumberGenerator](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.randomnumbergenerator).
Framework-version/platform qualification is separate from these API references.

## Admission, uncertainty and compatibility

Explicit namespace/qualified/alias ownership plus local-type/root/namespace
conflict closure precede fixed per-rule facts. Reuse C8A's token, method, binding,
scope, mutation/escape and resource bounds. Selected var RNG factory initializers
are admitted without guessing their implementation. Wrong namespace, inert text,
spoofed markers, incompatible arity and unresolved receiver proof cannot acquire
generation assurance. Existing parser-admitted unresolved RNG receivers stay
UNKNOWN/LOW. General-purpose Random is not promoted to cryptographic RNG.

Hash selectors remain UNKNOWN/LOW operation, with known MD5/SHA-1 selections
flagged by the enforced security-use profile. This is source-risk triage, not
proof that an unreferenced factory executes or serves cryptographic integrity.
[NIST SHA-1 transition](https://www.nist.gov/news-events/news/2022/12/nist-retires-sha-1-cryptographic-algorithm)
supports migration review; no blanket non-security-purpose claim is inferred.
Modern hash and RNG observations remain GRAY/review without sufficient evidence.

Per-rule isolation and opaque arguments prevent hash/HMAC/RNG cross-attribution.
Co-located factories do not share scalar digest/key properties. A closed safe
weak-selection label survives metadata-only pruning, as do declared single-hash
labels and factory/candidate Use. Re-evaluation must not erase a weak verdict when
raw semantic facts are removed. No raw source/key/buffer identifier is needed.

C# wrappers v4, rules 1.11.0, matrix 1.16.0 and classical 1.9.0 identify new
interpretation. Source 0.100.0/report 1.5 remain compatible; no schema/database,
identity/authority, network, cryptographic-use or dependency changes. Historical
reports remain immutable; old ruleset-pinned profiles require deliberate compatible
registration, not automatic substitution.

## Evidence and limits

The unchanged Otp.NET nine-site oracle now matches all nine in both modes:
three HMAC constructors, one HMAC computation, three SHA factories, RNG factory
and buffer-generation call. Factory operation remains UNKNOWN; key/tag/entropy,
wrapper relationships and requested byte mappings remain unknown. Incomplete
.sln scope keeps PQC GRAY; the newly inventoried SHA-1 factory is classical/
standards RED under the enforced security-use profile. No target is built or run.

All prior guarded public observations remain. Reserved ASP.NET selection grows
six→twelve findings through six additional RNG observations; this is post-fix
holdout evidence, not an independent .NET accuracy rate. Broad tuple conservation
is not approval of false positives. C8C general construction/overload/framework
semantics, C9 cross-language repairs, negative/application breadth and independent
qualification remain open. Nine matches in one historical sample are not complete
language coverage, installed-library validation or production qualification.
