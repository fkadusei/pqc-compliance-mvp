# ADR 0238: Neutral unresolved Java/JCA factory inventory

Date: 2026-10-02
Status: accepted for PQC-052C7A; local sample evidence, not ecosystem qualification

## Decision

The default repository engine wraps both Java parsers in a shared data-only
factory admission boundary. Exact explicitly imported or fully qualified
`javax.crypto.Mac.getInstance` and `javax.crypto.KeyGenerator.getInstance` calls
emit separate neutral rule families. Generic MAC is not presumed HMAC; key
factory presence does not prove AES, key generation, entropy or runtime success.
Only the reviewed literal HmacMD5/HmacSHA1/HmacSHA256/HmacSHA384/HmacSHA512
one-argument forms retain the existing HMAC finding, without a duplicate generic
finding. Other literal algorithms and provider overloads remain unresolved here.

The new facts contain only canonical callee, `<unresolved>` and a fixed
`factory-observation` marker. Arguments, expression names, provider values,
credentials and key bodies are never emitted. Rule-specific fact views separate
the two neutral families from unrelated same-line calls and parameter extraction.
The repository requires exact Java v3 admission for these rules; marker-looking
text in another language cannot mint Java observations. Source-file CBOM entries
use explicitly unknown labels, never invented library declarations.

Simple names require one exact import. Wrong/duplicate imports, wildcard imports,
local type/value/type-parameter conflicts and a shadowed `javax` root close
admission. A source declaring the JCA package and a lookalike type cannot claim
the fully qualified framework name. File-wide conflict denial is conservative;
this is not a compiler/classpath or whole-program resolver. Static imports,
inherited members, generated sources, reflection and runtime providers are not
newly resolved. Same-rule calls on one line coalesce under the existing location
contract; the six-site sample has six distinct locations.

Admission has a 2-MiB source ceiling, 1,024 call-start ceiling, 16-KiB factory-call
ceiling and 256 delimiter-depth ceiling. Unicode preprocessing, unsafe syntax or
budget overflow rejects file inspection through the existing fixed parser error
and failed coverage, rather than silently declaring a clean file. Inputs remain
read-only; no compilation, wrapper, Maven, dependency or network access occurs.

CryptoDB advances to **1.8.0**, default Java detector labels to **v3**, support
matrix to **1.12.0**, and built-in classical profile to **pqcscan-1.6.0**. Both
neutral families deterministically retain PQC/classical/standards GRAY,
REVIEW_REQUIRED and UNKNOWN/LOW operation. There is no algorithm compliance
approval or new product cryptographic primitive. Existing report/job/result
schemas, database, tenant authority and source version 0.100.0 are unchanged.
Historical reports are immutable; an existing digest-pinned hosted job must not
silently use the new rules bytes. Deploy matched scanner/receiver rules and
create newly governed jobs for the new digest.

## Evidence and remaining work

The unchanged licensed Java OTP snapshot and separately authored oracle now match
six neutral observations (four MAC, two symmetric-key factories), zero extras,
four source-file CBOM entries and zero recognized library declarations in both
native/non-cgo modes. Original incomplete coverage and all-GRAY posture remain.
No desired anchor, source byte or role denominator was changed to fit output.

Native/fallback tests cover exact and conflicting imports, shadows, qualified
lookalikes, inert text, bounded/malformed source, defensive facts, same-line
isolation and real JSON/HTML canary absence. Bounded fuzz and proportional gates
are recorded in VALIDATION.md. No independent review, representative threshold,
native customer-platform or Java ecosystem qualification is claimed. Initial
fuzzing also reproduced an existing nil callee-node crash in native Java; a nil
guard and retained generated regression input fix it before fresh gate runs.

**PQC-052C7B** next traces reviewed local constants/wrappers and typed receiver
configuration. The benchmark's explicit `init(512)` remains a separate source
configuration anchor, not inferred generated-key strength. Computed size,
digest suffixes, OTP digits and public test vectors cannot invent key properties.
