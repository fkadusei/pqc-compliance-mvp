# ADR 0248: bounded same-file C# using scope

Date: 2026-10-04
Status: accepted for PQC-052C8C4B; wider .NET qualification remains open

## Decision and measured gap

Replace file-wide regular-expression import/alias admission in the shared C#
inventory layer with bounded token/scope-aware declarations. Existing global
using text was recognized indirectly, but namespace imports could leak into a
sibling namespace, and selected global:: namespace/global alias forms were missed.
Extend selected alias-backed HMAC constructors without retaining key arguments.

[Microsoft using reference](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/keywords/using-directive)
and the [C# namespace specification](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/language-specification/namespaces)
define declaration scopes. Global usings apply to a compilation, not an arbitrary
repository. This collector admits their same-file effect only: project membership,
cross-file imports, implicit SDK/project usings and effective build are unproven.

## Contracts and scope

`csharp_using.go` reuses the existing data-only token/delimiter representation,
not Java type inference or a compiler. Accept exact reviewed namespace imports and
type aliases, optionally global:: qualified, at the compilation head or selected
block/file-scoped namespace head. Selected global directives must be at the
compilation head before ordinary usings. Namespace aliases, using static, unsafe/
generic/escaped/Unicode forms and malformed declarations do not establish ownership.
Sibling namespace bodies do not share local directives; descendants can see their
parent. Duplicate/conflicting aliases and existing type/value/root shadows close.

Conditional using declarations invalidate this file's import authority; conditions
around later source calls do not erase unconditional imports. Both branches may
remain source observations, never evidence of an active build branch. Broken
conditional structure, namespace ambiguity or budget overflow closes import
authority; fully qualified inventory and other existing source candidates retain
their separate handling. Current generic/base source-operation paths are not a
complete C# symbol resolver and remain subject to wider qualification.

Bounds: existing 2-MiB source, 65,536 tokens and delimiter depth 256; at most 64
namespace entries including root, 128 declaration candidates and 64-token paths.
Ancestor visibility is calculated once per ownership query. No cross-file reads,
new filesystem/network authority, target restore/build/execution or project-derived
tenant/rules/credential authority is introduced. Alias/import bodies are not new
evidence fields; output contains only existing closed primitive profiles.

## Metadata regression closure and versioning

A new end-to-end test exposed pre-existing loss of HMAC factory digest/failure
after raw evidence pruning. `csharpPrunedHMACFactoryDigest` accepts only exact v7/v8
native/fallback hmac factory metadata, no raw facts/evidence, UNKNOWN/LOW operation,
one closed digest and every other parameter empty/zero. MD5 retains RED and SHA-1
retains review; no modern/unknown selection gains approval. Wrong collector/use,
additional numeric or operation properties and unknown digests cannot gain authority.
Co-located factories have no coherent scalar digest: exact generated MD5/SHA-1
factory facts produce closed weak/legacy aggregate labels instead. Deterministic
RED/YELLOW survives pruning without assigning properties between calls. Modern
groups remain GRAY; legacy same-line aggregation is not individual-call completeness.

Detector v8, CryptoDB 1.15.0, matrix 1.21.0 and classical profile 1.13.0 identify
this interpretation. Existing v6/v7 construction/request guards remain compatible;
v7/v8 HMAC factory metadata is narrowly preserved. Report/job/database schemas,
source 0.100.0 and dependencies are unchanged. Historical reports are not rewritten;
rescans may change candidate classification. Only baseline version/collector
metadata advances, not authored desired source answers or frozen snapshots.
Rule-pinned jobs require deliberate compatible registration; no immutable profile
or accepted historical result is silently upgraded.

## Limits and next work

The demonstration has four observations: global-alias SHA-256, an explicit
RSA-1024 request, HMAC-MD5 construction and an unresolved sibling-scope hash
candidate. Known failures remain, and uncertain evidence cannot become GREEN.
Existing nine Otp.NET sites and sixteen ASP.NET findings remain represented in
both modes; this is not independently approved ecosystem accuracy.

Next C8C4C measures and improves selected nullable/local or field receiver context
with conservative binding/reassignment closure. Cross-file project binding,
implicit/global propagation, DI, inherited/async/full overloads, configuration DTOs
and independent representative-platform qualification remain parent C8C4 work.
Legacy same-line HMAC factory aggregation is not individual-call qualification.
