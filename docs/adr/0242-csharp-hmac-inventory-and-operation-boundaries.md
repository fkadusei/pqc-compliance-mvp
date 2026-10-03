# ADR 0242: C# HMAC inventory without fabricated operation or key proof

Date: 2026-10-03
Status: accepted for PQC-052C8A; ecosystem qualification remains open

## Decision and API basis

Separate HMAC construction/factory observations from typed source computations.
HMAC inherits HashAlgorithm's ComputeHash operations; constructors do not perform
message authentication. See [Microsoft HMAC reference](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.hmac)
and [ComputeHash overloads](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.hashalgorithm.computehash).
These references define API shapes, not supported framework-version qualification.

Use one shared C# layer after existing native/lexical parsing. Reuse bounded
data-only tokenization but not Java type/expression resolution. Selected explicit
namespace/qualified/alias types, method parameters, locals and direct-new `var`
bindings admit one/three-argument ComputeHash source calls. Source candidates are
not compilation, runtime execution, implemented-digest or key-strength proof.

Close reassignment/escape/ref/out, duplicate/shadowed bindings, wrong aliases,
out-of-scope using/block receivers, nested functions/lambdas, unsupported arity,
obvious invalid scalar arguments and resource overflow. No target execution,
assembly loading, project/namespace resolution, network or key inspection is added.
Limits: 2-MiB source, 65,536 tokens, 64 methods, 128 method bindings, 256 delimiter
depth and 16-KiB calls. Unsupported tracing preserves other admitted primitives.

## Information retention and policy

- HMAC/HMACMD5/SHA-1/SHA-2 construction and selected Create calls remain inventory
  with `factory-observation`, UNKNOWN/LOW operation and safe type-derived digest.
  No constructor key/data arguments survive. Generic Create digest is unresolved.
- Proven local ComputeHash records source message-authentication with MEDIUM
  detection confidence; its digest, key/tag/strength remain unknown. Static
  HashData/TryHashData observations previously admitted are retained, key-free.
- A base-parser ComputeHash candidate without bounded receiver proof becomes
  `csharp-unresolved-hmac-call`, LOW confidence, UNKNOWN/LOW operation and
  `Unresolved MAC candidate` algorithm. It is not presented as established HMAC
  use. Do not silently erase field/complex-reference observations.
- Closed provenance markers and exact C# v3 collector gates prevent other source
  formats from spoofing the new rule profiles. Comments/inert strings/local type
  lookalikes cannot create a verified operation.
- Co-located constructors do not share digest/key/tag scalars. Known MD5 failure
  and SHA-1 review remain even when operation is UNKNOWN; uncertainty must never
  erase a known weak selection. Private/key/data values remain outside evidence.

The frozen pre-C8A broad-campaign tuples (39 native / 68 fallback observations)
are conservation evidence, not desired correctness. Every previous location/rule
must remain or receive an explicitly allowed unresolved replacement; future
false-positive corrections need separate source-backed review. Never preserve a
known false positive as verified crypto solely to satisfy this guard.

## Versioning, results and limitations

Detector wrappers v3, CryptoDB 1.10.0, matrix 1.15.0 and classical profile 1.8.0
identify changed interpretation. Product 0.100.0/report 1.5 stay compatible; no
database/job schema, identity/authority, dependency or cryptographic-use changes.
Historical results are not rewritten; re-scans may change classification/IDs.
Profiles/jobs pinned to prior rules require deliberate compatible registration,
not silent ruleset substitution or mutation of immutable history.

Unchanged Otp.NET now has three constructors with UNKNOWN operation plus the
previously missing typed computation: four of nine authored APIs represented.
Five hash/RNG sites, wrapper/byte-request tracing and independent qualification
remain open. Broad-campaign prior observations are preserved in both modes.
This slice is HMAC-focused; RSA/AES/KDF factory context is separately tracked.
Same-rule/same-line multiplicity, field/DI/cross-file/global-using, Unicode/build
forms, modern hash variants and broader overload/framework evidence need further
measurement. Nothing here establishes complete C# coverage or runtime assurance.
