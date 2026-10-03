# ADR 0244: direct .NET PBKDF2 inventory

Date: 2026-10-03
Status: accepted for PQC-052C8C1; broader C8C and qualification remain open

## Decision and purpose

Add bounded, source-only inventory of exact owned `Rfc2898DeriveBytes.Pbkdf2`
and ASP.NET `KeyDerivation.Pbkdf2` calls. This closes a measured public-campaign
omission without compiling, restoring or executing target code. Reuse the
existing tokenizer, static ownership checks and closed per-rule projection.

API references: [framework overloads](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rfc2898derivebytes.pbkdf2?view=net-10.0)
and [ASP.NET API](https://learn.microsoft.com/en-us/dotnet/api/microsoft.aspnetcore.cryptography.keyderivation.keyderivation.pbkdf2?view=aspnetcore-10.0).
API documentation does not establish which framework/build a customer executes.

## Safe facts and interpretation

Only exact owned type/import/alias/qualified-name calls can emit the closed
`bounded-csharp-pbkdf2-v1` profile. Same-file type, alias, root and value shadows
deny ownership. Password, salt, destination, output length and arbitrary argument
values/names never enter facts, reports or typed metadata. Existing 2-MiB source,
65,536-token, 256-depth and 16-KiB call bounds remain; selector lookup is logarithmic.

Five-argument positional framework layouts require a positively owned public
HashAlgorithmName selector to distinguish returned-byte versus destination-span
overloads. All-named layouts allow only their exact five parameter names, without
duplicates. ASP.NET has a fixed positional layout. Known SHA-1/SHA-2 selectors
are declarations, not PRF implementation proof. Positive decimal integer literals,
including digit separators, are bounded to one billion. Zero/negative literals
produce a safe invalid marker. Unknown/over-budget expressions, mixed named and
positional forms, unsupported selectors and ambiguous layouts stay unknown;
an owned unsupported-arity or invalid/mixed-named source call remains an
argument-free LOW/UNKNOWN-operation candidate rather than a verified operation.

One finding per admitted direct call uses file/line/rule/ordinal identity and
bypasses generic line-level de-duplication. Identical calls on one line remain
separate; their parameters cannot merge. Nested arguments are erased from unrelated
rule facts while the inner KDF and outer primitive remain separately observed.

The deterministic evaluator classifies source key derivation, not runtime
execution. Non-positive literals and requests below the existing 1,000-iteration
floor are RED; known counts meeting the floor remain YELLOW/review, never approval
of a current password-storage work factor. Unknown count stays GRAY. Salt, password
purpose, entropy, output/key strength, runtime and calibrated work factor remain
unproven. Typed iteration/digest metadata and safe invalid label survive metadata-only
worker pruning and re-evaluation without losing the weak verdict.

## Compatibility, evidence and remaining work

C# default wrappers v5, CryptoDB 1.12.0, support matrix 1.17.0 and classical profile
1.10.0 identify interpretation changes. Source/report/schema versions remain
compatible; no database, dependency, authority, network or product-crypto change.
Historical reports/profiles are not rewritten or silently rebound to newer rules.

Both modes retain all nine Otp.NET sites and prior guarded public tuples. Four
ASP.NET direct sites at PasswordHasher.cs lines 123/146/240/279 now have explicit
unknown count/digest: constants, wrappers and fields are not inferred. This raises
the selection's count from twelve to sixteen, not an accuracy/qualification claim.
Synthetic expected cases separately test literals, overloads, namespaces/aliases,
shadows, malformed/named arguments, same-line multiplicity, nested isolation,
metadata conservation and JSON/HTML privacy.

C8C2 construction versus actual operation/configuration, C8C3 static MAC/SHA-3,
and C8C4 framework/build/global-using/field/DI/cross-file evidence remain planned.
Independent adjudication and approved ecosystem accuracy thresholds remain open.
