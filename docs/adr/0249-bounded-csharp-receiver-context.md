# ADR 0249: bounded nullable and same-class field receivers

Date: 2026-10-04
Status: accepted for PQC-052C8C4C; wider .NET qualification remains open

## Decision and baseline

Extend the shared C# receiver layer for selected nullable local/parameter types,
direct, null-forgiving and null-conditional member access, and same-class private
readonly HMAC/RNG fields initialized by a reviewed direct constructor or zero-arg
factory. Six authored source-call cases initially produced no source-operation
facts in either v8 mode; the unchanged desired cases now pass. A forward field
declaration is also supported. This is source context, never target execution.

Primary references: [nullable references](https://learn.microsoft.com/en-us/dotnet/csharp/fundamentals/null-safety/nullable-reference-types),
[null-conditional member access](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/operators/member-access-operators)
and [readonly](https://learn.microsoft.com/en-us/dotnet/csharp/language-reference/keywords/readonly).
An annotation does not establish non-null state. A readonly reference does not
certify object state or exclude reassignment during construction.

## Admission and failure behavior

`csharp_receiver.go` uses existing bounded data-only tokens and scope information.
Nullable type suffixes do not change declared family ownership. Selected `.`, `!.`
and `?.` call shapes retain opaque arguments. Aliases/imports use the existing
same-file scope checks; globals do not propagate between project files.

Field admission requires an explicit private readonly declaration, reviewed inline
initialization, compatible declared family and one simple named same-file class.
Reject reassignment/coalescing assignment, ref/out/in, reference escape, ambiguous
same-name bindings, unsupported members, conditional class content, static/exposed
fields, constructor injection, partial/inherited/generic/primary-constructor forms
and nested-function/lambda inference. Object state, values and key/digest/tag/
entropy/implementation properties are not propagated. Bare and `this.field` calls
are scoped independently; a local/parameter cannot authorize a qualified field.
Typed rejected HMAC/RNG receiver calls remain closed unresolved candidates.

Keep existing 2-MiB source, 65,536 tokens, 256 delimiter depth, 64 methods,
128 method bindings and 16-KiB calls; field declarations are capped at 128 with
bounded header/initializer paths. Optional `detector.AnalysisBudget` reports
unfinished bounded semantic work. The C# wrapper exposes format/budget failure;
repository collection retains safe existing observations beside a generic failure,
so unfinished receiver inspection cannot claim complete coverage or GREEN. Raw
unverified-pattern syntax failure remains rejected. Cancellation/read/
aggregate limits and private-marker exclusion remain in the repository collector.

## Evidence and compatibility

Existing HMAC/RNG profiles gain fixed field/conditional context suffixes only.
No receiver name or key/data/private value enters evidence. Ordinary nullable
source calls retain existing source-operation semantics without non-null/runtime
claims. `field-source-observation` is declared source context with MEDIUM operation
confidence; `conditional-source-observation` remains UNKNOWN/LOW operation.
Both use classes survive metadata-only evaluation and have fixed plain-language
reason prefixes. Key size, entropy, field-operation digest and strength stay unknown;
existing constructor selectors remain separate and known failures cannot disappear.
Same-rule/same-line aggregation remains a limitation, not individual-call coverage.

C# v9, CryptoDB 1.16.0, matrix 1.22.0 and classical profile 1.14.0 version this
interpretation. V6-v8 request/construction guards and v7-v9 pruned factory selectors
remain compatible; old records are not rewritten. Source 0.100.0/report 1.5.0,
database/job schemas, dependencies and execution/network/tenant authority are
unchanged. Rule-pinned jobs require deliberate compatible registration.

## Validation and next direction

The demonstration has seven GRAY findings, preserving factory, ordinary nullable,
conditional, two field and injected-field candidate roles. Tests cover state,
escape/shadow/qualified-name confusion, unsupported classes, pruning, privacy,
resource failure, native/fallback and the existing public source oracles. All nine
Otp.NET sites and sixteen ASP.NET findings remain; this is not full .NET accuracy.
ASP.NET UserManager.cs now correctly reports incomplete semantic work under the
method limit while retaining its two safe prior observations; this is not a clean
full-source qualification or a reason to erase evidence.

Next PQC-052C9A returns to campaign-driven Go RSA signing/verification gaps. Parent
C8C4 retains properties, broader field/DI/cross-file/selector propagation, implicit
imports, build membership, inherited/async/full overloads and independent ecosystem
qualification. Those limits remain tracked rather than extending this into a
whole-program compiler or executing scanned projects.
