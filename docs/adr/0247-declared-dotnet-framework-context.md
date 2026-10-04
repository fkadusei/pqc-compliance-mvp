# ADR 0247: bounded declared .NET framework context

Date: 2026-10-03
Status: accepted for PQC-052C8C4A; effective-build and ecosystem qualification open

## Decision

Extend the existing read-only manifest collector, not the C# detector or a build
service. Stream `.csproj` XML and retain only closed public TargetFramework,
TargetFrameworks and legacy TargetFrameworkVersion tokens from direct
Project/PropertyGroup declarations. Empty namespace and the legacy MSBuild
namespace are accepted, including one leading UTF-8 BOM. No restore, compiler,
MSBuild evaluation, imports, SDK loading, network request or target execution.

[Microsoft framework documentation](https://learn.microsoft.com/en-us/dotnet/standard/frameworks)
describes declared TFMs. [MSBuild conditions](https://learn.microsoft.com/en-us/visualstudio/msbuild/msbuild-conditions)
and [property groups](https://learn.microsoft.com/en-us/visualstudio/msbuild/propertygroup-element-msbuild)
explain why these literals cannot establish the final evaluated build.

## Additive contract and compatibility

Use existing report-1.5 Component fields: Type `dotnet-build-context-v1`,
Ecosystem `dotnet`, Name the selected property or fixed `BuildContext`, Version
the syntactically admitted token (not an installed version), Path the existing
root-relative project path, Algorithms an empty array. DependencyType records
one closed `declared:` state: unconditional, conditional, expression-unresolved,
imports-unresolved, selection-unresolved or multiple-properties-unresolved.
The versioned Type is the collector interpretation/replacement boundary. Future
evaluated build or source-to-project binding needs a separately reviewed profile;
old declarations must never be reinterpreted as that stronger evidence.

Conditional literals remain declarations. SDK attributes and explicit imports
produce import warnings; selection outside the direct property location and
Choose/When/Otherwise produce fixed unresolved markers. Multiple assignments
remain independent declarations plus a warning; no last-wins inference.
One invalid member rejects an entire TFM list to a fixed expression marker.
Missing properties produce no context claim. Opaque property/condition/import
strings and ignored fields are not persisted. A marker's absence proves nothing
about implicit Directory.Build.props, environment overrides or effective builds.

The existing open-string component schema needs no field/schema/database
migration; current consumers retain the additive records. Algorithm summaries
ignore their empty algorithm arrays. Findings, source detector v7, rules 1.14.0
and classical profile 1.12.0 remain unchanged; capability matrix becomes 1.20.0.
Inventory counts can increase without a source-code or cryptographic change.
Quality baseline metadata advances only its matrix version, not desired answers.

## Security and failure behavior

Retain existing regular-file, identity, symlink/root containment and 2 MiB read
limits. Stream validation precedes dependency XML decoding. Reject directives,
DTD/entities, foreign namespaces, extra roots/trailing content, nested property
markup, non-XML processing instructions and private-material element markers.
Check cancellation per token; cap 65,536 tokens, depth 64, 64 attributes per
element, 32 framework properties, 1,024 property-text bytes, 16 list entries,
128 token bytes and 128 pre-deduplication records. XML errors discard all project
records and fail manifest coverage with a generic error. No key-body decoding,
fingerprinting, import acquisition, authority selection or policy effect.

Analyzed manifest coverage means bounded declaration parsing succeeded, not
effective-build coverage. Unresolved context cannot approve an algorithm,
runtime/FIPS support, key strength or whole-asset GREEN. No association to any
particular C# source finding is inferred when multiple projects exist.

## Alternatives and remaining work

Executing MSBuild would broaden acquisition/credential/execution boundaries and
can run target-controlled tasks. Flattening assignments would invent certainty.
A separate top-level context schema offers stronger typing but is unnecessary
for this bounded inventory-only step; admission consumers must use an exact
versioned contract before making any effective-build claim.

C8C4B will address bounded global-using/type context with explicit uncertainty;
field/DI/cross-file/async/inherited/full-overload/configuration-DTO evidence and
independent representative ecosystem adjudication remain open. Windows/Linux
cross-builds are compile-only, not native .NET/runtime qualification.
