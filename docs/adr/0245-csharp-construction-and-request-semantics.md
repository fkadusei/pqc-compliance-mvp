# ADR 0245: .NET construction, requests and source operations

Date: 2026-10-03
Status: accepted for PQC-052C8C2; broader ecosystem qualification remains open

## Decision

Separate reviewed `RSA.Create`, `Aes.Create`, `AesGcm` and `Rfc2898DeriveBytes`
construction from source operations. Reuse bounded C# type/import/alias admission
and expose a copy-returning `ConstructionFilter`; do not restore/build/run targets
or resolve any key, password, salt or provider body.

Microsoft defines [RSA.Create(size)](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rsa.create?view=net-10.0)
as requesting an ephemeral key, unlike parameterless implementation selection.
Record `key-generation-request` and source key-generation classification, not
runtime success or measured strength. [AES construction](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aes.create?view=net-10.0),
[AES-GCM constructors](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.aesgcm.-ctor?view=net-10.0)
and [PBKDF2 constructors](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.rfc2898derivebytes.-ctor?view=net-10.0)
remain UNKNOWN/LOW operation; installed framework/default behavior is not inferred.

## Evidence and policy boundaries

Closed `bounded-csharp-construction-v1` profiles contain a fixed constructor name,
bounded public literal request, approved digest selector and ownership state only.
Selected positional/named forms preserve requests; unsupported expressions,
parameter objects and ambiguous forms remain unknown. Defaults, key-byte lengths,
buffer contents, salt size, entropy and provider identities are never inferred.
The existing 2-MiB source/65,536-token/256-depth/16-KiB call bounds remain.

Existing primitive rule IDs are retained. Each admitted construction gets a
separate file/line/rule/construction-ordinal identity, bypassing line de-duplication;
an operation on the same line keeps its own facts and parameters. Base-admitted
but unowned shapes remain LOW/GRAY candidates with no parameter or quantum-risk
claim. Nested constructor arguments are opaque to outer primitive rules.

Known weak RSA size/work-factor requests and invalid literal requests remain
classical RED with zero estimated strength. Other constructors are review/unknown,
never approval. The existing numeric parameter fields carry configuration only
when Use is `factory-observation`, `invalid-factory-observation` or
`key-generation-request`; consumers must not interpret them as actual properties.
The offline report labels them Requested/configuration only. Until a separately
versioned configuration-basis DTO exists, the dashboard retains uses/operations
but excludes these C# numeric requests from actual-parameter arrays.

Organization-policy checks cannot pass actual parameter requirements from factory,
candidate or generation-request values. A known source-generation operation is
separate from successful runtime execution. Direct C8C1 PBKDF2 calls now participate
in the existing minimum-iterations requirement; constructors cannot satisfy it.
Metadata-only re-evaluation preserves closed configuration/invalid markers and
validated v6 RSA operation metadata without borrowing constructor properties.
Named static PBKDF2 with opaque password literals preserves independent public
count/digest fields, without retaining the sensitive literal.

## Compatibility and validation

C# v6, CryptoDB 1.13.0, matrix 1.18.0 and classical 1.11.0 identify changed
interpretation; source 0.100.0/report 1.5.0 and database/dependency/authority contracts
are unchanged. Historical reports/profiles remain immutable; no automatic ruleset
substitution or production qualification is implied.

Both modes preserve the unchanged nine-site Otp.NET oracle, four ASP.NET PBKDF2
sites and prior guarded campaign tuples. The 12-call synthetic fixture separately
tests construction, explicit requests, weak/invalid values, independent same-line
operations and metadata conservation. Adversarial scope/alias/selector/nested/private
argument tests, policy/dashboard guards and qualified report labels are required.

C8C3 static MAC/SHA-3 and C8C4 wider framework/build/global-using/field/DI/cross-file,
legacy subtype/overload coverage, explicit requested-parameter API/UI basis and
independent customer/production qualification remain open.
