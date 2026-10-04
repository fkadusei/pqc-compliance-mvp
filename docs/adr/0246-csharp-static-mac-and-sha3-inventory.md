# ADR 0246: bounded static MAC/hash and SHA-3 inventory

Date: 2026-10-03
Status: accepted for PQC-052C8C3; independent ecosystem qualification remains open

## Decision

Extend the shared bounded C# admission layer for fixed MD5/SHA-1/SHA-2/SHA-3
static HashData/TryHashData families and SHA3_256/384/512 factories/HMAC types.
Do not execute target algorithms, read key material or infer platform support.

API basis: [HMACSHA3_256 HashData](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.hmacsha3_256.hashdata?view=net-10.0),
[HMAC source/overloads](https://source.dot.net/System.Security.Cryptography/System/Security/Cryptography/HMACSHA3_256.cs.html),
[SHA3 source/overloads](https://source.dot.net/system.security.cryptography/System/Security/Cryptography/SHA3_256.cs.html)
and [SHA3 factory](https://learn.microsoft.com/en-us/dotnet/api/system.security.cryptography.sha3_256.create).
[FIPS 202](https://csrc.nist.gov/pubs/fips/202/final) defines SHA-3; an API name is
not evidence of a validated implementation, installed framework or runtime result.

## Contracts and uncertainty

The closed `bounded-csharp-static-v1` profile contains only fixed type/method,
source/candidate role and ownership. Static MAC HashData accepts reviewed two/three
argument shapes and TryHashData four with explicit out; hash HashData accepts
one/two and TryHashData three with out. Empty/masked scalar literals, numeric/null/
boolean arguments, unsupported arity and named shapes remain LOW/UNKNOWN candidates.
This is bounded syntax admission, not complete compiler overload/type proof.

Explicit namespace/import/type alias ownership and same-file class/root/value
shadow closure precede source-operation classification. Base-admitted unowned
shapes remain candidates with unknown digest; disproved lookalikes/inert text do
not gain ownership. Every key/source/destination/out argument is opaque. No byte
length, inferred key strength, tag length, runtime success or TryHashData boolean
result enters evidence. Existing source/token/depth/call bounds remain.

Two exact v7 collector-gated rules keep MAC/hash facts separate. Each direct static
call receives its own ordinal identity, including co-located calls; nested calls
cannot contribute parameters to outer primitives. SHA-3 factories remain UNKNOWN
operation. Fixed public type labels yield declared digests only when owned.
MD5 MAC/hash and SHA-1 hash selections remain RED under the enforced security-use
profile; SHA-1 MAC remains YELLOW/review; modern and unknown contexts remain GRAY.
No positive quantum or general compliance approval is created.

Digest, role and weak verdict survive typed metadata-only re-evaluation. Existing
v6 construction/RSA-operation metadata and dashboard request exclusion remain
compatible with v7. No target-selected product algorithm or product crypto use is
added. Source 0.100.0/report 1.5.0 and schemas/database/dependencies/authority stay
unchanged; C# v7/rules 1.14.0/matrix 1.19.0/classical 1.12.0 identify interpretation.
Historical reports/profiles are not rewritten or silently rebound.

## Measured evidence and remaining work

The synthetic 13-call fixture expects classical 3 RED/1 YELLOW/9 GRAY, with zero
key/tag/strength inference. Separate tests cover aliases/qualified names, lookalikes,
shadows, unsupported shapes, same-line identity, nested/privacy isolation and
metadata conservation. Both modes retain nine Otp.NET sites and sixteen ASP.NET
findings. One unchanged ASP.NET HMACSHA1.TryHashData at Rfc6238AuthenticationService.cs
line 52 moves from generic hmac to csharp-static-mac with the same SHA-1 review
and unknown key/tag evidence; the frozen baseline and desired source oracles remain.

C8C4 owns framework/platform/build, async/inherited factory and fuller overload
adjudication, global usings, fields/DI/cross-file, SHAKE/KMAC extensions, explicit
requested-configuration DTOs and independent customer/runtime qualification.
These selected static APIs do not establish full .NET ecosystem accuracy.
