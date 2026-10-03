# ADR 0240: Whole C#/.NET source evidence without target execution

Date: 2026-10-02 (America/New_York)
Status: accepted for PQC-052B2G4 measurement; independent review remains open

## Decision

Admit all 16 unchanged tracked text files (66,261 bytes) of public Otp.NET
`v1.2.0`, exact lightweight-tag commit
`90c1114013f1f8b07603fccfcab52ead18af8878`, as offline test data under
`testdata/public_repositories/kspearrin-otp-net-v1.2.0/repo`.
Preserve original bytes/BOMs/line endings, project MIT license and per-file
Devin Martin notices. Base32 separately credits Shane's Stack Overflow answer;
retain CC BY-SA 3.0 attribution/license URI in NOTICE.BASE32.md, not an MIT-only
claim. Source is not linked/imported into product code or recommended for use.

Review tree metadata before retrieval: no binary, symlink, submodule or key
container enters the fixture. `vs-signing-key.pfx` is only an absent project
reference and must never be resolved. Never restore packages, compile/run C#,
execute .NET/MSBuild, follow project references/URLs or obtain signing material.
The test-only sorted path/NUL/body/NUL SHA-256 identity is
`586f8ee1562c80f07ab2fc59df5581c1cf9f50cf43c704cb5ad53f9ff3335328`.
It authenticates no platform/key and is not posture authority.

## Desired observations before scanner output

The strict separately authored `dotnet_otp_desired.json` names nine direct API
observations: three HMAC constructors, one HMAC ComputeHash operation, three
private hash factories and cryptographic RNG creation/buffer generation.
Two domain-wrapper links and mode-selected requested byte lengths 32/64/20 are
separate, not extra primitive sites or generated-key-strength assertions.
Constructor, actual source operation, unreferenced private factory and consumer
roles must not be conflated. A private helper's lack of source callers is not
proof of runtime absence. README/enum prose is not additional crypto use.

The generic Random call is in best-effort memory overwrite, not evidence of
random key generation; clearing effectiveness and platform/memory-protection
comments require independent review, never favorable security approval. This
slice does not audit/remediate the upstream library or claim its algorithms run.

## Observed checkpoint and limitations

Both modes currently emit exactly **three HMAC constructor findings**, at
InMemoryKey.cs 127/130/133, with SHA-256/SHA-512/SHA-1 respectively. No extra
findings appear in this specimen; six authored direct API observations are
unrepresented: ComputeHash, three hash factories and two crypto-RNG sites.
Wrapper relationships and requested byte-length mapping remain untraced.
These case counts are not an independently approved .NET accuracy rate.

The current constructor output incorrectly reports HIGH message-authentication
operation rather than factory/unknown context. Pin that defect separately from
the desired source roles; passing regression is not approval. All key sizes,
strength and tags stay unknown. SHA-1 MAC is classical YELLOW review; other two
remain classical GRAY. Whole-report PQC/standards/overall are GRAY, classical
YELLOW. Coverage is 16 discovered/12 scanned/three skipped (two intentional)/one
unsupported .sln, one analyzed manifest and no collection error. CBOM has one
source-file HMAC record and no invented crypto-library dependency.

No runtime detector, CryptoDB 1.9.0, policy profile 1.7.0, product version,
schema/database/tenant authority or release behavior changes. Matrix **1.14.0**
adds the evidence/limits; synthetic measurements change only matrix version.
Tests verify exact snapshot/anchors/licensing, normalized locations/digests,
defective current operation semantics, unchanged incomplete coverage/posture,
repeatability and JSON/HTML exclusion of private/signing/memory-source details.

Next **PQC-052C8A** must preserve C# constructor/factory context and resolve
selected same-method HMAC receiver operations without inventing key properties.
C8B covers reviewed neutral hash/cryptographic-RNG inventory; broader wrappers,
build/provider variants, current/customer repositories, thresholds and non-author
adjudication remain open. This historical small source collection cannot qualify
an entire ecosystem or a production deployment.
