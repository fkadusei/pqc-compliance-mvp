# ADR 0251: bounded Java KDF and hash factory evidence

Date: 2026-10-05
Status: accepted for PQC-052C9B; full Java qualification remains open

## Context

The Spring Security campaign had missing direct Java JCA factory calls, including
`MessageDigest.getInstance("SHA")`, generic/dynamic digest construction, and
`SecretKeyFactory.getInstance(...)` sites. Raw lexical matching would risk copying
unsupported source text into evidence or treating one KDF's digest component as a
separate hash operation. Treating construction as successful runtime use or key
strength would also overstate what static source reveals.

Oracle's Java security documentation distinguishes standard algorithm names from
provider-specific aliases. It lists standard `MessageDigest` names, identifies
`SHA`/`SHA1` as aliases in the SUN provider, and warns that providers can differ.
`SecretKeyFactory.getInstance` selects a provider implementation but does not
itself prove that `generateSecret` ran or expose the key properties. See the
[Java Security Standard Algorithm Names](https://docs.oracle.com/en/java/javase/20/docs/specs/security/standard-names.html),
[MessageDigest API](https://docs.oracle.com/en/java/javase/26/docs/api/java.base/java/security/MessageDigest.html),
[SecretKeyFactory API](https://docs.oracle.com/en/java/javase/26/docs/api/java.base/javax/crypto/SecretKeyFactory.html),
and [Oracle's provider-alias guidance](https://docs.oracle.com/en/java/javase/25/security/security-developer-guide.pdf).
The [NIST Computer Security Objects Register](https://csrc.nist.gov/Projects/Computer-Security-Objects-Register/algorithm-registration)
is limited to NIST-approved algorithms; CMVP module security policies explicitly
distinguish RC4 as non-approved, for example the [NIST validation policy](https://csrc.nist.gov/CSRC/media/projects/cryptographic-module-validation-program/documents/security-policies/140sp4432.pdf).

## Decision

Add two bounded source-inventory rules:

- `java-hash-factory` for exact `MessageDigest.getInstance` factory requests.
- `java-secret-key-factory` for exact `SecretKeyFactory.getInstance` requests.

Recognize one exact explicit JCA/JCE import or the exact fully qualified standard
type path, using the existing Java native/lexical call analyzers. Preserve local
type/import/root shadow denial. Do not claim reflection, provider configuration,
project-wide compiler resolution, successful construction, runtime execution,
or resulting cryptographic use.

Each finding has a fixed factory type, fixed rule ID, stable per-call identity,
`factory-observation`, and a closed canonical public selector or the literal
`unknown`. Existing bounded local constant and pure private-static helper handling
may resolve only exact allowlisted public selector values. The raw argument,
unsupported literal, provider name/expression, receiver identifier, password,
salt, key specification and generated output never enter semantic facts, evidence,
searchable text, reports or logs.

`MessageDigest` accepts closed MD5, SHA-1, SHA-2 and SHA-3 names, plus the common
`SHA` and `SHA1` alias spellings mapped to SHA-1. This is a selector-level
classification; provider-specific alias tables and custom provider behavior are
not resolved. `SecretKeyFactory` recognizes a closed JCA set: AES, ARCFOUR,
ChaCha20, DES, DESede, PBKDF2/HMAC-SHA, selected PBES1/PBES2 names, and Java's
published AES-based PBE names. Provider-specific names stay unresolved. A PBKDF2
or PBE PRF digest may populate typed `Digest` metadata only as part of that KDF/PBE
factory request. It does not emit standalone hash/MAC use, prove derivation or
encryption, or infer salt, iteration count, output size or key strength.

Known MD5/SHA-1 hash factory selections, ARCFOUR/RC4, and obsolete DES/TDEA-based
secret-key factory selections receive deterministic classical failure. The
PBKDF2/HMAC-SHA1 selector receives YELLOW legacy/policy review because the work
factor and use context are unknown. Modern,
dynamic and unsupported selectors remain review/GRAY. The quantum-readiness
dimension never becomes GREEN based on these factories; the aggregate assessment
retains RED when known classical failures are present. No factory request is
treated as proof of runtime cryptographic use.

## Collector and compatibility versioning

The new rules use the rule-scoped `java-tree-sitter-v5` or
`java-lexical-v5` collector label. Existing Java rules continue to emit their v4
collector identity; a changed JCA interpretation does not relabel unrelated
historical observations. A `RuleDetector` interface selects the collector label
for the rule being evaluated. The common report schema remains unchanged.

CryptoDB advances to 1.18.0, support matrix to 1.24.0 and the classical profile to
1.16.0. Source version 0.100.0, report schema 1.5.0, dependencies, database schema,
tenant authority, scan execution and network behavior are unchanged. Existing
reports are immutable. Hosted jobs pinned to prior CryptoDB/rule capabilities are
not silently relabelled or upgraded; compatibility registration remains explicit.

## Bounds, failure and adversarial controls

The existing Java admission limits remain: 2 MiB per source file, 1,024 call
starts, 16 KiB per call, and delimiter depth 256. Duplicate or wrong imports,
wrong namespace paths, local type/root shadows, comments, strings, unsupported
syntax, Unicode preprocessing and budget failure do not mint findings; malformed
or over-budget analysis closes file coverage. Multiple calls on one line receive
independent source identities and cannot share selector/parameter metadata.

Tests cover selected/native and lexical paths, aliases, providers, constant/helper
selectors, dynamic/unrecognized canaries, local/wrong/duplicate/wildcard imports,
lookalike types, same-line calls, report/HTML/JSON safety, classical decisions and
metadata-only evaluation. The target repository is never built, imported, executed
or fetched by the scanner. No private key, password or actual derived material is
used in this work.

## Evidence and limitations

The 18-call synthetic fixture has eight classical RED, one YELLOW and nine GRAY observations.
The pinned 62-file Spring Security selection rises from one to six findings in
both native and non-cgo modes, with zero failed files or collection errors. Five
added source sites are `CipherUtils.java:59`, `Digester.java:66`,
`LdapShaPasswordEncoder.java:113`, and `Pbkdf2PasswordEncoder.java:174/228`.
The dynamic KDF/hash selector sites remain unresolved. This verifies the enumerated
sample locations, not precision/recall, comprehensive Java/JCA support, a provider
implementation, effective build/runtime behavior, or production qualification.

Next `PQC-052C9C` addresses third-party JWT ownership and operation inventory.
Broader Java provider, build, cross-file/dataflow, reflective and independent
ecosystem qualification remain open under `PQC-052`.
