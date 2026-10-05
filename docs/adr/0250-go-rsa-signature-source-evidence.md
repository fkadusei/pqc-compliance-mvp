# ADR 0250: opaque direct Go RSA signature evidence

Date: 2026-10-04
Status: accepted for PQC-052C9A; independent Go qualification remains open

## Decision and baseline

Extend the standard Go AST collector for direct crypto/rsa SignPKCS1v15,
VerifyPKCS1v15, SignPSS and VerifyPSS calls. The four authored direct source sites
initially had no dedicated evidence; JWT-Go's unchanged pinned rsa.go:65/88 and
rsa_pss.go:103/127 likewise lacked RSA observations. The new per-call rule exposes
these without building, running, loading modules or reading keys.

Primary API basis: [Go crypto/rsa reference](https://pkg.go.dev/crypto/rsa) and
[Go RSA source](https://go.dev/src/crypto/rsa/fips.go). SignPSS may use opts.Hash
instead of its hash argument; VerifyPSS ignores that field. API discovery is not
runtime success, validated implementation, key strength or signature verification.

## Admission, privacy and bounds

Require an exact crypto/rsa import and unshadowed AST package identifier. Normal
import aliases are supported; duplicate, third-party, dot, function-value and
receiver crypto.Signer aliases do not gain the new rule's authority. Wrong arity
or variadic shapes retain an unresolved operation candidate. Key, randomness,
digest-input, message and signature arguments are opaque. Enclosing wrapper calls
are also withheld so a parent cannot serialize private nested argument bodies.
Opaque call spans are masked in searchable/raw source, and their argument subtrees
are not printed or used to infer unrelated parameters. An ancestor pass identifies
wrappers; source occurrence order supplies distinct same-line ordinals.

Only exact unshadowed crypto hash enum selectors or literal zero are retained.
For SignPSS, nil or a reviewed keyed rsa.PSSOptions literal permits bounded Hash
override interpretation; unknown/duplicate/unsupported options yield unknown
digest. VerifyPSS uses its direct hash argument. SaltLength is not collected or
converted to entropy/strength; casts, constants, receiver fields and helpers stay
unresolved. A source enum does not prove which bytes were hashed or API availability.

Reuse repository source/read/aggregate/deadline/private-marker limits. Cap admitted
RSA signature calls at 1,024 per file. Overflow reports failed semantic coverage
while retaining bounded safe observations; it cannot claim complete or GREEN
evidence. No target, tenant, owner, rules, policy, credentials or network authority
is derived from these AST nodes.

## Versioned contracts and policy

`bounded-go-rsa-signature-v1` facts contain only a fixed method, role and declared
digest token. `go-rsa-signature` requires exact go-ast-v4 provenance. The closed
CryptoDB parser cross-checks method/role and selector vocabularies. Each occurrence
has independent identity; collector de-duplication cannot line-merge its parameters.
Existing parameter fields carry declared padding/digest and source signing or
verification operation, never key size, actual security strength or runtime proof.

Built-in quantum policy retains RSA risk. Classical policy disallows declared
MD5/MD5-SHA1 signatures, raw PSS and SHA-1/raw signing; SHA-1/raw PKCS1v1.5
verification remains review rather than new-use approval.
Modern or unknown hash/key contexts remain GRAY, not algorithm or asset approval.
Metadata-only re-evaluation accepts only exact rule/collector/use and closed
padding/digest/operation fields with all key/strength/other properties zero; wrong
collectors, substituted roles or invented scalars cannot gain authority.

Go AST v4, CryptoDB 1.17.0, matrix 1.23.0 and classical profile 1.15.0 version
the interpretation. Source 0.100.0/report 1.5.0, job/database schemas, dependencies
and execution authority are unchanged. Old evidence is not rewritten; rule-pinned
jobs require deliberate compatible registration. Baseline updates are collector/
version metadata only, not rewritten desired answers or frozen source snapshots.

## Evidence and remaining work

JWT-Go selection rises from two to six observations in both modes: four RSA source
sites plus two preserved prior findings. Its dynamic receiver hash and PSS options
remain unknown; this is not whole-project precision/recall or production qualification.
The eleven-case synthetic fixture has classical four RED/two YELLOW/five GRAY,
zero actual key strength, independent same-line identity and argument-canary closure.
Other campaign observations remain, including the explicit ASP.NET semantic limit.

Next PQC-052C9B addresses measured Java generic KDF/hash factories and SHA aliases.
Go receiver methods, function-value/dot aliases, constants/wrappers/cross-file/hash
and key/parameter tracing, encryption/decryption breadth, compiler/build selection,
independent representative repositories and native production qualification remain
tracked scanner gaps, not completed ecosystem claims.
