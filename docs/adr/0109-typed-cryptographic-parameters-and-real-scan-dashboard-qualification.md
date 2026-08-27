# ADR 0109: Typed cryptographic parameters and real-scan dashboard qualification

## Status

Accepted and built for `PQC-047A1`. Typed parameters are cloud-free tested and the exact local evaluation path is qualified from a real repository scan through hybrid signed acceptance, PostgreSQL, authenticated API, BFF response and React rendering. This is not production qualification or a deployable interactive live-tenant web profile.

## Context

ADR 0108 made algorithm names visible but deliberately excluded key size, curve, mode, protocol and similar details because some existed only inside detector-specific semantic facts. Displaying raw facts would expose source-derived text, allow imported content to invent presentation fields and couple the browser to language-specific parsing.

The deterministic classical evaluator already interprets a reviewed subset of those facts to produce security decisions. It is the correct normalization point for optional typed parameters. Existing accepted reports use schema 1.4.0, which has historically permitted additive optional finding annotations. A disruptive report-version migration is unnecessary if old reports remain valid and every new typed object is independently strict.

The ordinary Vite development dashboard still uses synthetic fixtures. A trustworthy qualification must prove that displayed parameter values can originate from an actual scanner execution and survive the complete signed hosted read path without copying a fabricated dashboard object into PostgreSQL.

## Decision

### Additive report 1.4.0 parameter object

`model.Finding` gains optional `cryptographic_parameters`. Report schema 1.4.0 remains the version because the field is additive and optional; historical reports without it still validate and read unchanged. The embedded and documented schemas now define a strict object with no unknown properties and bounded fields:

- key size bits;
- estimated classical security-strength bits;
- curve;
- cipher mode;
- padding;
- digest;
- protocol version;
- key-establishment group;
- signature algorithm;
- parameter set;
- PBKDF2 iteration count;
- authentication-tag bits; and
- closed cryptographic operation plus confidence.

Numeric values have fixed ranges. Text values use a visible-ASCII cryptographic token grammar. Cipher modes, padding, operations and confidence use closed enums. Empty objects, unknown fields, unpaired operation/confidence, control characters and excessive values fail validation.

### Normalize where policy already interprets evidence

`internal/classical` attaches the typed object while performing its existing deterministic assessment. It reuses the reviewed RSA/finite-field size, curve, PBKDF2, GCM and operation recognizers; exact normalized TLS/signature facts; and closed mappings for mode, digest and padding. It never copies the source fact or arbitrary substring into a parameter.

Weak parameter observations retain deterministic estimates for visibility without changing policy: RSA/finite-field and curve security-strength mappings are fixed code. These estimates are labelled as estimated in the UI and do not turn a disallowed or quantum-vulnerable finding GREEN.

Reviewed external adapters continue to emit only their bounded safe fact vocabulary and then pass through the same evaluator. `evidence.ValidateBatch` revalidates every retained parameter object. A customer-attested import remains partial and cannot become equivalent to native evidence.

### Metadata-only transport retains types, not raw facts

The worker's metadata-only policy continues to erase finding evidence and semantic facts before signing. Typed parameter values remain because they have already passed the report schema and model validator. Tests prove raw strings disappear while the typed object survives. No private-key body, source snippet, path or arbitrary provider content is introduced.

### Asset-detail 1.2.0 aggregation

Asset detail advances from 1.1.0 to 1.2.0. Each algorithm summary includes a parameter projection with sorted unique arrays and explicit truncation. Every parameter dimension and operation list is capped at 64 values; the algorithm inventory remains capped at 100 unique algorithms. The browser validates ranges, enums, ordering, uniqueness, required empty arrays and operation/confidence pairing before rendering.

The UI displays values individually and uses `Parameters not established` when the scan cannot prove them. It does not infer a key size from an algorithm name or library declaration.

### Real scanner qualification

`make test-real-scan-dashboard` performs one controlled local chain:

1. run the production scanner engine against `testdata/repositories/rsa`;
2. obtain typed parameters from the deterministic evaluator;
3. apply metadata-only redaction;
4. bind the report to a governed immutable repository job;
5. sign exact claims with ephemeral test-only ML-DSA-65 and Ed25519 keys;
6. accept the hybrid result through the normal PostgreSQL transaction;
7. read asset detail through the real control-plane API and session/role-bound BFF;
8. write only that sanitized response to a private temporary file;
9. pass the exact response through the generated HTTP repository/runtime decoder; and
10. render it with the real React asset-detail component and assert RSA 2048/3072 and estimated 112/128-bit strength.

The temporary file is created with mode 0600 under a `mktemp` directory and deleted on every exit. The test tenant, keys and database rows are cleaned. No test key, signature, local source path or raw fact enters the browser response or repository.

An operator may set `PQC_REAL_SCAN_REPOSITORY` to a clean absolute canonical non-symlink directory. The same chain scans that authorized repository and renders its sanitized response without assuming a particular algorithm or parameter. The deterministic default RSA fixture keeps exact 2048/3072 regression assertions for CI.

## Alternatives considered

### Forward semantic facts to React

Rejected. Facts may contain language-specific source fragments and are not a stable presentation contract.

### Add a new report schema version

Rejected for this additive optional annotation. It would require a fleet compatibility migration without protecting an otherwise incompatible field.

### Guess missing key sizes from algorithm names or security strength

Rejected. RSA, ECC, AES and provider-backed keys may be loaded dynamically; absent evidence remains unknown.

### Add an unauthenticated local browser shortcut

Rejected. A convenient dev bypass would weaken the same-origin/session boundary and could be mistaken for a supported deployment. Interactive live-data browsing remains part of the matched `pqcscan-web` local/evaluation composition and packaging work. This slice instead provides automated React rendering of the exact authenticated BFF response.

## Consequences

- New reports and reviewed imports can retain safe typed parameter metadata while old report 1.4.0 records remain readable.
- The dashboard can explain important algorithm variants without parsing target content.
- The real-scan qualification establishes that values are scanner-derived, signed, persisted, authorized and rendered rather than dashboard inventions.
- The standard Vite page at port 5174 still uses clearly labelled synthetic fixtures. A user-visible live local session/listener remains planned and must not use an auth bypass.
- No database migration, new product cryptographic primitive, posture rule or BFF route is added.
