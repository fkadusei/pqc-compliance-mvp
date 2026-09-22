# ADR 0211: Manifest semantics and certificate/TLS ground truth

Date: 2026-09-22. Status: Accepted; bounded PQC-052B2C, not completion of B2 or production qualification.

## Resolve metadata explicitly

Python dependency `Version` preserves its declared constraint including the operator, not an inferred installed version. The [PyPA dependency grammar](https://packaging.python.org/en/latest/specifications/dependency-specifiers/) and [version-specifier specification](https://packaging.python.org/en/latest/specifications/version-specifiers/) establish that `==` belongs to the constraint. Correct the B2B oracle from `45.0.0` to `==45.0.0`; the scanner remains unchanged. This is an explicit oracle correction, not a detector improvement.

For Maven, preserve explicit scope and use `compile` when absent, following the [Maven dependency mechanism](https://maven.apache.org/guides/introduction/introduction-to-dependency-mechanism). Correct the collector's previous `runtime` default. The existing free-string CBOM field remains compatible; historical reports are not rewritten. Re-scanning can legitimately show a metadata difference. This changes no policy authority or algorithm inference. Add regression tests for explicit scopes and Python operators.

Corpus 1.2.1 records the adjudicated expectation and observed collector change; quality report schema stays 1.2.0. All five manifest records now match, while the original 33 outcomes remain unchanged. Independent reviewer/product acceptance remains outstanding; standards-backed author adjudication is not independent qualification.

## Bounded transport checks

Add seven test-only scenarios through actual collectors and the engine: RSA-1024, RSA-2048 and ECDSA P-256 public certificates; TLS 1.3 X25519, TLS 1.3 X25519MLKEM768, untrusted certificate and wrong server name. In-memory synthetic issuers and a `net.Pipe` TLS server create no external DNS/socket traffic. Private signer objects stay in process memory and are never serialized, written or passed to collectors. Only public certificate PEM is written to the test-owned temporary directory. Configured trust and nonpublic-address exceptions are test seams only.

These checks prove typed certificate parameters, negotiated-key-exchange separation and trust-failure closure through the engine. Existing deterministic policy keeps hybrid key exchange plus RSA authentication transitional YELLOW, classical exchange plus RSA RED, and failed trust non-GREEN with no accepted findings. The tests do not change policy. They are separate integration assertions, not seven additional samples in the 39-case JSON quality report and not a live-provider or platform qualification.

## Remaining work

Certificate chains, expired/revoked evidence, broader algorithms, TLS 1.2/cipher breadth, hostile public inputs, enterprise repositories, generated/vendor/build cases, resource measurements and independent quality thresholds remain B2/D/E/F work. Existing security suites still cover bounds, canaries and network admission; these seven scenarios are not exhaustive.
