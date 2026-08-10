# Development TODOs

This is the maintained execution queue. `BACKLOG.md` contains the longer product backlog; this file records the intended build order and acceptance gates.

## Completed baseline

- [x] v0.1 executable Go CLI, repository scanner, CryptoDB, CBOM, JSON/HTML reports
- [x] v0.2 coverage-aware status, expanded polyglot/config rules, safe key markers
- [x] Five-repository acceptance suite with JSON/HTML private-key canaries
- [x] v0.3 detector adapter, Python syntax-aware lexical classification, detector provenance
- [x] v0.4 Tree-sitter Python parsing for syntax filtering, with lexical fallback
- [x] v0.5 Python alias canonicalization and repository symlink containment
- [x] v0.6 Tree-sitter call/argument facts, owner metadata, and bounded scanning
- [x] v0.7 enforced JSON Schema, fuzz canaries, and Go AST semantic detection
- [x] v0.8 evidence-safety CI budgets and opaque key-container handling
- [x] v0.9.1 Java/JavaScript semantic groundwork and cross-language comment suppression

## Next — trustworthy semantic inventory

- [x] **P0: Evidence safety hardening.** Added persistent CI fuzz budgets, allocation instrumentation, and marker-only PKCS#12/JKS container canaries.
- [ ] **P1: Java and JavaScript Tree-sitter adapters.** Portable lexical-semantic adapters now resolve JCA/Node crypto calls, multiline arguments, comments, and common aliases; native grammar integration remains.
- [ ] **P1: C/C++ and C# adapters.** Cover OpenSSL EVP and .NET cryptography APIs.
- [x] **P1: Finding deduplication.** Collapse repeated line-level signals into distinct cryptographic uses without losing locations.
- [x] **P1: Suppressions.** Versioned suppression file with owner, justification, expiry, unused tracking, and non-suppressible key markers.

## Then — certificates and network inventory

- [x] **P0: Public certificate scanner.** Parse bounded public PEM certificates only; inventory public-key type/size, signature algorithm, validity, and issuer/subject. Ambiguous DER fails closed, and chain position remains a TLS concern.
- [x] **P0: Certificate safety suite.** Encrypted/unencrypted private-key blocks are never passed to the X.509 parser; repository findings remain marker-only.
- [x] **P1: Opt-in TLS endpoint scanner.** Explicit `host:port`, SNI, bounded timeout, chain/negotiation inventory, and no implicit probing.
- [x] **P1: TLS network controls.** Exact allowlist, pinned resolution, IP classification, redirect-free raw TLS, SSRF tests, and egress documentation.
- [x] **P1: TLS posture detail.** Negotiated group classification, ML-KEM hybrid transition logic, certificate chain roles, and plain-language assessment.
- [x] **P1: Asset governance metadata.** Person owner/email, platform, and system-generated last-scanned timestamp for TLS assets.
- [x] **P1: SQLite scan history.** Opt-in persistence, versioned migrations, immutable report/asset snapshots, list/show commands, and explicit age/count retention.
- [x] **P1: Deterministic scan comparison.** Compare two immutable scans for the same asset, including readiness, metadata, added/resolved/changed findings, and unchanged counts.
- [x] **P1: Dependency/manifest crypto-library inventory.** Inventory recognized direct declarations across Go, Node, Python, Maven/Gradle, NuGet, and Cargo without treating declarations as active crypto use.
- [x] **P0: Decision-trust hardening.** Streaming public-certificate ingestion, private atomic reports, read-time limits, collector-specific coverage, safe history reads, governed persistence, and strict comparison identity.

## Later MVP capabilities

- [ ] SARIF output and configurable CI exit policy
- [ ] Container image and CI/CD scanners
- [ ] Signed CryptoDB bundles and policy profiles
- [ ] Authenticated API/UI separation
- [ ] Owner directory integration with verified identities and delegated ownership
- [ ] Authorized notification service with templates, opt-in policy, rate limits, delivery status, and immutable audit events
