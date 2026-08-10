# Roadmap

## M0 — foundation (this repository)

- Go CLI and stable scanner interface
- Embedded, versioned CryptoDB rules
- Repository pattern scanner and synthetic fixtures
- Normalized findings, CBOM, JSON/HTML output
- Deterministic RED/YELLOW/GREEN/GRAY evaluation
- Certificate and TLS plugin scaffolding

## M0.2 — portfolio hardening (complete)

- Python, JavaScript, Java, C, .NET, Go, and TLS-configuration rule expansion
- Coverage-aware readiness and report schema 1.1.0
- Marker-only private-key findings with JSON/HTML canary verification
- Five-repository acceptance harness
- Rule provenance and HTML coverage presentation

## M1 — trustworthy repository inventory

- Detector adapter and Python lexical classification (complete in v0.3)
- Tree-sitter Python syntax filtering with portable lexical fallback (complete in v0.4)
- Python alias facts and canonical-root/symlink enforcement (complete in v0.5)
- Tree-sitter call facts, ownership metadata, and bounded/binary-safe scans (complete in v0.6)
- Enforced report schema, fuzz canaries, and Go AST facts (complete in v0.7)
- CI fuzz budgets, allocation regression instrumentation, and opaque key-container handling (complete in v0.8)
- Portable Java and JavaScript semantic adapters with comment filtering, alias normalization, and multiline calls (complete in v0.9); native Tree-sitter grammars remain
- Cross-language comment-only false-positive suppression for C-family and common configuration formats (complete in v0.9.1)
- Deterministic finding deduplication with semantic evidence preference and grouped locations (complete in v0.10)
- Governed, expiring, auditable repository suppressions with private-key exclusions (complete in v0.11)
- Public PEM X.509 inventory with private-key parser exclusion and safety tests (complete in v0.12; bounded streaming and automatic DER rejection hardened in v0.17)
- Explicit TLS endpoint inventory with SNI, chain metadata, pinned DNS, exact allowlisting, and SSRF controls (complete in v0.13)
- TLS multi-address retry and asset-aware incomplete-scan reporting (complete in v0.13.1)
- Negotiated TLS key-exchange posture, chain roles, assessment conclusions, and governed asset metadata (complete in v0.14)
- Accessible offline HTML light/dark theme selection (complete in v0.14.1)
- Optional local SQLite history with immutable snapshots and retention controls (complete in v0.15)
- Deterministic same-asset scan comparison and baseline deltas (complete in v0.16)
- Direct cryptographic-library manifest inventory across seven ecosystems (complete in v0.17)
- Decision-trust hardening for private artifacts, certificate ingestion, coverage, history reads, and comparisons (complete in v0.17)
- Tree-sitter adapters for supported languages and context-aware detectors
- Dependency/manifest and crypto-library inventory (direct declarations complete in v0.17; lockfiles/transitives remain)
- Suppression file with owner, reason, and expiry
- SARIF output, automated schema validation, semantic coverage metrics, golden report tests
- Entropy-aware evidence redaction, symlink/root enforcement, and fuzz tests

## M2 — public-key infrastructure

- Opt-in bounded PEM public-certificate parsing with key/signature metadata (complete in v0.12; automatic DER rejected since v0.17)
- Explicit TLS endpoint input, bounded timeouts, SNI, chain and negotiated-parameter inventory (complete in v0.13)
- Network allowlist and SSRF defenses (complete in v0.13)
- Signed CryptoDB releases and policy profiles

## M3 — team MVP

- SQLite persistence and scan history (complete in v0.15)
- Diff/baseline workflows (comparison complete in v0.16; CI exit policy remains)
- Container image and CI/CD scanners
- CI exit-code policy
- Authenticated API/UI separation
- Asset ownership directory and authorized, auditable notification service

## Enterprise evolution

Agents, queues, RBAC/SSO, tenant isolation, audit logs, KMS-backed secrets, Kubernetes/cloud collectors, signed attestations, fleet policy, HA storage, and governed rule distribution.
