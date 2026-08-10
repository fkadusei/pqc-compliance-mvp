# Initial backlog

| ID | Priority | Work item | Acceptance signal |
|---|---:|---|---|
| PQC-001 | P0 | Extend schema validation into recurring CI artifacts | Every generated fixture/portfolio report validates and schema drift fails CI |
| PQC-002 | P0 | Harden private-key pre-reader | Fuzz/canary tests prove bodies never enter result evidence |
| PQC-003 | P0 | Add Tree-sitter Go/Python/Java adapters | Calls resolved with file/line and fewer fixture false positives |
| PQC-004 | P0 | Implement public certificate scanner | Bounded public PEM certificate metadata only; private-key blocks discarded and ambiguous DER rejected |
| PQC-005 | P1 | Implement opt-in TLS scanner | Bounded probes, allowlist, SNI, no implicit network access |
| PQC-006 | P1 | Add semantic coverage and confidence | Reports distinguish parsed calls, strings, comments, and fallback matches |
| PQC-007 | P1 | Add SQLite repository | Versioned migrations and local scan history |
| PQC-008 | P1 | Add SARIF and CI exit policy | Configurable thresholds and documented exit codes |
| PQC-009 | P2 | Manifest/library scanner (direct declarations complete in v0.17) | Go, Node, Python, Maven/Gradle, NuGet, and Cargo dependencies inventoried; lockfiles/transitives remain |
| PQC-010 | P2 | Signed rule bundles | Signature and schema verified before activation |
| PQC-011 | P0 | Enforce canonical repository root and symlink policy | Scanner cannot read outside the authorized target root |
| PQC-012 | P1 | Separate code/comment/string evidence | AST-backed confidence distinguishes active calls from descriptive text |
