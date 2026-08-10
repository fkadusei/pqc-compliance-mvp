# Validation Record

## Scanner v0.17.0 manifest inventory and decision-trust hardening — 2026-08-09

The full package suite, full race-enabled suite, and `go vet ./...` passed after manifest inventory and hardening. Dedicated regression tests cover bounded manifest reads, malformed structured manifests, escaping symlinks, exact catalog matching, streaming public-PEM parsing, malformed public certificates, automatic DER rejection, private-key canaries, private atomic report modes, overwrite refusal, SQLite database/WAL/shared-memory permissions, typo history paths, case-conflicting asset IDs, governed persisted repositories, and comparison target, chronology, and finding-ID validation.

Four 10-second fuzz campaigns exercised Python detection, repository private-key evidence, public-PEM parsing, and every manifest parser entry point. The run completed approximately 88,000 detector, 121,000 repository, 288,000 certificate, and 186,000 manifest executions without a failure.

The five-repository external portfolio continued to produce RED, YELLOW, RED, GRAY, and RED respectively, and its JSON/HTML canaries contained no private-key material. The independent `pqc_test` portfolio produced YELLOW with 39 findings, 46 discovered files, 30 source files analyzed, four manifests analyzed, 12 intentionally ignored files, zero unsupported/source/manifest/certificate failures, and three non-certificate PEM candidates safely ignored. Output directory and artifact modes were verified as `0700` and `0600`.

## Scanner v0.7.0 schema, fuzzing, and Go AST — 2026-08-09

All packages and the five-repository portfolio passed after enabling pre-write Draft 2020-12 validation. A negative schema test rejected a report containing only `schema_version`, and the documented/embedded schema equality test passed. The Python analyzer fuzz campaign executed 169,814 cases in approximately four seconds. The initial private-key fuzz oracle produced a false alarm for minimized body `"0"` because that character occurs naturally in IDs/versions; the oracle was corrected to inject a SHA-256-derived unique canary. The minimized regression then passed, followed by 235,405 private-key fuzz executions without canary leakage. Go AST tests verified comment suppression, aliased `crypto/rsa` normalization, and argument-bearing call facts. Non-cgo fallback tests and JSON/HTML key-canary checks remained clean.

## Scanner v0.6.0 ownership, call facts, and bounds — 2026-08-09

All Go packages, cgo Tree-sitter tests, non-cgo fallback tests, and the five-repository portfolio passed. A multiline aliased RSA call produced node-derived facts containing the canonical call and `key_size=2048`. Asset/owner CLI integration serialized a stable asset ID, display name, owner name, valid email, and team; malformed email was rejected. Binary NUL input and a file exceeding 2 MiB produced structured failures and no findings. Existing root-containment and private-key JSON/HTML canary tests remained clean.

## Scanner v0.5.0 semantic facts and containment — 2026-08-09

All Go packages and the five-repository acceptance suite passed. A Tree-sitter fixture using `rsa as r` produced one RSA finding whose displayed evidence retained `r.generate_private_key` while `semantic_facts` contained the canonical `rsa.generate_private_key` spelling. A filesystem fixture created an `escape.py` symlink pointing outside the target root; the scanner returned no findings from that file, recorded one structured escape error, and counted the file as failed coverage. Existing portfolio statuses and both key-canary checks remained unchanged.

## Scanner v0.4.0 Tree-sitter acceptance — 2026-08-09

Tree-sitter CLI/runtime 0.26.12 and Python grammar 0.25.0 were verified. All Go packages passed with cgo enabled, and detector/repository packages also passed with `CGO_ENABLED=0`, exercising the lexical fallback build. The five-repository acceptance suite passed with statuses RED, YELLOW, RED, GRAY, and RED. Detector attribution was: Repo 1, 16 Tree-sitter Python findings; Repo 2, 15 Tree-sitter Python and 22 fallback findings; Repo 3, two Tree-sitter Python and 17 fallback findings; Repo 5, two key-header findings. Both JSON and HTML key-canary checks passed.

The Tree-sitter unit fixture verifies removal of a module docstring and comment while retaining a multiline RSA call. Version 0.4 is syntax-tree-backed filtering, not yet full AST fact extraction or alias resolution.

## Scanner v0.3.0 semantic-detector acceptance — 2026-08-08

All Go tests and the five-repository portfolio passed after introducing the detector adapter and `python-lexical-v1`. Statuses remained RED, YELLOW, RED, GRAY, and RED respectively. Finding totals were 16, 37, 19, 0, and 2. Repo 1 now reports 16 HIGH-confidence Python code findings and no Python docstring/comment findings. Repo 2 contains 15 Python lexical findings and 22 explicitly labeled pattern-fallback findings. Repo 3 includes two Python lexical findings and 17 fallback findings. Both private-key canary checks remain clean.

The acceptance harness now asserts that Repo 1 Python findings use the semantic adapter and rejects known descriptive-comment evidence. Tree-sitter is not installed in the current development environment, so v0.3 establishes the replaceable analyzer boundary and a dependency-free lexical implementation rather than claiming full AST parsing.

## Scanner v0.2.0 acceptance — 2026-08-08

Environment: Go 1.26.5 on macOS arm64. Commands:

```sh
make test
make portfolio-test PORTFOLIO=/Users/felixadusei/Development/AI_Engineering/Claude/DataAnnotation/pqc-test-portfolio
```

All Go unit/integration packages passed. The external portfolio produced:

| Repository | Status | Findings | Discovered | Scanned | Deliberately skipped | Unsupported | Failed |
|---|---:|---:|---:|---:|---:|---:|---:|
| `repo1-auth-service` | RED | 16 | 13 | 10 | 3 | 0 | 0 |
| `repo2-mixed-crypto` | YELLOW | 39 | 14 | 11 | 3 | 0 | 0 |
| `repo3-polyglot-services` | RED | 19 | 13 | 9 | 4 | 0 | 0 |
| `repo4-crud-no-crypto` | GRAY | 0 | 5 | 2 | 3 | 0 | 0 |
| `repo5-key-canary` | RED | 2 | 6 | 3 | 3 | 0 | 0 |

Acceptance assertions also confirmed:

- Repo 2 findings include both `config/nginx.conf` and `config/openssl.cnf`.
- Repo 3 findings include `python-service/app.py` along with Go, Java, C, and .NET services.
- Repo 5 contains exactly two `sensitive-key-material` marker findings.
- The portfolio canary verifier found no token or encoded key body in JSON or HTML.
- Repo 4 remained GRAY and did not misclassify SQL `PRIMARY KEY` text.

## Interpretation

This validates the deterministic pipeline and the explicitly represented portfolio signals. It does not prove semantic completeness. Version 0.2 still uses substring matching, so comments and descriptive strings can create duplicate or non-executable observations, aliases can evade detection, and confidence remains MEDIUM except for exact key headers. Tree-sitter/AST detectors, symlink-boundary enforcement, parser fuzzing, and certificate/TLS implementations remain required before production compliance use.
