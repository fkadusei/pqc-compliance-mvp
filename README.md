# PQC Compliance MVP

`pqcscan` is a deliberately small, local-first cryptographic inventory and post-quantum readiness scanner. Version 0.16.0 adds deterministic comparison between immutable SQLite scan snapshots.

## Status model

- **RED**: recognized quantum-vulnerable asymmetric cryptography is present.
- **YELLOW**: vulnerable and post-quantum algorithms coexist (a transition/hybrid signal requiring review).
- **GREEN**: all recognized inventory is non-vulnerable/PQC, all discovered candidate files are supported, and the scan completed without errors.
- **GRAY**: no recognized crypto, incomplete coverage, or scan errors. GRAY prevents false assurance.

These are inventory/readiness signals, not a certification of compliance.

## Setup and use

Requires Go 1.25+ (the SQLite driver sets the current minimum).

For Tree-sitter-backed Python analysis on Apple Silicon macOS:

```sh
brew install tree-sitter tree-sitter-cli tree-sitter-python
```

The current cgo adapter links the Homebrew libraries under `/opt/homebrew/opt`. Builds without cgo or on other operating systems compile with the `python-lexical-v1` fallback.

```sh
make test
make fuzz
make build
./bin/pqcscan scan --output examples/output testdata/repositories
open examples/output/report.html
```

Run the external five-repository acceptance portfolio:

```sh
make portfolio-test PORTFOLIO=/path/to/pqc-test-portfolio
```

Or without Make:

```sh
go run ./cmd/pqcscan scan --output pqcscan-output /path/to/repository
```

Attach optional asset ownership metadata for later dashboard workflows:

```sh
./bin/pqcscan scan --asset-id payments-api --asset-name "Payments API" \
  --owner-name "Application Owner" --owner-email owner@example.com \
  --owner-team Platform --output pqcscan-output /path/to/repository
```

The CLI records ownership only. It does not send email or make network calls.

### Optional local scan history

Pass `--database` to either scanner to save the same normalized report in a local SQLite database:

```sh
./bin/pqcscan scan --database .pqcscan/history.db --output pqcscan-output /path/to/repository
./bin/pqcscan history list --database .pqcscan/history.db --limit 20
./bin/pqcscan history show --database .pqcscan/history.db --scan-id SCAN_ID
```

Compare two scans of the same asset:

```sh
./bin/pqcscan history compare --database .pqcscan/history.db \
  --baseline BASELINE_SCAN_ID --current CURRENT_SCAN_ID
```

The JSON comparison reports readiness and asset-metadata changes, added and resolved findings, changed findings sharing the same stable finding ID, and the unchanged count. A finding moved to a different source line receives a different ID and therefore appears as one resolved plus one added finding. See `docs/SCAN_COMPARISON.md`.

History is opt-in. Each scan stores an immutable report and owner/platform snapshot while the asset table tracks the latest metadata. Apply retention deliberately:

```sh
# Keep the newest 25 scans per asset and delete scans older than 180 days.
./bin/pqcscan history prune --database .pqcscan/history.db --keep 25 --older-than 4320h
```

The database is created with mode `0600`; new parent directories are `0700`. Store it in a private directory, exclude it from source control, back it up only under an approved data policy, and remember that owner email is personal data. SQLite history contains findings and evidence already present in JSON reports, never private-key bodies.

Outputs are `report.json` and `report.html`. The scanner reads supported source files and public certificates (`.pem`, `.crt`, `.cer`, and `.der`); it skips `.git`, dependencies, and build directories. It does not execute target code or make network calls.

Public certificate findings include public-key algorithm and size/curve, signature algorithm, subject, issuer, and validity dates. Only PEM blocks named `CERTIFICATE` are handed to the X.509 parser. Private-key PEM blocks are ignored by the certificate scanner, and repository key findings remain marker-only: key bodies, fingerprints, and private parameters are never included in reports.

### Scan an explicitly authorized TLS endpoint

```bash
./bin/pqcscan tls \
  --endpoint example.com:443 \
  --allow-host example.com \
  --server-name example.com \
  --timeout 5s \
  --owner-name "Alex Morgan" \
  --owner-email "alex.morgan@example.com" \
  --owner-team "Platform Security" \
  --platform "Google Cloud" \
  --output pqcscan-output/example-tls
```

TLS probing never runs as part of `pqcscan scan`. The endpoint must include a port and its normalized host must exactly match a repeated `--allow-host` value. Resolution is pinned before dialing, all returned addresses are validated, non-public/reserved ranges are rejected, TLS 1.2 is the minimum, certificate verification remains enabled, and the timeout cannot exceed 30 seconds. See `docs/TLS_NETWORK_SECURITY.md`.

TLS assets require a named person and valid email plus a platform. `last_scanned` is generated automatically when collection completes; callers cannot override it. Reports separate negotiated key establishment from certificate-chain authentication. Hybrid ML-KEM negotiation with a classical certificate chain resolves YELLOW as a transitional posture.

## Governed suppressions

Place `.pqcscan-suppressions.json` at the repository root when a reviewed finding should not affect readiness. Each entry requires a unique ID, rule ID, relative path, owner, justification, and `YYYY-MM-DD` expiry. An optional line narrows the match. Expired, malformed, duplicate, absolute, or escaping entries reject the scan. Private-key findings are never suppressible.

```json
{
  "version": 1,
  "suppressions": [{
    "id": "package-description-rsa",
    "rule_id": "rsa",
    "path": "node/package.json",
    "owner": "Security Engineering",
    "justification": "Package description only; no active RSA operation",
    "expires": "2030-01-01"
  }]
}
```

Suppressed findings remain in JSON and HTML with `suppressed` and `suppression_id`. The report records every configured suppression and whether it was used; unused entries should be reviewed and removed.

## Safety and limitations

- Private-key files are inspected only until a PEM header marker is found. Findings contain the path, line, normalized marker type, and a constant message; encoded bodies are not retained or rendered.
- Opaque `.p12`, `.pfx`, `.pkcs12`, `.jks`, and `.keystore` files are never opened. They produce a marker-only GRAY finding based on file type, without parsing or retaining container bytes.
- Pattern detection is intentionally conservative and can produce false positives/negatives. Findings carry `MEDIUM` confidence until AST-backed detectors are added.
- Python source is parsed by `python-tree-sitter-v1`; syntax-tree comment nodes and standalone string-expression docstrings are removed before rule evaluation.
- Common Python `rsa`, `ec`, `padding`, and `x25519` import aliases are canonicalized for rule matching while displayed evidence remains unchanged. Full node-derived call and argument extraction remains in progress.
- Every candidate file is canonically resolved before opening. Symlinks resolving outside the authorized repository root become structured scan failures and prevent GREEN.
- Candidate files are limited to 2 MiB and the aggregate target to 50 MiB. NUL-containing binary inputs fail closed. Limits are intentionally compile-time constants for the MVP.
- Owner email is report metadata and should be treated as personal data. A future notification service requires authenticated authorization, verified identities, opt-in policy, audit logging, and rate limiting.
- Every JSON report is validated against the embedded schema before being written. A test guarantees the embedded schema matches `docs/schema/report.schema.json`.
- Go source uses `go/parser`/AST to suppress comments, normalize import aliases, and emit full call facts with arguments. Parse failures fall back to MEDIUM-confidence patterns.
- Java and JavaScript/TypeScript adapters suppress line/block comments, preserve algorithm strings, extract bounded multiline call facts, and canonicalize Java static imports and common Node `crypto` aliases. They report MEDIUM confidence until native Tree-sitter grammars replace the lexical parser.
- C, C++, C#, and Rust line/block comments and shell, Ruby, YAML, TOML, INI, properties, and OpenSSL-style configuration comments are removed before rule matching. Quoted `#` characters and active configuration directives remain searchable.
- Findings prefer semantic-call evidence and retain a backward-compatible primary `location`. When multiple lines support the same cryptographic use, ordered `locations` are included in JSON and rendered together in HTML. Separate calls remain separate findings.
- Suppressions are deterministic policy inputs, not deletion rules. They exclude matched findings from readiness and active summary counts but preserve the full observation and governance record.
- AES-GCM is inventoried as GREEN in the basic quantum-readiness dimension, but configuration, key size, implementation, and organizational policy still require validation.
- Coverage reports discovered, scanned, skipped, unsupported, and failed files. Incomplete coverage prevents GREEN but does not mask known RED/YELLOW risk.
- The certificate package inventories local public PEM/DER certificates. The TLS package runs only through the explicit `pqcscan tls` command and enforces allowlist, address, timeout, SNI, and certificate-verification controls.
- The embedded CryptoDB is versioned and reviewable. AI is not in the compliance decision path.

## Project map

`cmd/pqcscan` is the CLI; `internal/scanner` holds plugin contracts and implementations; `internal/cryptodb` contains detection data; `internal/policy` evaluates status; `internal/report` renders artifacts; `internal/storage/sqlite` provides optional local history; `testdata/repositories` contains synthetic fixtures; `scripts/test-portfolio.sh` runs external acceptance tests; `docs/schema` contains the report JSON Schema; and `docs` contains HLD, LLD, ADRs, backlog, and threat model.

See [TODOS.md](TODOS.md), [ROADMAP.md](ROADMAP.md), [High-Level Design](docs/HLD.md), and [Low-Level Design](docs/LLD.md).
