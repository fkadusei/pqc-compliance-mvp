# Scanner acceptance checkpoint: PQC-052C3

## Outcome

On 2026-09-22, the existing `make test-real-scan-dashboard` harness passed against the local PostgreSQL 17 development container. It used the scanner implementation at commit `b53d7cf` and the repository-owned RSA fixture, not customer source or a fixture-only dashboard response.

| Step | What was exercised |
| --- | --- |
| Scan | Real default engine, five repository files, five RSA findings |
| Evaluate | Built-in PQC and classical/standards evaluation; PQC RED, classical GRAY, standards GRAY |
| Sign and accept | Test runner registration, lease-bound ML-DSA-65 + Ed25519 submission and normal PostgreSQL acceptance transaction |
| Project | Authenticated evaluation API/BFF and minimized asset-detail response |
| Render | React asset page rendered the exact captured BFF response; RSA 2048/3072, estimated 112/128-bit strengths and operations were asserted |

Implementation versions: application 0.100.0, CryptoDB 1.6.0, native Python v3, Go AST v3, classical profile `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.4.0`, product report schema 1.4.0 and asset-detail schema 1.2.0. The support matrix is 1.4.0. The expected key-size set is unchanged; the current detection count is five, not the historical six.

`COMPLETE` in this fixture response describes the measured file/evidence coverage (five of five files). It does not mean all Go/Python semantics or enterprise ecosystems are qualified. The GRAY classical result remains visible rather than being promoted to approval.

## Important limits

- This is a controlled evaluation harness, not production qualification, released-worker execution or an interactive hosted dashboard.
- Signing identities and OIDC/session governance are test fixtures. The job's ruleset/policy digests and repository commit reference are placeholders; this test does not prove authentic release-artifact pinning or real repository acquisition. Actual scanner implementation versions are recorded above separately.
- The backend path uses real local HTTP/TLS and PostgreSQL. The React stage consumes the captured response through a test transport in a component test; it is not a real-browser login or live browser network round trip.
- The temporary response is created exclusively with mode 0600. The harness cleans its temporary directory and test organization; it does not reset the development database. No credentials or signing private material are included in this checkpoint or response.
- Broader representative corpora, fresh native-platform CI, independent review and production qualification remain separate evidence requirements. PR/CI results are delivery evidence, not a replacement for these requirements.

## Reproduce

With the protected local PostgreSQL integration environment loaded as described in the [database guide](admin/DATABASE_OPERATIONS.md), run:

```bash
make test-real-scan-dashboard
```

Expect the backend lifecycle test and the React test to pass, followed by the scan-to-React success message. This command does not start a persistent dashboard or provide a login URL. For scanner-only checks, use `make test-scanner-quality`.

See [scanner quality](SCANNER_QUALITY.md), [validation evidence](VALIDATION.md), [current status](STATUS.md) and [risk-based test selection](TESTING_STRATEGY.md). Review the PR associated with `agent/scanner-corpus-breadth` for exact remote checks and delivery state.
