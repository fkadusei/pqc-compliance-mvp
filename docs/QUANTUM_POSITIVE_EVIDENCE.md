# Reviewing positive quantum evidence locally

PQCScan now distinguishes a narrowly observed post-quantum exchange from whole-asset readiness. The preview does **not** turn any result GREEN. It leaves the existing report's PQC status unchanged.

Build the updated CLI with `make build`. After creating a fresh `report.json`
with `pqcscan scan` or `pqcscan tls`, run:

```bash
./bin/pqcscan quantum-evidence --report /absolute/path/to/report.json
```

The command prints a versioned JSON review to standard output and does not overwrite the report or write a database row. Use a trusted, already redacted PQCScan report; the command checks its format and consistency but does not authenticate its origin. The output has no source location, snippet, certificate body, private key, full policy or free-form target text.

For a safe repository demonstration, choose a new output directory and scan the
synthetic RSA fixture, then review its JSON:

```bash
./bin/pqcscan scan --output /tmp/pqcscan-positive-demo-1 testdata/repositories/rsa
./bin/pqcscan quantum-evidence --report /tmp/pqcscan-positive-demo-1/report.json
```

Expect `reported_pqc_status: RED`, `whole_asset_approval: NOT_GRANTED`, and no
qualified handshake observation. The real in-memory TLS test in
`internal/quantumevidence` demonstrates `OBSERVED_SCOPED` for one negotiated
hybrid group without contacting an external system.

The output separates:

- `reported_pqc_status`: the original RED or GRAY determination.
- `whole_asset_approval`: always `NOT_GRANTED` in this preview.
- `coverage.collector_complete`: whether the report's collectors finished without recorded failures. `semantic_completeness` remains false: even a complete file count cannot prove all cryptographic uses were found.
- `key-establishment`: `OBSERVED_SCOPED` only for a complete single-endpoint TLS 1.3 handshake with exact, internally consistent negotiated hybrid group evidence. It is not an assertion about other handshakes or certificate authentication.
- `authentication`: a known classical certificate dependency, or `NOT_EVALUATED` while positive certificate requirements remain unimplemented.
- `source_only_pqc_candidates`: repository ML-KEM/ML-DSA pattern findings; they are inventory leads, not runtime proof.

A hybrid TLS exchange alongside an RSA/ECC certificate can therefore show scoped key-establishment evidence and a separate classical authentication dependency while the original PQC status remains RED. A source-code mention can increase the candidate count but cannot establish a positive exchange. Missing, contradictory, partial or unreviewed evidence stays UNKNOWN; a known classical exchange is not diluted by a hybrid one.

This is locally tested preview capability only. It does not integrate with hosted signed results, PostgreSQL or the dashboard, and it is not production qualification. A later governed version must bind positive obligations to signed evidence, require receiver recomputation, define complete asset/use coverage and obtain independent qualification before any affirmative whole-asset result can be considered. See [ADR 0225](adr/0225-scoped-positive-quantum-evidence-preview.md) and [validation](VALIDATION.md).
