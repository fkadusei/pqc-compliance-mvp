# ADR 0233: Admit one pinned whole public repository as scanner-quality evidence

Date: 2026-10-01
Status: accepted; bounded PQC-052B2G1 candidate, not independent approval or B2 completion

## Context

The existing quality suite has small synthetic cases and two pinned public Go example files, but no unchanged whole public repository. Easy positive snippets can inflate measured ratios, while a full tracked repository adds realistic tests, metadata and unsupported file types. Public source is an untrusted test input: it must not become product code, execute in CI, bring private material, or silently inherit upstream network/build authority.

## Decision

- Admit all 31 tracked files of `google/uuid` tag `v1.6.0`, resolved commit `0f11ee6918f41a04c201eceeadf612a377bc7fbc`, under top-level `testdata/public_repositories/google-uuid-v1.6.0/repo`. Retain the full upstream BSD 3-clause license and content unchanged; exclude only Git metadata, which is not tracked source. Keep provenance and a canonical test-only SHA-256 snapshot identity outside the upstream `repo/` subtree. An adjacent `.gitattributes` disables whitespace warnings only for the vendored subtree because upstream README bytes include trailing spaces; the identity test still rejects content drift. The checksum is not an upstream signature, product cryptographic profile or compliance authority.
- Test only the real default scanner/engine against the fixed offline snapshot. The test does not import, compile, install, execute or fetch the target, and checks a bounded 31-file regular-file inventory, exact snapshot/attribution, authored direct primitive oracles and observed coverage. Putting source under top-level `testdata/` keeps upstream crypto imports outside PQCScan production source and leaves the crypto-agility gate intact.
- Author the first desired direct-use oracle from `hash.go`: `md5.New()` line 50 and `sha1.New()` line 58. The scanner currently finds both. Keep `uuid_test.go`'s `NewMD5`/`NewSHA1` helper calls and `uuid.go`'s `crypto/rand.Reader` references as explicit **review questions**, not invented true positives or false negatives. The sample scans 24 of 31 discovered files, intentionally skips five, analyzes one manifest and has two unsupported extensionless files; therefore its PQC status stays GRAY. Classical/standards RED for the observed hashes is a deterministic current output, not an adjudicated statement that name-based UUID generation is cryptographic integrity or signing.
- Separate authored oracle, observed checkpoint, license/provenance and reviewer decision. No one may mark the candidate independently reviewed or use its two matching calls as a Java/Go ecosystem precision/recall threshold. External customer/defense/financial samples remain in restricted approved evidence systems, not this Git repository.

## Limits and follow-up

The snapshot is a small Go module, not an enterprise service. It does not prove active builds, reachability, whole-program wrappers, runtime provider behavior, harmlessness of MD5/SHA-1 in every use, positive cryptographic RNG inventory, or representative resource behavior. Two unsupported extensionless files prevent complete coverage, even though they appear non-source. `PQC-052B2G2` must add other licensed/approved representative repositories and obtain non-author oracle adjudication before proposing per-cell thresholds. Context-sensitive assessment of name-based UUID hashes and positive CSPRNG inventory remain separately tracked scanner/policy gaps; no automatic GREEN or policy override follows from this fixture.
