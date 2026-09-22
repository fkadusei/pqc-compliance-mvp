# ADR 0213: Conservative AES/GCM construction evidence

Date: 2026-09-22. Status: Accepted; bounded PQC-052C1B.

## Decision

[Go AES NewCipher](https://pkg.go.dev/crypto/aes#NewCipher) constructs an AES block; [cipher NewGCM](https://pkg.go.dev/crypto/cipher#NewGCM) constructs GCM over a supplied block. Do not infer AES-GCM from either token alone or from two calls merely coexisting in a file.

CryptoDB 1.6.0 removes `aes.newcipher` and bare `newgcmwithtagsize` from the AES-GCM rule. New `aes-block` and `gcm-block` rules retain bounded observations with PQC status GRAY, no manufactured quantum vulnerability and no inferred key size. AES block has unknown mode; GCM construction has GCM mode but unresolved block algorithm. New findings require review even when both calls appear. Other languages' explicit AES-GCM patterns remain.

For valid Go, go-ast-v3 admits these constructor facts only from exact unshadowed `crypto/aes` or `crypto/cipher` imports. It does not admit AES-GCM until a future reviewed dataflow implementation proves the linkage. Unknown/shadowed/duplicate imports close. Malformed-source lexical candidates remain labelled fallback and GRAY, not verified calls.

Classical profile `SP-800-131A-Rev2+FIPS-186-5/pqcscan-1.2.0` requires review for unresolved construction. The existing enforced short-GCM-tag check remains RED/DISALLOWED when a known tag is below 96 bits, even though PQC readiness remains GRAY. This is a product conservative-assessment rule, not a claim that a constructor is inherently insecure. Schema 1.4.0 fields/enums already represent these facts; no wire/database migration is required.

Matrix 1.2.0 and corpus 1.3.0 document the new vocabulary. The AES oracle now expects a generic AES observation instead of excluding it as previously out of vocabulary. Observed checkpoints are separately reviewed; this is not changing expected answers to accept the old GCM false positive.

## Compatibility and limits

New scans may change GREEN to GRAY and replace AES-GCM findings with generic constructor records. Do not rewrite historical reports or silently update organization profile/job ruleset pins. Existing governed compatibility checks remain authoritative for older pinned jobs. Findings/CBOM/display strings remain schema-compatible, but clients must not use a hardcoded closed list of algorithm names.

No linked block/mode dataflow, key-length propagation, runtime reachability, nonce correctness, wrapper resolution or full ecosystem qualification is claimed. Eight integration scenarios cover aliases, lookalikes, shadowing, malformed fallback, unknown block, both constructors and short tags. Existing explicit AES-GCM detections in other languages remain regression-tested. Broader B2 and independent review remain open; Python attribution/dataflow is next under C2.
