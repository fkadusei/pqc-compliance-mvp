# Pinned public Go source: gorilla/securecookie v1.1.2

- Upstream: [gorilla/securecookie](https://github.com/gorilla/securecookie).
- Exact public tag: [`v1.1.2`](https://github.com/gorilla/securecookie/tree/v1.1.2).
- Resolved commit: [`eae3c1840ec4adda88a4af683ad0f60bb690e7c2`](https://github.com/gorilla/securecookie/tree/eae3c1840ec4adda88a4af683ad0f60bb690e7c2).
- Git tree: `7b2fa163f2a9e392ac6ff2650de5903726aa09f3`.
- Admission: the reviewer-stage shallow checkout was verified at that detached
  commit; `git archive HEAD` copied all 14 tracked files into `repo/`, without
  Git metadata. A recursive comparison found no byte difference. No symlink,
  submodule or private-key-body marker was admitted. The exact upstream
  BSD-style `LICENSE` is retained unchanged under `repo/`; illustrative test
  or README key strings are not operational credentials.
- Test-only sorted path/NUL/body/NUL SHA-256 snapshot identity:
  `d8f7c1779647f323a306681c7e7d60d3d7c253e53cf8db8c7e889386ddef2315`.
  This detects fixture drift; it is neither upstream signature validation nor
  product cryptographic posture evidence.

The independently frozen Stage 1 worksheet and Stage 2 adjudication of
2026-10-06 remain outside Git. The reviewer first recorded direct runtime,
test-only and negative sites without seeing PQCScan answers, then accepted
the original four scanner observations as true positives with no extras and
identified missing runtime MAC interface computation, constant-time compare,
CTR stream operations and crypto/rand reads. The author had seen aggregate Stage 1
site counts before drafting exact source expectations; the partial-blindness
limit is preserved. This public fixture contains no reviewer worksheet,
customer source or private report.

The C9F bounded Go source slice added exact direct
`crypto/subtle.ConstantTimeCompare` and selected `crypto/rand` read evidence.
Both native and non-cgo modes at that checkpoint reported the original two runtime HMAC and two
test-only HMAC/AES sites plus `securecookie.go:384` comparison and `:517` RNG
read. The fixture still has 14 discovered, eight scanned, five skipped and one
unsupported file (`.editorconfig`); zero failed files and GRAY posture.
The C9G checkpoint now additionally represents the two exact NewCTR/
immediate same-local XORKeyStream source regions at `:402-403` and `:420-421`,
for eight findings in each build. Both regions are transform-source only;
block algorithm, IV source/uniqueness, encrypt/decrypt direction and runtime
remain unresolved. `hash.Hash.Write`/`Sum`, the linked IV call at `:397`,
conditional AES factory call at `:229`, build selection and deployed
parameters remain unrepresented or unknown.

One reviewed library is not a Go ecosystem accuracy rate, a complete
application, approved deployment, or production qualification. Target code is
never compiled, imported, executed, installed or fetched by ordinary tests.
