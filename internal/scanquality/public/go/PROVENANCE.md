# Licensed public source examples

Upstream: https://github.com/golang/go

Release: **go1.26.6**. Resolved commit: **1ea5a71ad8ceb7b9f16b4b6f8ea4739a4327dd6e**.

- `md5.txt`: unchanged `src/crypto/md5/example_test.go` from [the pinned revision](https://github.com/golang/go/blob/1ea5a71ad8ceb7b9f16b4b6f8ea4739a4327dd6e/src/crypto/md5/example_test.go).
- `sha1.txt`: unchanged `src/crypto/sha1/example_test.go` from [the pinned revision](https://github.com/golang/go/blob/1ea5a71ad8ceb7b9f16b4b6f8ea4739a4327dd6e/src/crypto/sha1/example_test.go).
- `LICENSE`: upstream BSD-3-Clause license from that same revision, retained in full. Copyright headers are retained.

Retrieved through GitHub's contents API on 2026-09-22. Only the local filenames change to `.txt` so Go cannot execute or compile them as tests. The runner writes each as `example_test.go` into its own private temporary scan directory. It never runs the examples, opens their named `file.txt`, or fetches upstream at measurement time.

Desired oracle, authored before measurement: lines 16 and 36 construct the named hash; line 25 performs the one-shot hash. Imports, prose and output comments are not additional cryptographic uses. Expected detection is three MD5 uses and three SHA-1 uses respectively. No key parameters are expected. This checks inventory detection only, not policy purpose inference or runtime reachability.

Review: author-reviewed; independent review pending. These two upstream test files are not representative enterprise repositories and do not establish support for every API or any library version range. Do not infer a safe hash recommendation from an inventory test.
