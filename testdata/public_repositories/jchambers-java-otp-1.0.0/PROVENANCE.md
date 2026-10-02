# Pinned Java/JCA whole-repository quality candidate

- Upstream: [jchambers/java-otp](https://github.com/jchambers/java-otp).
- Selected tag: [`java-otp-1.0.0`](https://github.com/jchambers/java-otp/tree/java-otp-1.0.0).
- Annotated tag object: `f7603963872436cbc8b3374505daf325addc122b`.
- Resolved commit: `e5e4553783d767daf59df1fea33719181be5bf4b`.
- Project license: full upstream [MIT license](repo/LICENSE), copyright 2016 Jon Chambers; retained unchanged. Maven wrapper source headers additionally identify Apache 2.0. Their attribution is retained, with a supplemental [Apache license](LICENSE.APACHE-2.0) and [Maven wrapper notice](NOTICE.MAVEN-WRAPPER) outside the unchanged upstream subtree.
- Snapshot: all 21 tracked files, 99,535 bytes, copied unchanged into `repo/`; only untracked Git metadata is excluded.
- Test-only canonical SHA-256 path/content identity: `314c1427b08276fa19d8afb6ca8964806e3bbe4724e35135274ede061498f5ca`.
- Acquisition: GitHub tree metadata was reviewed first, then a depth-one clone was resolved to the exact commit with repository hooks disabled. No Maven/Java target, benchmark, wrapper, workflow, package installation or dependency was executed. Text files only; no symlink, key container, private-key body or deployed credential was admitted.

The upstream RFC test inputs include public, non-deployable OTP test-vector bytes and example passwords. They are published conformance examples, not organization credentials. They must never be used as installation defaults or live keys. Build/deployment files contain references to external publishing/signing credentials, not their values; retaining their text grants no network, build, credential or execution authority. The adjacent `.gitattributes` freezes upstream bytes/line endings and scopes whitespace exceptions to this fixture alone.

The supplemental license comes from [the Apache Software Foundation](https://www.apache.org/licenses/LICENSE-2.0.txt). Wrapper attribution comes from [Apache Maven Wrapper 3.3.4's NOTICE](https://github.com/apache/maven-wrapper/blob/maven-wrapper-3.3.4/NOTICE); its trailing whitespace is normalized while notice text is preserved. These supplemental legal records are outside `repo/` and do not change its 21-file source identity.

## Desired source observations, authored before scanning

The independent test-only oracle is [java_otp_desired.json](../../../internal/scanquality/testdata/java_otp_desired.json). It names four `javax.crypto.Mac.getInstance(...)` factory/probe sites and two `javax.crypto.KeyGenerator.getInstance(...)` factory sites. Library, example, test-availability and benchmark roles remain distinct. These are desired unresolved JCA inventory observations, not claims that every generic MAC is HMAC or that any operation executes in production.

The benchmark has an explicit `keyGenerator.init(512)` source configuration; the example derives an initialization size from `getMacLength() * 8`, which remains unresolved. Neither an OTP digit count nor a digest-name suffix is a key-size observation. Known HMAC constants, wrapper calls, `Mac.doFinal`, `generateKey`, public test vectors and Maven benchmark/test selection remain separate interpretation questions. The oracle does not execute or infer runtime behavior.

## Observed checkpoint and limits

The native scan currently emits zero findings and zero recognized crypto-library declarations. That leaves all six authored factory/probe observations unrepresented; it is a semantic inventory gap, not proof that this repository has no cryptography. Non-cgo measurements are maintained separately in the regression test. Coverage discovers 21 files, scans 14, intentionally ignores three, skips one manifest, analyzes one Maven manifest and leaves `.cmd`, `.html` and the extensionless wrapper unsupported. All readiness dimensions remain GRAY.

This small library is one Java/JCA candidate, not an enterprise corpus or acceptance threshold. Generic MAC versus HMAC attribution, local/wrapper parameter tracing, positive symmetric key-generation inventory, source-role treatment and policy purpose require further implementation and non-author adjudication. The snapshot identity is neither a trusted upstream signature nor a product cryptographic profile. Customer/defense/financial evidence remains in approved restricted systems. See [ADR 0237](../../../docs/adr/0237-java-jca-whole-repository-evidence.md).
