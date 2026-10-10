# Scanner support matrix

Generated from `internal/supportmatrix/matrix.json`; do not edit this view independently.

Schema: 1.0.0. Matrix: 1.31.0. CryptoDB: 1.24.0. Quality: **unmeasured**.

Repository detection capabilities; not installed-build attestation or production ecosystem qualification.

- No row is production-qualified; PQC-052B must measure per-profile precision/recall and parameter accuracy.
- Detector confidence labels are implementation labels, not measured probabilities.
- File traversal completeness does not establish semantic completeness. This matrix does not change runtime posture or fix coverage-policy gaps.
- No target compilation, imports, execution, dependency installation or network access is authorized by a capability entry.
- Parameters are currently interpreted downstream by internal/classical/classical.go; extraction and policy separation remains planned.

## Dependency lockfiles — Recognized npm crypto-library package-table records

- ID: `npm-lockfile-records`
- Status: **declaration-only**; quality: **unmeasured**
- Extensions: See API families; no standalone extension mapping
- Library/API release range: Recorded semver only; no installed-version or artifact verification.
- Parser: npm-package-lock-v1: bounded duplicate-aware JSON projection
- Fallback: Unsupported or ambiguous input fails manifest coverage; no package-manager fallback
- API families: package-lock.json packages table v2/v3
- Operations: Lockfile inventory only; no algorithm-use inference
- Parameters: Name, recorded version, source file and recorded dev/optional flags

Limitations:

- Only package-lock.json v2/v3 node_modules package-table layouts and recorded semver; links, workspaces, aliases and unsupported crypto versions fail coverage.
- No manifest reconciliation, dependency graph, per-installation identity, source origin or integrity verification.
- Identical name/version/flag records in one lockfile collapse; distinct versions remain.

Implementation:

- [internal/scanner/manifest/npm_lock.go](../internal/scanner/manifest/npm_lock.go)
- [internal/scanner/manifest/manifest.go](../internal/scanner/manifest/manifest.go)

Existing test references (not accuracy measurements):

- [internal/scanner/manifest/npm_lock_test.go](../internal/scanner/manifest/npm_lock_test.go): `TestNPMLockRecordedVersionsAreSeparateAndMinimized`
- [internal/scanner/manifest/npm_lock_integration_test.go](../internal/scanner/manifest/npm_lock_integration_test.go): `TestLockfileEvidenceCannotBecomeSourceCrypto`

## Python — cryptography asymmetric APIs

- ID: `python-cryptography`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .py
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: python-tree-sitter-v4: portable cgo parser; inert string parts masked, f-string expression calls retained, bounded direct imports and one-hop local RSA wrapper literals
- Fallback: python-lexical-v2: inert strings masked; malformed strings and call-shaped f-string interpolation fail coverage when native parsing is unavailable
- API families: rsa.generate_private_key; ec.generate_private_key; ec.ECDSA; ec.ECDH; X25519PrivateKey
- Operations: source-call candidate; runtime execution not established
- Parameters: RSA key_size literal; recognized curve/algorithm identifiers

Limitations:

- Aliases limited to reviewed rsa/ec/padding/x25519 import patterns; no package identity/type proof.
- CGO_ENABLED=0 and rejected or over-budget parses use lexical fallback; native Windows execution is not yet qualified.

Implementation:

- [internal/detector/detector.go](../internal/detector/detector.go)
- [internal/detector/python_mask.go](../internal/detector/python_mask.go)
- [internal/detector/python_treesitter.go](../internal/detector/python_treesitter.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/python_treesitter_test.go](../internal/detector/python_treesitter_test.go): `TestNativePythonPortableMultilineAndComments`
- [internal/scanquality/python_inert_source_test.go](../internal/scanquality/python_inert_source_test.go): `TestPythonQuotedMigrationTextCannotBecomeRSAEvidence`
- [internal/scanner/repository/repository_test.go](../internal/scanner/repository/repository_test.go): `TestAliasedPythonCallProducesSemanticFinding`

## Go — Go standard crypto packages and selected golang.org/x/crypto APIs

- ID: `go-stdlib`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .go
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: go-ast-v4 base; go-ast-v5 RNG/subtle; go-ast-v6 CTR; go-ast-v7 six bounded restic-gap API forms; cgo-independent standard parser
- Fallback: pattern-fallback on invalid or unavailable source; v5 RNG/subtle, v6 CTR and v7 restic-gap rules require successful AST admission
- API families: rsa.GenerateKey; rsa.SignPKCS1v15/VerifyPKCS1v15/SignPSS/VerifyPSS; ecdsa.GenerateKey; ecdh.P256; aes.NewCipher; hmac.New; crypto/rand versus math/rand; crypto/rand.Read and io.ReadFull(crypto/rand.Reader); crypto/subtle.ConstantTimeCompare; crypto/cipher.NewCTR and immediate local XORKeyStream; golang.org/x/crypto/scrypt.Key; golang.org/x/crypto/poly1305.Sum and Verify; crypto/sha256.New and Sum256; golang.org/x/crypto/openpgp.CheckArmoredDetachedSignature
- Operations: source-call candidate; runtime execution not established
- Parameters: RSA GenerateKey literal bit count; recognized algorithm/curve and operation arguments; direct RSA signature role, declared PKCS1v1.5/PSS and closed hash selector; no actual key/digest-input proof; exact crypto/rand.Read, crypto/rand.Reader.Read and io.ReadFull(crypto/rand.Reader) source calls; no output or entropy-quality proof; exact crypto/subtle.ConstantTimeCompare source call; no successful authentication proof; exact crypto/cipher.NewCTR source construction and only immediate same-local XORKeyStream linkage; mode CTR, but block algorithm, IV source and transform direction unresolved; six v7 direct scrypt/Poly1305/SHA-256/OpenPGP source forms; bounded direct scrypt integer request literals only, no inferred actual cost or key strength

Limitations:

- Import basename/alias normalization is syntactic, not package type-checking.
- No go build-tag selection or interprocedural resolution.
- AES block and GCM construction are separate GRAY observations; no block-to-mode dataflow linkage or safe-use claim is inferred.
- RSA signature arguments and enclosing wrapper bodies remain opaque. SignPSS options can override its declared hash; unknown options lower digest certainty. VerifyPSS ignores opts.Hash. Dot/function-value aliases, receiver crypto.Signer methods, key strength, actual digest input, salt/entropy and runtime/FIPS approval remain unproven.
- Go RNG/subtle v5 requires exact imports, unshadowed package names and selected direct call shapes. Arguments and enclosing wrappers are opaque; invalid arity, dot/function-value aliases, other crypto/rand or crypto/subtle APIs, io.Reader aliases, result use, entropy quality and runtime execution remain unresolved. Over 1024 selected calls fails semantic coverage.
- The reviewed securecookie v1.1.2 whole-tree sample has source-only RNG, constant-time comparison and immediate CTR stream linkage in both builds; MAC interface computation and conditional AES factory remain unrepresented. One small library cannot qualify Go accuracy.
- CTR v6 supports exact direct NewCTR constructors and immediate same-lexical-block local XORKeyStream calls, including nested blocks. Branch/loop execution and cross-block linkage, reassignment/escape, aliases, input IV provenance, AES linkage, nonce safety, authenticated encryption and runtime direction remain unresolved. CTR is in the algorithm label; the current typed report parameter contract does not expose CTR mode.
- V7 admits only exact-import unshadowed Key, Sum/Verify, New/Sum256 and CheckArmoredDetachedSignature forms with fixed arities; arguments and wrappers are opaque except direct non-secret scrypt integer request literals bounded to 0..1e9. No constant propagation, actual KDF cost/key size, Poly1305 nonce/key correctness, hash stream-finalization, OpenPGP key/hash/signature strength, deployed build/purpose or compliance approval. New SHA constructors have UNKNOWN/LOW operation, all new calls remain GRAY/review. A shared 1024-source-call cap fails coverage on overflow.
- RESTIC-SCANNER-1 measures 23 new direct API locations in one unchanged 544-file public text selection, not a whole-application 41-operation oracle, fresh blind holdout, Go-wide accuracy rate or production qualification. TLS configuration and generalized dataflow remain excluded.

Implementation:

- [internal/detector/go_ast.go](../internal/detector/go_ast.go)
- [internal/detector/go_source.go](../internal/detector/go_source.go)
- [internal/detector/go_ctr.go](../internal/detector/go_ctr.go)
- [internal/detector/go_restic_source.go](../internal/detector/go_restic_source.go)
- [internal/cryptodb/go_restic_source.go](../internal/cryptodb/go_restic_source.go)
- [internal/detector/go_rsa.go](../internal/detector/go_rsa.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/go_ast_test.go](../internal/detector/go_ast_test.go): `TestGoASTAnalyzerAliasAndComments`
- [internal/detector/go_rsa_test.go](../internal/detector/go_rsa_test.go): `TestGoRSASignatureOwnershipAndPrivacy`
- [internal/detector/go_source_test.go](../internal/detector/go_source_test.go): `TestGoDirectRandomAndComparisonSourcesAreExactAndOpaque`
- [internal/scanquality/public_repository_securecookie_test.go](../internal/scanquality/public_repository_securecookie_test.go): `TestPinnedSecurecookieGoSourceObservations`
- [internal/detector/go_ctr_test.go](../internal/detector/go_ctr_test.go): `TestGoCTRImmediateLocalUseAndConstructionStayDistinct`
- [internal/detector/go_restic_source_test.go](../internal/detector/go_restic_source_test.go): `TestGoResticSixOwnedOpaqueForms`
- [internal/scanquality/restic_scanner_1_ledger_test.go](../internal/scanquality/restic_scanner_1_ledger_test.go): `TestResticScanner1FrozenSourceLedger`

## Java — JCA/JCE call families

- ID: `java-jca`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .java
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: java-tree-sitter-v4 for existing rules; java-tree-sitter-v5 for bounded MessageDigest/SecretKeyFactory factory rules; cgo plus bounded shared configuration reader
- Fallback: java-lexical-v4 for existing rules; java-lexical-v5 for bounded MessageDigest/SecretKeyFactory factory rules; unsafe syntax/budget fails file coverage
- API families: KeyPairGenerator.getInstance/initialize; Cipher.getInstance; Signature; KeyAgreement; MessageDigest; MessageDigest.getInstance (bounded selector or unresolved hash-factory request); Mac.getInstance (selected HMAC literals or neutral unresolved factory); KeyGenerator.getInstance (neutral unresolved symmetric-key factory); SecretKeyFactory; SecretKeyFactory.getInstance (PBKDF2/PBE, AES/ARCFOUR/ChaCha20/DES/TDEA, or unresolved secret-key factory request)
- Operations: source-call candidate; runtime execution not established
- Parameters: Literal algorithm names; reviewed typed-receiver initialization and curve arguments

Limitations:

- No reflection, provider implementation verification, whole-program overload/type resolution or JVM build variants.
- Simple JCA/JCE receivers require one exact explicit type import; fully qualified calls remain eligible and wildcard imports are not resolved.
- Same-file crypto-named type conflicts are suppressed; project-wide imports and generated sources remain unresolved. Malformed-source raw pattern fallback fails collection coverage.
- Exact JCA factories retain unresolved inventory or allowlisted configured selectors. Selected final String/int constants and pure private static zero/one-argument wrappers are read without execution; other expressions stay unknown.
- Same-method uniquely bound KeyGenerator receivers expose one unconditional init request before generation. Computed output lengths, mutation, alias/escape, conditional or duplicate init, shadows, ambiguous/ill-typed wrappers and generated-key strength stay unresolved. Minimum-key policy requirements do not treat these factory requests as actual key evidence.
- Factory admission is bounded to 2 MiB, 1024 call starts, 16 KiB per call and 256 delimiter depth. Unicode preprocessing and budget/syntax failure close file coverage. File-wide name conflicts are conservative, not compiler scope resolution; same-rule same-line sites are coalesced.
- MessageDigest/SecretKeyFactory getInstance calls are separate factory-observation rules; provider implementation, successful runtime use, actual hashing/derivation, key material, salt, iterations, and output strength remain unproven.
- The bounded SHA and SHA1 aliases are interpreted as the common SHA-1 selector; provider-specific alias tables, custom providers, reflection, and dynamic selectors are not resolved. Unsupported selectors are emitted only as unknown, never copied from source.
- PBKDF2/PBE PRF digests are metadata on the KDF/PBE factory, not standalone MessageDigest use. MD5/SHA-1 hashes, ARCFOUR/RC4, and obsolete DES/TDEA factories are classical RED; PBKDF2/HMAC-SHA1 is YELLOW for explicit legacy/policy review; other modern/unknown requests remain GRAY and never imply PQC readiness.
- The new hash/secret-key factory rules use Java detector v5; unchanged Java call families retain v4 collector identity. Bouncy Castle ecosystem coverage is not implied by JCA call recognition.

Implementation:

- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/detector/cstyle.go](../internal/detector/cstyle.go)
- [internal/detector/java_factories.go](../internal/detector/java_factories.go)
- [internal/detector/java_configuration.go](../internal/detector/java_configuration.go)
- [internal/cryptodb/java_jca.go](../internal/cryptodb/java_jca.go)
- [internal/classical/java_jca.go](../internal/classical/java_jca.go)
- [internal/scanner/repository/repository.go](../internal/scanner/repository/repository.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/java_factories_test.go](../internal/detector/java_factories_test.go): `TestJavaFactoryAdmissionAndMinimalFacts`
- [internal/detector/java_factories_test.go](../internal/detector/java_factories_test.go): `TestJavaJCAFactorySelectorsAreBoundedAndVersionedByRule`
- [internal/detector/java_factories_test.go](../internal/detector/java_factories_test.go): `TestJavaJCAFactoryAdmissionRejectsLookalikesAndNames`
- [internal/scanquality/java_jca_factory_test.go](../internal/scanquality/java_jca_factory_test.go): `TestJavaJCAFactorySourceOracleAndMetadata`
- [internal/scanquality/java_jca_factory_test.go](../internal/scanquality/java_jca_factory_test.go): `TestJavaJCAFactoryCampaignAnchors`
- [internal/detector/java_configuration_test.go](../internal/detector/java_configuration_test.go): `TestJavaFactoryLocalConfiguration`
- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeJavaTracksTypedCryptoVariables`
- [internal/detector/cstyle_attribution_test.go](../internal/detector/cstyle_attribution_test.go): `TestJavaLocalTypeDoesNotImpersonateJCA`
- [internal/scanquality/public_repository_java_test.go](../internal/scanquality/public_repository_java_test.go): `TestPinnedWholeJavaOTPRepository`

## JavaScript — Node crypto

- ID: `javascript-node`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .js, .jsx
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: javascript-tree-sitter-v3 with cgo and bounded repository HMAC module context
- Fallback: javascript-lexical-v3 with the same bounded HMAC module context; unresolved syntax lowers coverage
- API families: generateKeyPairSync; createHash; createHmac; createCipheriv; pbkdf2
- Operations: source-call candidate; runtime execution not established
- Parameters: modulusLength literal; recognized cipher/digest identifiers

Limitations:

- Reviewed ES-module/CommonJS aliases only; no dynamic-import resolution or WebCrypto coverage claim.
- HMAC module candidates use an admitted source snapshot, exact Node crypto imports, bounded local CommonJS/default ESM exports and same-file inner/outer pad constructors. Key strength and runtime behavior remain unknown.
- Local module resolution is capped at 256 files/8 MiB/262,144 total tokens, 64 bindings/functions, 65,536 tokens, 1,024 HMAC calls per file and four resolution steps; package resolution, dynamic imports, arbitrary dataflow, directory index resolution and distinct same-line calls remain unsupported.
- Scope/name conflicts, duplicate exports, cyclic or ambiguous modules, private-marker sources and symlinks cannot grant HMAC attribution; independent ecosystem qualification remains open.
- TypeScript lexical fallback retains the javascript-lexical-v1 detector label.

Implementation:

- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/detector/cstyle.go](../internal/detector/cstyle.go)
- [internal/detector/javascript_hmac.go](../internal/detector/javascript_hmac.go)
- [internal/detector/javascript_modules.go](../internal/detector/javascript_modules.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeJavaScriptAliasesAndFiltersGenericCalls`
- [internal/detector/javascript_hmac_test.go](../internal/detector/javascript_hmac_test.go): `TestJSHMACCallAttributionNativeAndFallback`
- [internal/detector/javascript_modules_test.go](../internal/detector/javascript_modules_test.go): `TestJavaScriptModuleResolutionRejectsAmbiguousAuthority`
- [internal/scanner/repository/javascript_modules_test.go](../internal/scanner/repository/javascript_modules_test.go): `TestRepositoryJavaScriptModulesCannotReadExcludedOrPrivateSources`

## TypeScript — Node crypto

- ID: `typescript-node`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .ts, .tsx
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: typescript-tree-sitter-v1 with cgo
- Fallback: javascript-lexical-v1; pattern-fallback if lexical sanitization fails
- API families: generateKeyPairSync; createHash; createHmac; createCipheriv; pbkdf2
- Operations: source-call candidate; runtime execution not established
- Parameters: modulusLength literal; recognized cipher/digest identifiers

Limitations:

- Reviewed ES-module/CommonJS aliases only; no dynamic-import resolution or WebCrypto coverage claim.
- TypeScript lexical fallback retains the javascript-lexical-v1 detector label.

Implementation:

- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeTypeScriptAndTSX`

## JavaScript/TypeScript — W3C WebCrypto SubtleCrypto and Node webcrypto source requests

- ID: `javascript-webcrypto-source`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .js, .jsx, .ts, .tsx
- Library/API release range: W3C WebCrypto API method shapes; browser and Node implementation/version behavior not qualified.
- Parser: bounded WebCrypto source admission before JavaScript/TypeScript Tree-sitter with cgo; per-rule JS v5/TS v2
- Fallback: same admission before JavaScript/TypeScript lexical parser with non-cgo; per-rule JS v5/TS v2
- API families: generateKey; importKey; sign; verify; encrypt; decrypt
- Operations: Exact owned generateKey/importKey requests and sign/verify/encrypt/decrypt source calls; runtime execution not established
- Parameters: Closed literal HMAC or RSA-OAEP selector and declared SHA-1/256/384/512 hash on generateKey/importKey only; actual key/hash/strength unknown

Limitations:

- Exact globalThis/window/self/crypto.subtle or node:crypto webcrypto bindings and selected top-level immutable SubtleCrypto aliases only; dynamic/computed access, mutable ownership and cross-file alias flow are unsupported.
- Source arguments are masked before native or lexical parsing. Declared modulus/HMAC lengths, imported key bytes, key usages, runtime provider and successful operation are not attested or used for minimum-key approval.
- Selected six APIs and HMAC/RSA-OAEP only; other algorithms and SubtleCrypto methods remain unresolved. Template expressions and escaped identifier spellings gain no owned WebCrypto claim. Malformed or budget-exceeded selected source closes file coverage.
- Native and non-cgo parsers share bounded admission; no ecosystem accuracy threshold or production qualification is claimed.

Implementation:

- [internal/detector/javascript_webcrypto.go](../internal/detector/javascript_webcrypto.go)
- [internal/cryptodb/javascript_webcrypto.go](../internal/cryptodb/javascript_webcrypto.go)
- [internal/classical/javascript_webcrypto.go](../internal/classical/javascript_webcrypto.go)
- [internal/scanner/repository/repository.go](../internal/scanner/repository/repository.go)

Existing test references (not accuracy measurements):

- [internal/detector/javascript_webcrypto_test.go](../internal/detector/javascript_webcrypto_test.go): `TestWebCryptoOwnedCallsAndDenials`
- [internal/scanquality/webcrypto_source_test.go](../internal/scanquality/webcrypto_source_test.go): `TestWebCryptoSourceOracle`

## JavaScript/TypeScript — jsonwebtoken/jws (JavaScript); legacy jsonwebtoken (TypeScript)

- ID: `javascript-jwt`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .js, .jsx, .ts, .tsx
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: JavaScript JWT v4 bounded ownership/profile admission before Tree-sitter; TypeScript legacy Tree-sitter call filtering with cgo
- Fallback: JavaScript lexical v4 with shared JWT admission; TypeScript legacy lexical pattern matching without equivalent lookalike guarantees
- API families: sign; verify; JavaScript jws.createSign/createVerify construction only
- Operations: source-call candidate; runtime execution not established
- Parameters: JavaScript: closed explicit HS/RS/PS/ES selectors and none, declared digest/padding only; dynamic selectors unresolved; TypeScript: legacy literal RS256 pattern only, not the new ownership resolver

Limitations:

- A declared JWT algorithm does not prove verification, key size or successful runtime signing.
- JavaScript .js/.jsx uses exact top-level jsonwebtoken/jws imports, conservative file-wide shadow/write/escape closure and opaque call arguments. Factories remain UNKNOWN/LOW; verification allowlists are not selected algorithms and defaults are not inferred.
- JavaScript limits: 65,536 tokens, 64 bindings, 1,024 candidate calls, 16 KiB per call, 256 delimiter depth; unsupported Unicode/template execution or budget failure closes coverage. No dynamic imports, cross-file JWT ownership, computed members or whole-program analysis.
- TypeScript .ts/.tsx retains legacy call filtering and lexical behavior; C9C does not qualify its third-party JWT ownership. Neither language is independently ecosystem-qualified.

Implementation:

- [internal/detector/javascript_jwt.go](../internal/detector/javascript_jwt.go)
- [internal/cryptodb/javascript_jwt.go](../internal/cryptodb/javascript_jwt.go)
- [internal/classical/javascript_jwt.go](../internal/classical/javascript_jwt.go)
- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeJWTLibraryCallIsActiveButUnboundLookalikeIsNot`
- [internal/scanquality/javascript_jwt_source_test.go](../internal/scanquality/javascript_jwt_source_test.go): `TestJavaScriptJWTSourceOracle`
- [internal/detector/javascript_jwt_test.go](../internal/detector/javascript_jwt_test.go): `TestJavaScriptJWTExactBindingsAndClosure`

## C — OpenSSL EVP/SSL

- ID: `c-openssl`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .c, .h
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: c-tree-sitter-v1 with cgo; bounded OpenSSL RSA source role v2
- Fallback: c-family-lexical-v2 with inert-string redaction and shared RSA source admission; unrelated failed native parses use lexical fallback
- API families: EVP_PKEY_*; RSA_new/RSA_generate_key_ex/EVP_RSA_gen; EVP_CIPHER_fetch; SSL_CTX_set_cipher_list; SSL_CTX_set1_groups_list
- Operations: source-call candidate; runtime execution not established; Direct OpenSSL RSA allocation/context/configuration and key-generation requests are distinct source roles
- Parameters: Allowlisted cipher/group strings and bounded local const strings; Literal EVP algorithm identifiers; Closed RSA selector only; requested key-size expressions are opaque and never actual key bits

Limitations:

- No macro expansion, conditional-compilation selection, linking or negotiated TLS proof.
- New RSA source roles require a direct openssl/rsa.h or openssl/evp.h include and exact unshadowed calls; transitive headers, member lookalikes and mutable macros receive no typed attribution.
- RSA_new allocates an empty object; a key-generation request is not successful generation, actual strength or an active build-path claim.
- Malformed or over-budget selected calls close file coverage without partial typed findings.
- .h uses C grammar; .hpp uses C++ grammar.
- OpenSSL provider availability and release-version interoperability are unqualified.

Implementation:

- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/detector/openssl_rsa.go](../internal/detector/openssl_rsa.go)
- [internal/cryptodb/openssl_rsa.go](../internal/cryptodb/openssl_rsa.go)
- [internal/classical/openssl_rsa.go](../internal/classical/openssl_rsa.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeCOpenSSLCallsAndFiltersLookalikes`
- [internal/scanquality/openssl_source_test.go](../internal/scanquality/openssl_source_test.go): `TestOpenSSLSourceOracleAndReport`

## C++ — OpenSSL EVP/SSL

- ID: `cpp-openssl`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .cc, .cpp, .hpp
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: cpp-tree-sitter-v1 with cgo; bounded OpenSSL RSA source role v2
- Fallback: c-family-lexical-v2 with inert-string redaction and shared RSA source admission; unrelated failed native parses use lexical fallback
- API families: EVP_PKEY_*; RSA_new/RSA_generate_key_ex/EVP_RSA_gen; EVP_CIPHER_fetch; SSL_CTX_set_cipher_list; SSL_CTX_set1_groups_list
- Operations: source-call candidate; runtime execution not established; Direct OpenSSL RSA allocation/context/configuration and key-generation requests are distinct source roles
- Parameters: Allowlisted cipher/group strings and bounded local const strings; Literal EVP algorithm identifiers; Closed RSA selector only; requested key-size expressions are opaque and never actual key bits

Limitations:

- No macro expansion, conditional-compilation selection, linking or negotiated TLS proof.
- New RSA source roles require a direct openssl/rsa.h or openssl/evp.h include and exact unshadowed calls; transitive headers, member lookalikes and mutable macros receive no typed attribution.
- RSA_new allocates an empty object; a key-generation request is not successful generation, actual strength or an active build-path claim.
- Malformed or over-budget selected calls close file coverage without partial typed findings.
- .h uses C grammar; .hpp uses C++ grammar.
- OpenSSL provider availability and release-version interoperability are unqualified.

Implementation:

- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/detector/openssl_rsa.go](../internal/detector/openssl_rsa.go)
- [internal/cryptodb/openssl_rsa.go](../internal/cryptodb/openssl_rsa.go)
- [internal/classical/openssl_rsa.go](../internal/classical/openssl_rsa.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeCppRetainsAlgorithmsAndRedactsOtherStrings`
- [internal/detector/openssl_rsa_test.go](../internal/detector/openssl_rsa_test.go): `TestOpenSSLRSASourceAdmitsOnlyOwnedCalls`

## C#/.NET — System.Security.Cryptography

- ID: `csharp-dotnet`
- Status: **bounded-patterns**; quality: **unmeasured**
- Extensions: .cs
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: csharp-tree-sitter-v9 with bounded nullable/private-readonly receiver context and same-file using/static/construction inventory
- Fallback: csharp-lexical-v9 with shared bounded inventory; no whole-ecosystem equivalence
- API families: RSA.Create/SignData/SignHash/VerifyData/Encrypt/Decrypt; ECDsa; ECDiffieHellman; AesGcm; Rfc2898DeriveBytes construction; bounded direct Rfc2898DeriveBytes.Pbkdf2 and Microsoft.AspNetCore KeyDerivation.Pbkdf2 source calls; HMAC/HMACMD5/SHA-1/SHA-2 construction/factory; selected same-method ComputeHash; static HashData/TryHashData; MD5/SHA1/SHA256/SHA384/SHA512/HashAlgorithm factories; RandomNumberGenerator Create/Fill/static GetBytes and selected local GetBytes/GetNonZeroBytes; no entropy/implementation proof
- Operations: source-call candidate; runtime execution not established
- Parameters: HashAlgorithmName and padding identifiers; reviewed literal key size/KDF/tag arguments; direct PBKDF2 safe literal iteration count and owned public digest selector; no password/salt/output/strength evidence

Limitations:

- No dependency-injection resolution, complete overload analysis or cross-file receiver typing. PBKDF2 mixed-named/unsupported shapes stay LOW/UNKNOWN; constants/wrappers/fields and framework selection remain unresolved. Selected RSA.Create/Aes.Create/AesGcm/Rfc2898DeriveBytes requests are configuration only, with unknown actual strength and independent per-call identity.
- Same-file crypto-named type conflicts and inert strings are filtered; project-wide global usings and interpolation in lexical fallback remain unresolved. Malformed-source raw pattern fallback fails collection coverage.
- Lexical fallback does not reproduce native C# alias/type behavior.
- All nine authored Otp.NET source API observations are represented in both modes: three HMAC constructors, one HMAC computation, three SHA factories and RNG construction/buffer generation. This is one sample, not .NET precision/recall or runtime qualification.
- HMAC constructors/factories retain UNKNOWN/LOW operation; selected local/parameter/using receiver ComputeHash calls identify source message-authentication with unknown digest/key/tag/strength. No whole-program/runtime proof. Requested byte lengths and wrappers are not strength proof; .sln remains unsupported.
- Receiver tracing uses at most 2 MiB source, 65536 tokens, 64 methods, 128 method bindings, 256 delimiter depth and 16 KiB calls. Mutation/escape/shadows, nested functions/lambdas, ambiguous scopes/arity, field/cross-file/global-propagation evidence and token-budget failure do not authorize a receiver operation. Existing HMAC ComputeHash candidates remain LOW/UNKNOWN when the base parser admits them but local proof is unavailable; construction/other primitives are retained. Selected RSA/AES/KDF construction/request semantics are bounded; broader subtype/overload/runtime context remains open.
- Selected same-file global/global:: namespace and type-alias declarations are scope-aware; sibling namespace imports cannot authorize owned shared inventory. Conditional/ambiguous or over-budget directives, using static, cross-file/implicit imports and unproven compilation membership remain unresolved. This is not a complete C# symbol resolver.
- Selected nullable local/parameter and private readonly same-class HMAC/RNG receivers are bounded source context only. Conditional calls remain UNKNOWN/LOW operation; declared field calls MEDIUM. No non-null, key/digest/tag/entropy/runtime or mutable-object proof. Semantic format/budget failures close file coverage. Properties, constructor injection, partial/inherited/generic classes, DI and cross-file state remain unresolved.

Implementation:

- [internal/detector/cstyle_treesitter.go](../internal/detector/cstyle_treesitter.go)
- [internal/detector/cstyle.go](../internal/detector/cstyle.go)
- [internal/detector/csharp_hmac.go](../internal/detector/csharp_hmac.go)
- [internal/detector/csharp_receiver.go](../internal/detector/csharp_receiver.go)
- [internal/detector/csharp_using.go](../internal/detector/csharp_using.go)
- [internal/detector/csharp_inventory.go](../internal/detector/csharp_inventory.go)
- [internal/detector/csharp_pbkdf2.go](../internal/detector/csharp_pbkdf2.go)
- [internal/detector/csharp_construction.go](../internal/detector/csharp_construction.go)
- [internal/detector/csharp_static.go](../internal/detector/csharp_static.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/cstyle_treesitter_test.go](../internal/detector/cstyle_treesitter_test.go): `TestNativeCSharpAliasesAndCryptoOperations`
- [internal/detector/csharp_using_test.go](../internal/detector/csharp_using_test.go): `TestCSharpUsingScopeAndGlobalForms`
- [internal/detector/csharp_receiver_test.go](../internal/detector/csharp_receiver_test.go): `TestCSharpReceiverStateAndShadowClosure`
- [internal/detector/cstyle_attribution_test.go](../internal/detector/cstyle_attribution_test.go): `TestCSharpLocalTypeAndSameLineFrameworkCall`
- [internal/scanquality/public_repository_dotnet_test.go](../internal/scanquality/public_repository_dotnet_test.go): `TestPinnedWholeDotNetOTPRepository`
- [internal/detector/csharp_hmac_test.go](../internal/detector/csharp_hmac_test.go): `TestCSharpHMACReceiverConflictsClose`
- [internal/scanquality/csharp_hmac_inventory_test.go](../internal/scanquality/csharp_hmac_inventory_test.go): `TestCSharpHMACInventoryPolicyAndReports`
- [internal/detector/csharp_inventory_test.go](../internal/detector/csharp_inventory_test.go): `TestCSharpHashRNGOwnershipAndScopeClosure`
- [internal/scanquality/csharp_pbkdf2_test.go](../internal/scanquality/csharp_pbkdf2_test.go): `TestCSharpPBKDF2PerCallPolicyAndPrivacy`
- [internal/scanquality/csharp_construction_test.go](../internal/scanquality/csharp_construction_test.go): `TestCSharpConstructionConfigurationAndOperationsStaySeparate`
- [internal/scanquality/csharp_static_test.go](../internal/scanquality/csharp_static_test.go): `TestCSharpStaticMACAndSHA3PolicyMetadata`

## Rust — Generic rule-pattern inventory; no dedicated crate semantics

- ID: `rust-lexical`
- Status: **lexical-only**; quality: **unmeasured**
- Extensions: .rs
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: rust-lexical-v1
- Fallback: pattern-fallback on sanitization failure
- API families: CryptoDB token patterns
- Operations: source-call candidate; runtime execution not established
- Parameters: No crate-specific parameter guarantees

Limitations:

- Comment filtering and generic call extraction only; RustCrypto/ring/rustls semantic coverage is planned.

Implementation:

- [internal/detector/cstyle.go](../internal/detector/cstyle.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/comments_test.go](../internal/detector/comments_test.go): `TestCommentOnlyCryptoIsFilteredAcrossFormats`

## Ruby/shell/configuration — Generic text/configuration

- ID: `ruby-shell-config`
- Status: **lexical-only**; quality: **unmeasured**
- Extensions: .rb, .sh, .conf, .cnf, .yaml, .yml, .toml, .ini, .properties
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: config-lexical-v1
- Fallback: pattern-fallback if source unavailable
- API families: CryptoDB patterns after quote-aware line-comment filtering
- Operations: source-call candidate; runtime execution not established
- Parameters: Matching text tokens; no runtime configuration resolution

Limitations:

- No Ruby AST, shell execution/expansion or full configuration schema interpretation.

Implementation:

- [internal/detector/line_comments.go](../internal/detector/line_comments.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/comments_test.go](../internal/detector/comments_test.go): `TestInlineConfigCommentIsFilteredButQuotedHashSurvives`

## Other allowlisted text — Generic text

- ID: `generic-text`
- Status: **lexical-only**; quality: **unmeasured**
- Extensions: .json, .xml, .txt, .mod, .sum, .csproj
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: pattern-fallback
- Fallback: pattern-fallback
- API families: CryptoDB substring/token patterns
- Operations: source-call candidate; runtime execution not established
- Parameters: No semantic parameter guarantees

Limitations:

- Allowlisted text may contain descriptive hits; not proof of executable use.
- Manifest dispatch takes precedence for recognized manifest filenames.

Implementation:

- [internal/detector/detector.go](../internal/detector/detector.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/detector/detector_test.go](../internal/detector/detector_test.go): `TestFallback`

## Cross-language — ML-KEM/ML-DSA identifier patterns

- ID: `pqc-identifiers`
- Status: **identifier-only**; quality: **unmeasured**
- Extensions: See API families; no standalone extension mapping
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: Uses the containing file's detector
- Fallback: Uses the containing file's lexical fallback
- API families: ml-kem/mlkem/kyber; ml-dsa/mldsa/dilithium
- Operations: source-call candidate; runtime execution not established
- Parameters: Recognized parameter-set identifiers when retained

Limitations:

- Legacy Kyber/Dilithium names are matched by current rules; this does not establish standardized ML-KEM/ML-DSA conformance.
- No implementation validation, algorithm availability or end-to-end PQC guarantee.

Implementation:

- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/scanner/repository/repository_test.go](../internal/scanner/repository/repository_test.go): `TestFixtures`

## Dependency manifests — Go/Node/Python/JVM/NuGet/Cargo

- ID: `direct-manifests`
- Status: **declaration-only**; quality: **unmeasured**
- Extensions: See API families; no standalone extension mapping
- Library/API release range: Not qualified against a library release range; syntactic patterns only.
- Parser: Bounded format-specific direct-dependency parsers; npm-package-json-v2 uses duplicate-aware exact-key JSON; dotnet-build-context-v1 streams declaration-only XML
- Fallback: Malformed structured manifests report errors; no dependency resolution
- API families: go.mod; package.json; requirements*.txt; pyproject.toml; pom.xml; build.gradle/build.gradle.kts; *.csproj; Cargo.toml
- Operations: Inventory declaration, not executable algorithm use
- Parameters: Declared dependency name/version/scope; dotnet-build-context-v1: closed .csproj framework tokens and fixed unresolved markers; no algorithms

Limitations:

- package.json direct dependency sections now use bounded duplicate-aware exact-key JSON and conservative registry-reference projection; casefold aliases, overlapping recognized scopes and opaque references fail coverage.
- No manifest/lock reconciliation, transitive resolution or installed-version proof; simple TOML/Gradle handling is bounded.
- Cargo/Gradle-Kotlin manifest support does not establish Rust/Kotlin source semantics.
- Declared .NET framework tokens do not prove effective build, installed runtime, source-to-project binding, API availability or cryptographic approval; SDK/import/condition/expression/selection/multiple-property context remains unresolved.

Implementation:

- [internal/scanner/manifest/manifest.go](../internal/scanner/manifest/manifest.go)
- [internal/scanner/manifest/dotnet_framework.go](../internal/scanner/manifest/dotnet_framework.go)
- [internal/cryptodb/rules.json](../internal/cryptodb/rules.json)

Existing test references (not accuracy measurements):

- [internal/scanner/manifest/manifest_test.go](../internal/scanner/manifest/manifest_test.go): `TestScannerInventoriesRecognizedCryptoDependencies`
- [internal/scanner/manifest/dotnet_framework_test.go](../internal/scanner/manifest/dotnet_framework_test.go): `TestDeclaredDotNetFrameworkBounds`
- [internal/scanner/manifest/package_json_test.go](../internal/scanner/manifest/package_json_test.go): `TestPackageJSONRejectsAmbiguityWithoutPartialRecords`

## Planned source-language adapters

Kotlin, PHP, PowerShell, Swift, Scala, Ada/SPARK, Objective-C, Dart, COBOL, PL/I, JCL, REXX. Rust, Ruby and shell semantic expansion remains planned despite lexical recognition above.

See [coverage plan](SCANNER_COVERAGE_PLAN.md) for asset/mainframe scope and [status](STATUS.md) for qualification.
