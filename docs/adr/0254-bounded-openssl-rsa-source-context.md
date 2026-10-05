# ADR 0254: bounded OpenSSL RSA source context

Date: 2026-10-05
Status: accepted for PQC-052C9E; locally qualified samples, not ecosystem qualification

## Context

The pinned POCO selection exposed `RSA_new()` at a direct source site that the
scanner missed. Generic RSA rules also labelled a context allocation and a
key-size setter as if they were the same kind of cryptographic use as key
generation. Non-cgo fallback reported five `OpenSSLException` message strings
as RSA operations. The frozen campaign guard requires explicit source-backed
replacement or negative adjudication before old observations disappear.

[OpenSSL documents](https://docs.openssl.org/master/man3/RSA_new/) `RSA_new()`
as allocation of an empty RSA structure, deprecated since OpenSSL 3.0.
[`RSA_generate_key_ex()`](https://docs.openssl.org/4.1/man3/RSA_generate_key/)
requests key generation into such a structure. The modern
[`EVP_PKEY_CTX_new_id()`](https://docs.openssl.org/3.5/man3/EVP_PKEY_CTX_new/)
creates an algorithm context and does not itself create a key. Source calls
cannot prove successful execution or which conditional compilation branch was
built.

## Decision

Add `openssl-rsa-source` as a separate, versioned CryptoDB rule. One shared
bounded pass before native or non-cgo parsing accepts only an exact direct
`<openssl/rsa.h>` or `<openssl/evp.h>` include and these unqualified calls:

- `RSA_new()` as object construction;
- `EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, ...)` and
  `EVP_PKEY_CTX_new_from_name(..., "RSA", ...)` as context construction;
- `EVP_PKEY_CTX_set_rsa_keygen_bits(...)` as a configuration request;
- `RSA_generate_key_ex(...)` and `EVP_RSA_gen(...)` as key-generation requests.

Local macro redefinition, same-name function declaration/definition, member
lookalikes, missing direct include, invalid arity and unsupported selectors
cannot claim this ownership. Conditional compilation is not evaluated. Calls
inside a selected source file are bounded, retain one identity per same-line
call and pass only an argument-free method/role/RSA selector fact to the rule.
The original call arguments are masked before the ordinary parser. An
unsupported or malformed selected source closes coverage rather than making
GREEN. No key body, exponent, pointer, requested bit expression, provider
query or arbitrary source string is emitted.

Object/context/configuration observations have UNKNOWN/LOW operation and no
quantum-risk flag; RSA key-generation requests have MEDIUM source-operation
confidence and quantum RED. None establishes actual key size, estimated
strength, a successful operation or active build branch. Classical and named
standards results remain review/GRAY. Positive organization-policy properties
stay UNKNOWN even under forged numeric metadata; an explicit deny still fails.
The metadata-only evaluator revalidates exact role, label, risk and detector
version after source facts are pruned.

For non-cgo C/C++ fallback, mask inert quoted text before searching for calls
and redact non-allowlisted string arguments in retained facts. This advances
the base lexical detector to v2. Selected generic RSA facts are replaced by
the role-specific source record, including nested `if` expressions; unrelated
calls on the same line remain eligible for their prior rules.

## Bounds and compatibility

The repository's 2-MiB file limit is retained. This pass caps call starts at
8,192, selected facts at 1,024, each call at 16 KiB and nested arguments at
128 delimiters. It opens no new files, follows no includes, invokes no
compiler/provider and acquires no network or secret authority. C/C++ source
interpretation uses rule-specific Tree-sitter v2 or lexical v2 facts; unrelated
native parser identities remain v1.

CryptoDB 1.21.0, support matrix 1.27.0, classical profile 1.19.0 and desired
corpus 1.3.3 version this change. Source 0.100.0, report 1.5.0, persisted
schemas, dependencies, tenant/owner authority and historical reports remain
unchanged. Re-scanning may change old over-attributed source findings.

## Evidence and remaining work

The fresh four-file C/C++ fixture yields ten owned findings in both parser
modes and none from macro-shadow or missing-include files. JSON/HTML canaries,
same-line identities, pruned metadata, direct call ownership, incorrect arity,
malformed/oversized/budget closure and policy denial are tested. The unchanged
POCO source now has six role-specific RSA observations in both modes. Three
old generic RSA observations at `RSAKeyImpl.cpp:76/84/319` are replaced with
explicit context/configuration/generation roles, while `RSA_new()` at line 311
and additional allocations at 343/423 become visible. Five exact non-cgo
exception-message rows are source-adjudicated as inert; the frozen historical
checkpoint is not rewritten. All eight campaign selections preserve remaining
prior observations. POCO totals are 21 native and 29 fallback, not accuracy
rates. Its modern and legacy conditional branches remain merely source
candidates; neither is proven to be the deployed build.

Transitive includes, macro expansion, build flags, provider availability,
arbitrary dataflow/function pointers, selected context-to-key linking, actual
key bits/strength, upstream release variants and independent ecosystem review
remain open under PQC-052B2G6 and related measured gaps.
