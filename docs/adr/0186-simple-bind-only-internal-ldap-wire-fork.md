# ADR 0186: Simple-bind-only internal LDAP wire fork

## Status

Accepted and built for the generic LDAP portion of `PQC-043C2C`. Linux and Windows AMD64/ARM64 dependency and symbol audits pass, and the complete disposable OpenLDAP LDAPS/StartTLS test/login/session gate passes locally. This removes one production-qualification blocker; it does not production-qualify LDAP or implement Active Directory.

## Context

PQCScan used `github.com/go-ldap/ldap/v3` 3.4.14 behind its provider-neutral directory interfaces. The reviewed release fixed important malformed-response and cancellation behavior, but its root `bind.go` compiled simple bind together with anonymous/unauthenticated bind, DIGEST-MD5, NTLM, pass-the-hash and GSSAPI mechanisms. Consequently, the directory test binary linked Azure NTLM plus MD4 implementations even though no PQCScan interface, configuration or call site could select them.

An unreachable weak mechanism is still inappropriate in a cryptographic-security product. Linker stripping is not an adequate contract because it is toolchain-sensitive and cannot prevent a later source change from retaining or reaching the implementation. Adding tenant-selectable compatibility or accepting the exact binary would contradict the product crypto-agility and no-fallback boundaries.

## Decision

Retain a reviewed, source-pinned subset of go-ldap 3.4.14 under `internal/thirdparty/go-ldap-v3`, with the upstream MIT license and module checksum recorded. Keep the mature connection, TLS upgrade, BER response, bounded search, filter/DN and control parsing needed by the adapter. Omit upstream client-interface, write, password-change, external-operation and GSSAPI files. Replace `bind.go` with a non-empty RFC 4513 simple-bind-only implementation.

The internal package exposes no anonymous, unauthenticated, DIGEST-MD5, NTLM, pass-the-hash, SASL/GSSAPI or mechanism-negotiation bind method. It is importable only inside this Go module, and an executable gate permits imports only from the existing generic LDAP adapter and its test. The provider-neutral `directory.Transport`/`Connection` contract remains the product boundary; no browser, tenant, target or runtime configuration can restore a removed mechanism.

Remove `github.com/go-ldap/ldap/v3`, `github.com/Azure/go-ntlmssp`, their GSSAPI/Kerberos-only transitive modules and their checksums from the root module graph. Promote `go-asn1-ber` and `google/uuid`, which the retained source uses directly, to explicit dependencies.

Add `scripts/test-directory-dependency-profile.sh` as an offline release gate. It rejects forbidden modules, imports and calls; verifies the internal fork has no importer outside the governed adapter; cross-builds the directory profile for Linux and Windows AMD64/ARM64; and fails if the standard-library ELF/PE symbol reader finds MD4, NTLM, GSSAPI, DIGEST-MD5 or unauthenticated-bind symbols. The Go reader avoids host-binutils format differences for Windows ARM64. CI and both directory Make targets run this gate. Unit tests also prove the empty-password authority field and prohibited bind methods are absent.

Organizations may still scan assets that use NTLM, and future deterministic discovery rules may report that evidence. PQCScan itself will not authenticate through NTLM. A customer requiring legacy Windows integrated authentication must use an approved OIDC/SAML broker or a separately isolated, independently approved compatibility system; provider failure never falls back to it.

## Consequences and next work

The directory-enabled build no longer includes the known NTLM/MD4 implementation. Existing LDAPS, StartTLS, exact trust/name, service bind, user bind, stable identity/group projection, candidate testing and routed session behavior remain unchanged in local tests.

The fork becomes reviewed security-sensitive code. Every upstream update requires a complete diff review, version/checksum and license update, preservation of the simple-bind-only surface, dependency/symbol audit, real OpenLDAP gate, vulnerability review and normal release validation. Upstream changes cannot be copied automatically.

The validation-time vulnerability review found two SSH-only advisories in the broader required `x/crypto` 0.55.0 module even though PQCScan imports no affected SSH package. The root dependency is updated to fixed 0.56.0 as defense in depth; this does not change the registered Argon2id or directory cryptographic profiles.

This is built and locally qualified only. Production trust, service-credential custody, distributed admission, session governance, durable form intents, capability-status projection, separate listeners, rotation/HA/outage/customer evidence and independent approval remain open. Active Directory still requires the separately planned Samba compatibility and Microsoft AD DS qualification; neither may add NTLM, MD4 or an implicit Kerberos/GSSAPI profile.
