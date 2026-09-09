# PQCScan internal LDAP wire fork

This directory is derived from `github.com/go-ldap/ldap/v3` version `v3.4.14`
(module checksum `h1:D6PYdEgsaVzsXyr6w/yDC06Ria4uUhWm+Rb+er8lfAs=`).
The upstream MIT license is retained in `LICENSE`.

PQCScan keeps this code under `internal/` so no external consumer can depend on
it. The fork exists because upstream places RFC 4513 simple bind together with
optional anonymous, unauthenticated, DIGEST-MD5, NTLM, pass-the-hash and GSSAPI
implementations. Importing the upstream package therefore linked MD4 and NTLM
code even though PQCScan never called those mechanisms.

PQCScan replaces upstream `bind.go` with a simple-bind-only implementation,
omits the broad upstream `Client` interface and its compile-time assertion in
`conn.go`, and omits optional GSSAPI plus unrelated mutation/password-operation
files. Every other retained Go file matches the recorded upstream release. The
product adapter still exposes only the smaller provider-neutral
`directory.Transport` and `directory.Connection` interfaces. No target, tenant,
administrator or runtime setting can restore a removed bind mechanism.

Upstream updates must be imported deliberately. The reviewer must compare the
complete upstream diff, preserve the simple-bind-only patch, run the source and
binary dependency audit, run the real OpenLDAP qualification, update the
recorded upstream version/checksum and retain license/security evidence.
