# ADR 0137: Production local runtime composition

## Status

Accepted and implemented for `PQC-043C2A2C1` with source 0.68.0. Strict configuration, governed blocklist loading, provider construction and route derivation are built/cloud-free tested. Production browser routes, capability delivery, activation and platform qualification remain unavailable.

## Decision

`localmanaged.RuntimeConfig` is the only composition input for the production local provider. It embeds the closed `identityprofile.Contract`, requires production user or production admin with `local_managed_v1`, an absolute clean blocklist path, exact blocklist descriptor and one-to-four verification concurrency. Evaluation, external identity substitution, unknown fields, trailing input and oversized configuration fail closed.

The blocklist is a separate strict JSON artifact. The loader requires a bounded non-empty regular non-symlink file, rejects group/world write permission, pins file identity/size/modification across open/read, rejects unknown/trailing JSON, recomputes the canonical SHA3-384 content identity and requires the resulting descriptor to equal deployment configuration. Raw entries are cleared after building the in-memory digest index. No small default list or evaluation fallback exists.

Successful composition constructs only the production `localmanaged.Provider` and obtains route classes from `identityprofile.AllowedRouteClasses`; callers receive defensive route copies and cannot supply routes. This slice does not register HTTP handlers, accept browser passwords, load database/TLS secrets or assert private network reachability.

Windows production blocklist loading fails closed because equivalent ACL/owner validation is not implemented; Windows cross-build support is retained, but runtime qualification requires a separate reviewed file-authority adapter.

## Consequences

The completed provider/PostgreSQL lifecycle now has a strict production construction seam. `PQC-043C2A2C2` must connect it to private authenticated BFF routes, protected recovery-capability handoff/deletion and a disposable production-profile qualification harness. `PQC-043C2A3` remains the only activation authority.
