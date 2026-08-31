# ADR 0140: Private recovery capability file handoff

## Status

Accepted and implemented for `PQC-043C2A2C2B1` with source 0.71.0. Local file handoff/deletion is built/cloud-free tested; HTTP handlers and production qualification remain unavailable.

## Decision

Recovery begin never returns its bearer to a browser. `capabilityhandoff` publishes the opaque value once to `recovery-<request-id>.cap` using exclusive create and `0600` mode under an absolute existing `0700` directory. IDs are bounded; traversal, overwrite, symlink, unsafe root/file mode and changed target fail closed. The bearer is cleared from temporary byte memory, never formatted or included in errors, and deletion verifies the exact regular bounded file before removal. Windows fails closed pending ACL/owner validation.

## Consequences

`PQC-043C2A2C2B2` may compose recovery-begin handlers only through this custody boundary and must add operator retrieval acknowledgment, deletion audit and disposable browser qualification.
