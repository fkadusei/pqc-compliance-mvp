# ADR 0153: Manual private recovery evaluation environment

## Status

Accepted for `PQC-043C2A2C2B2C3C` with source 0.84.0. The environment is evaluation-only and manually runnable from a trusted local terminal.

## Decision

Package the exact composition in a helper that provisions two disposable managed-local administrators, a real session, PostgreSQL state and private file custody, then serves server-authored begin/completion pages through self-signed localhost HTTPS. The wrapper generates passwords into `0600` files, copies values to the macOS clipboard only on explicit commands, never prints bodies, verifies PID ownership, and cleans database/files on stop. It cannot select a production deployment profile.

## Consequences

Humans can inspect the current flow without weakening production contracts. Self-signed TLS, generated local accounts and file/clipboard custody remain evaluation-only; production listener packaging, installer activation and approved TLS/identity custody remain future work.

Source 0.84.1 fixes page routing to exact `/`; incidental browser asset requests return 404 and cannot issue or overwrite a form-binding cookie.

Source 0.84.2 fixes the executable evaluation harness without changing the decision: browser JavaScript sends the exact form media type, and account staging, activation, authentication and session issuance use actual sequential UTC timestamps rather than future fixture times. Production session chronology remains strict.
