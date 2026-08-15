# ADR 0012: Treat opaque key containers as marker-only assets

## Status

Accepted

## Context

PKCS#12 and Java keystore files can contain private keys, certificates, passwords, and implementation-specific metadata. Repository inventory needs to signal their presence, but parsing them would expand secret-handling scope and could expose key material.

## Decision

The repository scanner recognizes `.p12`, `.pfx`, `.pkcs12`, `.jks`, and `.keystore` before opening the file. It reports **Detected — content deliberately not inspected** and emits one MEDIUM-confidence GRAY marker finding containing only the relative path and constant guidance. Container bytes, hashes, aliases, certificate metadata, and passwords are not read or reported.

Public certificate inventory remains a separate scanner with an explicit public-certificate-only contract.

## Consequences

The MVP safely identifies likely key containers without claiming to know their contents. Analysts must verify ownership and disposition separately. A future keystore collector requires an explicit authorization model, secret-handling review, and isolated execution boundary.
