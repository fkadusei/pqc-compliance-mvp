# ADR 0010: Bounded text scanning

- Status: Accepted
- Date: 2026-08-09

Repository scanning fails closed at 2 MiB per supported file and 50 MiB aggregate accepted content. NUL-containing input is classified as binary. Limit and binary failures are structured coverage failures and prevent GREEN. Private-key header pre-reading remains ahead of Tree-sitter parsing. Future deployments may configure lower limits but must retain hard maxima and cancellation/deadline enforcement.
