# PQCScan pinned browser harness

This directory contains the synthetic, cloud-free `PQC-049A` browser suite governed by ADR 0110. It never points at a live tenant and does not qualify production OIDC/SAML, cookies, delegated BFF identity, PostgreSQL, gateways or a deployable web artifact.

The ordinary local entry point is `make test-frontend-browser-local`. It:

1. resolves exact lockfile packages in isolated Docker volumes;
2. uses the immutable Playwright 1.60.0 Noble image digest recorded in ADR 0110;
3. mounts repository source and screenshot baselines read-only;
4. runs the browser phase with no network, no forwarded host environment and an ephemeral bounded results filesystem; and
5. requires zero changed pixels against the reviewed Linux baselines.

Developers who explicitly install the matching local browser may instead use `make install-frontend-browser` once and `make test-frontend-browser` afterward. Host-platform screenshots are diagnostic only; canonical screenshot review and updates use the pinned Linux environment because operating-system rendering differs.

The same-origin route fixtures expose only session, portfolio summary, asset page and asset detail. They use synthetic DTOs exported by `@pqcscan/test-fixtures`, block every non-loopback origin and never implement identity, tenant, policy or posture authority.

Automated axe results cover common detectable failures only. Manual screen-reader, zoom/reflow, keyboard usability, supported-browser and inclusive user qualification remain required before any WCAG claim.
