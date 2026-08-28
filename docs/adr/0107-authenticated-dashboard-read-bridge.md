# ADR 0107: Authenticated same-origin dashboard read bridge

## Status

Accepted and built for `PQC-045B`. The exact evaluation path is locally qualified from a browser-shaped session through the Go BFF, static organization-bound upstream credential, real authenticated control-plane API and forced-RLS PostgreSQL. ADR 0112 later expands the closed read allowlist from three to six operations without changing this initial bridge decision. Production delegated service identity, approved OIDC/custody, deployable matched web packaging and complete browser qualification remain open.

## Context

ADR 0105 built the first strict browser session boundary, but `internal/webbff` exposed authentication routes only. ADR 0106 built the browser workspace and generated same-origin client, but the application rendered synthetic fixtures directly. Connecting the browser to control-plane reads must not turn the BFF into a general proxy, expose its upstream credential, allow a browser-selected tenant/role/path, or let malformed upstream JSON enter the UI.

The current evaluation control-plane authenticator accepts only organization-admin static user credentials. The browser session already has a separate six-role vocabulary. A first local bridge therefore needs explicit server-side role narrowing plus an organization-bound evaluation credential while preserving a production replacement seam.

## Decision

### Three-operation BFF allowlist

The BFF adds exactly three read operations:

1. portfolio summary;
2. bounded asset page; and
3. one exact asset detail.

There is no arbitrary method, host, path, header or body forwarding. The browser cannot supply an upstream URL, bearer credential, organization, subject or role. Unknown routes still return the existing fixed not-found response.

Every read first completes the existing session-cookie lookup, forced-RLS metadata load and current organization/subject/roles/revocation-version validation. The BFF then applies `webaccess` capabilities:

- organization administrators, security analysts and auditors may read portfolio/assets according to the existing role matrix;
- executive viewers may read only the minimized portfolio summary;
- platform operators are denied dashboard reads; and
- asset owners remain denied until an assigned-asset authorization source can constrain the asset identifier server-side.

Role denial occurs before upstream access.

### Query and response closure

Asset-page queries accept only the control-plane’s exact limit, cursor, type, platform, owner-team, source-kind and three posture fields. Duplicate, empty, unknown, noncanonical, oversized or unsupported values fail before upstream access. Summary/detail reject every query. Asset IDs use the existing bounded identifier form and encoded/raw-path ambiguity is rejected.

The BFF accepts only bounded JSON objects and fixed upstream status codes. Redirects, wrong media type, oversized bodies, arrays, trailing JSON, upstream authentication denial and server failures become generic closed errors. It forwards no browser cookies or identity headers and returns no upstream error text.

### Evaluation upstream adapter

`evaluation-static-bearer-dashboard` is an explicitly evaluation-only `DashboardReader`. It binds one exact control-plane origin, organization ID, high-entropy static credential, timeout and maximum response size. HTTP is allowed only to an explicit loopback origin; non-loopback operation requires HTTPS. Redirects are disabled.

The reader constructs the only upstream paths and server-side `Authorization` header. Its organization must match both the current governed browser principal and the read request. Production mode rejects this adapter without fallback.

This adapter proves the local integration only. Production requires an approved service identity/delegation design that binds the BFF user/session to the control plane without a standing organization-admin credential.

### Browser repository and runtime validation

The frontend exposes a `DashboardRepository` interface with two exact modes:

- `fixture` is selected only by the local development command and returns deterministic synthetic session, summary, paginated assets and detail; and
- `same-origin` is the production-build default and uses the generated cookie client.

Unknown data modes fail at startup. Production builds never silently select fixtures.

The same-origin repository strictly validates session, summary, asset-page and asset-detail objects at runtime before React renders them. Unknown fields, unsupported status/source/trust/visibility values, inconsistent source/trust/visibility combinations, non-conserving portfolio totals, invalid chronology/identifiers, excessive arrays/strings/counts and invalid coverage fail as a generic `invalid_response`. Generated types remain compile-time guidance rather than a substitute for runtime validation.

### Read experience

TanStack Query owns in-memory remote state, cancellation and bounded continuation. The overview requests server summary and maximum-five asset pages of five records each. Loading, empty, unavailable and expired-session states are explicit. No-evidence assets display a separate no-evidence badge rather than a manufactured GRAY posture.

Asset names link to an exact detail route. The original detail shows bounded owner contact, platform, the three server posture dimensions, source/trust/visibility, observed time and coverage. ADR 0108 advances that same operation to schema 1.1.0 with reviewed context and bounded algorithm summaries without adding a BFF route. Imported evidence retains a visible partial/non-equivalent warning. No raw evidence, report body, snippet, path, semantic fact or remediation enters the browser.

### Styling follow-up

User-reported styling concerns are tracked separately as `PQC-045C`. This slice adds only the styles necessary for functional states, pagination and detail layout. Visual polish cannot change authority, evidence meaning or accessible status semantics.

`PQC-045C` was subsequently completed in source version 0.48.0 with explicit three-theme, responsive, table-density, state-catalog and retained synthetic visual-reference work. It did not change this ADR's API, authority, evidence or provenance decisions.

## Alternatives considered

### Let the BFF connect directly to PostgreSQL

Rejected. It would collapse the presentation and control-plane trust boundaries and duplicate authorization/RLS transaction behavior.

### Forward arbitrary `/v1/*` requests

Rejected. A general proxy would let browser-controlled paths reach workload, mutation, import and governance APIs.

### Send the control-plane bearer token to the browser

Rejected. It would bypass the server-session boundary and expose organization-admin authority to browser compromise.

### Treat missing evidence as GRAY

Rejected. No evidence is not a deterministic posture decision. It remains its own visible state.

### Trust generated TypeScript types at runtime

Rejected. Network JSON is untrusted at runtime; compile-time types cannot reject substituted fields or malformed values.

## Consequences

- The browser can now exercise real tenant-scoped read APIs through the locally qualified BFF/session path without receiving upstream authority.
- The evaluation static credential is a contained bridge, not a production identity solution.
- Portfolio pagination and asset detail are functional against fixtures and the real local API/PostgreSQL path.
- Assigned-asset owner reads, findings/CBOM, production delegated BFF identity, full browser security/accessibility and matched packaging remain separate work. History/relationship views are subsequently built under ADR 0112.
- Styling improvements remain visible backlog rather than being lost or mixed into security work.

No new PQCScan product cryptographic algorithm or key-custody format is introduced.
