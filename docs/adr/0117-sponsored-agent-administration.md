# ADR 0117: Sponsored non-human administration and bounded delegation

## Status

Accepted as architecture and tracked future work. This is built documentation only. No agent identity, delegation schema, machine ingress, agent runtime, approval service, model dependency, role permission or administrative mutation is implemented by this ADR.

## Context

ADR 0113 defines least-privileged human administration through domain-specific operations. Large organizations will also use automation and AI agents to observe posture, propose changes and perform selected administrative work. Treating those agents as human users, sharing administrator sessions, granting a universal service-account role or trusting natural-language intent would erase attribution and create prompt-injection, confused-deputy, cross-tenant and runaway-execution paths.

The design must preserve provider neutrality, cloud-free operation and the existing deterministic posture boundary. It must also support defense and financial deployments in which critical actions require phishing-resistant human step-up, separation of duties or two-person approval.

## Decision

### Agents are distinct principals

PQCScan reserves separate human, workload, automation and AI-agent principal kinds. An administrative agent has an immutable tenant-local identity, registered type/version, approved workload identity, lifecycle state and accountable human sponsor or sponsor group. It never authenticates with a human password, copied browser session or standing universal API key.

### Authority is delegated, not inherited

An agent may act only through a current server-side delegation bound to one organization, actor, sponsor, capability, exact resources, purpose, expected versions, validity window, operation/resource ceilings and any required approval. The agent cannot broaden, renew, approve or re-delegate its grant. Sponsor or agent disablement, expiry, stale state, approval withdrawal and dependency uncertainty fail closed.

Future external identity adapters may represent workload identity and human-on-behalf-of delegation through provider-neutral contracts. SPIFFE/mTLS, federated OAuth, OAuth token exchange and fine-grained authorization details are possible adapters, not mandatory core dependencies.

### Separate ingress, common domain operations

Browsers continue through the Go BFF and opaque sessions. Agents use a distinct workload-authenticated ingress, optionally behind a customer API gateway. Both paths reach the same strict domain operation, current governance, serializable transaction, forced-RLS persistence and immutable audit. Neither gateway nor agent request supplies tenant, role, policy, credential or network authority.

### Risk-tiered autonomy

Administrative tasks declare `OBSERVE`, `PROPOSE`, `EXECUTE` or `HUMAN_ONLY` agent eligibility and an `R0` through `R3` risk. Read-only observation is the first future implementation. Proposals have no authority until approved. Execution requires an exact short-lived grant. Critical identity, custody, policy, evidence-destruction and remediation operations remain human-performed or freshly human-approved according to the deployment profile.

### Deterministic authority remains separate from AI

Agents may explain, compare, recommend, prepare plans and request governed work. No AI or other agent may produce or override RED, YELLOW, GREEN or GRAY; turn incomplete evidence GREEN; suppress findings without deterministic policy; select credentials or cryptographic profiles; or execute remediation through scanner authority.

### Prompt and tool output are untrusted

Repository text, comments, certificate fields, imported evidence, asset metadata, external pages, model output and tool output never become authorization. Agent tools are closed domain schemas with no generic shell, SQL, arbitrary HTTP, dynamic code or settings proxy. The server independently revalidates identity, delegation, target, current version, approval and bounds for every operation.

### Human accountability and audit

Every agent has a human sponsor. Every privileged attempt retains safe identifiers for acting agent, sponsor, approver, delegation, capability, target, versions, outcome and correlation. Raw prompts, chain-of-thought, evidence bodies, passwords, credentials, private keys and provider assertions are prohibited from audit. Agent disablement and a deployment kill switch close new operations.

## Consequences

- Human workflows remain the immediate implementation priority.
- Domain APIs must remain UI-independent and safe for later machine callers.
- The administration task catalog becomes the canonical risk/agent-eligibility inventory.
- Future agent identity, sponsorship, delegation, approval and audit schemas require separate ADRs/migrations and adversarial tenant/replay/prompt/tool/runaway tests.
- Agent support does not add an AI provider dependency or permit an AI posture authority.
- Organization-agent and deployment-agent authority remain separate future trust boundaries.

## Rejected alternatives

- **Let an agent log in as a person:** destroys actor attribution and human credential/session boundaries.
- **Give every agent a service-account administrator role:** creates standing broad privilege and weak sponsor/resource scope.
- **Trust prompts or plans as authorization:** lets untrusted content and model behavior select authority.
- **Build separate agent-only mutations:** risks different validation, RLS, audit and posture behavior from human operations.
- **Permit autonomous critical administration immediately:** incompatible with current identity/MFA/approval maturity and target-customer risk.
- **Bind the product to one agent or identity vendor:** violates provider-neutral and on-premises/air-gapped deployment requirements.
