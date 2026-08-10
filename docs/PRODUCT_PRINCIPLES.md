# Product principles and non-drift guardrails

## Purpose

The product begins as a trustworthy PQC discovery and readiness tool and may evolve into an enterprise cryptographic assurance platform. Deployment flexibility, APIs, dashboards, knowledge graphs, and AI agents are supporting capabilities. They must not displace the deterministic discovery and policy foundation.

The current product term is **PQC readiness**. A future **PQC compliant** assertion is permitted only for a named, versioned profile whose inventory, runtime verification, evidence freshness, exception, and assurance requirements are all machine-verifiably satisfied.

## Invariants

1. **Q-Discover before Q-Agent.** Scanner accuracy, coverage, provenance, and evidence safety remain higher priority than generative features.
2. **Q-Policy owns readiness.** Only deterministic, versioned policy code may produce RED, YELLOW, GREEN, or GRAY. AI may explain or propose; it may not set or override status.
3. **Evidence before confidence.** Every decision must trace to normalized, bounded evidence, collector coverage, scanner/rule versions, and an immutable target.
4. **Unknown is not green.** Missing coverage, failed collection, stale evidence, invalid exceptions, or absent required runtime verification prevent a compliance-grade GREEN.
5. **Private keys never enter the platform.** Collect marker and metadata only. Never ingest, decode, fingerprint, store, attach, or transmit private-key bodies.
6. **Read-only by default.** Discovery collectors observe. Remediation requires a separate future workflow with explicit tools, human approval, tests, and post-deployment verification.
7. **One normalized model.** Repository, certificate, TLS, manifest, container, cloud, and future runtime collectors emit the same governed finding/component/evidence concepts.
8. **Portable core.** The CLI and scan engine remain usable without a hosted service. SaaS, dedicated, customer-cloud, on-premises, air-gapped, connector, and CI modes use the same scanner and contracts.
9. **No infrastructure fashion tax.** PostgreSQL is the first hosted system of record. A graph database, Kafka, OpenSearch, Kubernetes operators, and microservices require demonstrated needs.
10. **Human accountability.** Assets have stable identity, a directory-backed person owner with email, platform context, and immutable historical snapshots. Notifications and exceptions are authorized, rate-limited, and audited.

## Original vision traceability

| Original design intent | Current implementation | Required before broader claim |
|---|---|---|
| Discover cryptography and generate a CBOM | Repository, manifest, public certificate, and TLS collectors emit normalized findings/components | Containers, CI/CD, cloud, Kubernetes, runtime, and vendor inventory |
| AST-aware detection, not regex alone | Python, Go, Java, JavaScript, and TypeScript semantic adapters with bounded fallbacks | Native C/C++ and C# plus measured semantic coverage |
| Deterministic green-dot engine | Pure RED/YELLOW/GREEN/GRAY readiness evaluator | Named policy profiles, evidence freshness, scope completeness, runtime requirements, signed proof |
| Runtime verification | Explicit TLS negotiation and certificate-chain evidence | Authorized internal/runtime collectors and expected-versus-observed controls |
| Evidence and audit | Rule/detector provenance, coverage, immutable SQLite snapshots, strict comparison | Signed result bundles, server receipt time, append-only audit, organization retention policy |
| Named owner and future notification | Person owner/email/team, platform, system-generated last scanned; notifications kept outside scanner | Directory identity, RBAC, templates, authorization, delivery state, audit |
| Knowledge graph as a long-term moat | Relational report/history model and normalized relationships | PostgreSQL relationship queries first; graph database only when transitive workloads justify it |
| Agentic remediation | Intentionally absent | Structured tools, bounded permissions, human approval, compatibility tests, re-scan and runtime verification |
| Enterprise deployment options | Standalone Go CLI and local SQLite | Portable control plane, isolated workers, connector/CI modes, signed offline distribution |

## Green-dot contract

MVP GREEN means only that the current bounded readiness policy passed for the scanned target and available coverage. Reports must continue to label this as **PQC readiness**, not an unqualified regulatory compliance assertion.

A future profile-qualified green status requires all of the following:

```text
inventory_complete
AND no_blocking_findings
AND required_controls_pass
AND runtime_verification_pass
AND evidence_is_current
AND exceptions_are_valid
AND named_profile_is_satisfied
```

The UI must display the profile and version, evaluated scope, evidence time/freshness, blocking finding count, active exceptions, and next reassessment. A percentage or confidence score must never conceal a failed mandatory control.

## Delivery order

1. Trustworthy discovery, CBOM, coverage, provenance, and safety.
2. Versioned deterministic readiness policies and evidence contracts.
3. Portable control plane and isolated scan execution.
4. Broader collectors and PostgreSQL relationship inventory.
5. Named assurance profiles, runtime verification, and signed evidence.
6. AI explanation and human-approved remediation workflows.
7. Continuous cryptographic posture and compliance-grade assertions.

Any proposal that reverses this order requires a new ADR explaining how it preserves the invariants above.
