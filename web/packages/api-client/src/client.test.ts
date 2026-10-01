import { describe, expect, it } from "vitest";
import { createPQCScanClient } from "./client";
import { createHTTPDashboardRepository } from "./dashboard";
import { DashboardAPIError } from "./errors";

describe("same-origin generated API client", () => {
  it("uses browser cookies without constructing an authorization header", async () => {
    let captured: Request | undefined;
    const fixture = {
      schema_version: "1.0.0",
      snapshot_at: "2026-08-27T09:30:00Z",
      total_assets: 0,
      source: { native: 0, imported: 0, no_evidence: 0 },
      visibility: { complete: 0, partial: 0, no_evidence: 0 },
      pqc: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 },
      classical: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 },
      standards: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 },
    } as const;
    const mockFetch: typeof globalThis.fetch = async (input, init) => {
      const target = input instanceof Request ? input : new URL(String(input), "https://pqcscan.test");
      captured = new Request(target, init);
      return new Response(JSON.stringify(fixture), { status: 200, headers: { "Content-Type": "application/json" } });
    };
    const client = createPQCScanClient(mockFetch);
    const response = await client.GET("/v1/dashboard/portfolio-summary");
    expect(response.data?.total_assets).toBe(0);
    expect(captured?.url).toBe(`${globalThis.location.origin}/v1/dashboard/portfolio-summary`);
    expect(captured?.credentials).toBe("same-origin");
    expect(captured?.headers.has("Author" + "ization")).toBe(false);
  });
});

describe("runtime dashboard DTO validation", () => {
  it("accepts a strict session and rejects unknown response fields", async () => {
    let body: unknown = { authenticated: true, organization_id: "org-001", subject: "user-001", roles: ["security-analyst"], strength: "AAL2", expires_at: "2026-08-27T17:30:00Z" };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    expect((await repository.getSession()).organization_id).toBe("org-001");
    body = { ...(body as Record<string, unknown>), injected_role: "organization-admin" };
    await expect(repository.getSession()).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });

  it("closes non-conserving portfolio totals and normalizes upstream errors", async () => {
    let status = 200;
    let body: unknown = { schema_version: "1.0.0", snapshot_at: "2026-08-27T09:30:00Z", total_assets: 1,
      source: { native: 0, imported: 0, no_evidence: 0 }, visibility: { complete: 0, partial: 0, no_evidence: 0 },
      pqc: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 }, classical: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 },
      standards: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 } };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    await expect(repository.getPortfolioSummary()).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    status = 401;
    body = { error: { code: "unauthenticated", message: "hidden" } };
    await expect(repository.getSession()).rejects.toEqual(expect.objectContaining({ status: 401, code: "unauthenticated" }));
    await expect(repository.getSession()).rejects.toBeInstanceOf(DashboardAPIError);
  });

  it("rejects inconsistent native/import provenance before rendering", async () => {
    const body = { schema_version: "1.1.0", snapshot_at: "2026-08-27T09:30:00Z", items: [{ id: "asset-001", name: "Asset", type: "repository", platform: "GitHub",
      owner: { name: "Owner" }, updated_at: "2026-08-27T09:00:00Z", latest_evidence: { source_kind: "NATIVE_SIGNED_SCAN", observed_at: "2026-08-27T09:00:00Z",
        trust: "CUSTOMER_ATTESTED", visibility: "PARTIAL", pqc_status: "GREEN", classical_status: "GREEN", standards_status: "GREEN" } }] };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    await expect(repository.listAssets({ limit: 5 })).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });

  it("accepts partial native coverage but rejects complete imported evidence", async () => {
    let body: unknown = { schema_version: "1.1.0", snapshot_at: "2026-08-27T09:30:00Z", items: [{ id: "asset-001", name: "Asset", type: "repository", platform: "GitHub",
      owner: { name: "Owner" }, updated_at: "2026-08-27T09:00:00Z", latest_evidence: { source_kind: "NATIVE_SIGNED_SCAN", observed_at: "2026-08-27T09:00:00Z",
        trust: "LEASE_BOUND_HYBRID_SIGNED", visibility: "PARTIAL", pqc_status: "RED", classical_status: "GRAY", standards_status: "GRAY" } }] };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    expect((await repository.listAssets({ limit: 5 })).items[0]?.latest_evidence?.visibility).toBe("PARTIAL");
    body = { ...(body as Record<string, unknown>), items: [{ id: "asset-001", name: "Asset", type: "repository", platform: "GitHub", owner: { name: "Owner" }, updated_at: "2026-08-27T09:00:00Z",
      latest_evidence: { source_kind: "EXTERNAL_EVIDENCE_IMPORT", observed_at: "2026-08-27T09:00:00Z", trust: "CUSTOMER_ATTESTED", visibility: "COMPLETE", pqc_status: "GRAY", classical_status: "GRAY", standards_status: "GRAY" } }] };
    await expect(repository.listAssets({ limit: 5 })).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });

  it("accepts bounded algorithm and enterprise context and rejects count substitution", async () => {
    const body: Record<string, unknown> = { schema_version: "1.4.0", snapshot_at: "2026-08-27T09:30:00Z", id: "asset-001", name: "Asset", type: "repository", platform: "GitHub",
      owner: { name: "Owner", email: "owner@example.test", authority: "GOVERNED_ASSET_RECORD", directory_status: "NOT_DIRECTORY_VERIFIED" }, updated_at: "2026-08-27T09:00:00Z",
      enterprise_context: { version: 1, provenance_kind: "import", confidence: "verified", observed_at: "2026-08-27T09:00:00Z", valid_from: "2026-01-01T00:00:00Z",
        fields: [{ id: "business_criticality", value: "high" }, { id: "regions", values: ["us-east-1"] }] },
      latest_evidence: { source_kind: "EXTERNAL_EVIDENCE_IMPORT", evidence_id: "import-1", observed_at: "2026-08-27T09:00:00Z", trust: "CUSTOMER_ATTESTED", visibility: "PARTIAL",
        source_name: "CMDB", integration_id: "cmdb-1", pqc_status: "RED", classical_status: "RED", standards_status: "YELLOW", organization_policy: { state: "IMPORT_NOT_APPLICABLE" }, npm_reconciliation: { state: "IMPORT_NOT_APPLICABLE" },
        coverage: { state: "PARTIAL", files_discovered: 10, files_scanned: 8, files_unsupported: 2, files_failed: 0, certificates_discovered: 0, certificates_analyzed: 0, certificates_failed: 0 },
        algorithms: { total: 1, truncated: false, items: [{ algorithm: "RSA", categories: ["asymmetric"], uses: ["signing"], evidence_bases: ["OBSERVED_FINDING"],
          detection_count: 2, suppressed_detections: 0, pqc: { red: 2, yellow: 0, green: 0, gray: 0 }, parameters: { truncated: false, key_sizes_bits: [1024], estimated_security_strengths_bits: [80], curves: [],
            cipher_modes: [], paddings: ["PSS"], digests: ["SHA-256"], protocol_versions: [], key_establishment_groups: [], signature_algorithms: [], parameter_sets: [],
            pbkdf2_iterations: [], authentication_tag_bits: [], operations: [{ operation: "signing", confidence: "HIGH" }] } }] } } };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    expect((await repository.getAssetDetail("asset-001")).latest_evidence?.algorithms.items[0]?.algorithm).toBe("RSA");
    const evidence = body.latest_evidence as Record<string, unknown>;
    const inventory = evidence.algorithms as Record<string, unknown>;
    const item = (inventory.items as Array<Record<string, unknown>>)[0]!;
    item.detection_count = 3;
    await expect(repository.getAssetDetail("asset-001")).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    item.detection_count = 2;
    const parameters = item.parameters as Record<string, unknown>;
    parameters.key_sizes_bits = [3072, 2048];
    await expect(repository.getAssetDetail("asset-001")).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });

  it("keeps accepted npm records distinct from installation and rejects substituted comparison data", async () => {
    const base: Record<string, unknown> = { schema_version: "1.4.0", snapshot_at: "2026-08-27T09:30:00Z", id: "asset-001", name: "Asset", type: "repository", platform: "GitHub",
      owner: { name: "Owner", email: "owner@example.test", authority: "GOVERNED_ASSET_RECORD", directory_status: "NOT_DIRECTORY_VERIFIED" }, updated_at: "2026-08-27T09:00:00Z",
      latest_evidence: { source_kind: "NATIVE_SIGNED_SCAN", evidence_id: "scan-1", observed_at: "2026-08-27T09:00:00Z", trust: "LEASE_BOUND_HYBRID_SIGNED", visibility: "PARTIAL",
        pqc_status: "RED", classical_status: "GRAY", standards_status: "GRAY",
        organization_policy: { state: "EVALUATED", evaluation: { outcome: "UNKNOWN", profile_id: "org.npm", profile_version: "1", profile_digest: `sha3-384:${"a".repeat(96)}`,
          evaluator_version: "requirement-evaluator-v1", evaluated_at: "2026-08-27T08:59:00Z", coverage_complete: false, counts: { pass: 0, fail: 0, unknown: 1, not_applicable: 0 } } },
        npm_reconciliation: { state: "RECORDED_COMPARISON", comparison: { evidence_basis: "TARGET_CONTROLLED_RECORDS", total: 1, truncated: false,
          counts: { matched: 0, conflict: 0, unknown: 1 }, items: [{ name: "jose", scope: "runtime", requested_version: "^6.0.0", root_requested_version: "^6.0.0",
            top_level_recorded_version: "6.0.0", additional_recorded_versions: 1, state: "UNKNOWN", reason: "REQUEST_RANGE_NOT_EVALUATED" }] } },
        coverage: { state: "PARTIAL", files_discovered: 2, files_scanned: 2, files_unsupported: 0, files_failed: 0, certificates_discovered: 0, certificates_analyzed: 0, certificates_failed: 0 },
        algorithms: { total: 0, truncated: false, items: [] } } };
    let body = structuredClone(base);
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    expect((await repository.getAssetDetail("asset-001")).latest_evidence?.npm_reconciliation.comparison?.counts.unknown).toBe(1);
    const rejected = async (change: (value: Record<string, unknown>) => void) => {
      body = structuredClone(base);
      change(body);
      await expect(repository.getAssetDetail("asset-001")).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    };
    const npm = (value: Record<string, unknown>) => (value.latest_evidence as Record<string, unknown>).npm_reconciliation as Record<string, unknown>;
    const comparison = (value: Record<string, unknown>) => npm(value).comparison as Record<string, unknown>;
    await rejected((value) => { (comparison(value).items as Array<Record<string, unknown>>)[0]!.name = "<img src=x onerror=alert(1)>"; });
    await rejected((value) => { (comparison(value).counts as Record<string, unknown>).unknown = 0; });
    await rejected((value) => { (comparison(value).items as Array<Record<string, unknown>>)[0]!.top_level_slot = "node_modules/jose"; });
    await rejected((value) => { (comparison(value).items as Array<Record<string, unknown>>)[0]!.reason = "TOP_LEVEL_SLOT_MISSING"; });
    await rejected((value) => { (comparison(value).items as Array<Record<string, unknown>>)[0]!.requested_version = "6.0.0"; (comparison(value).items as Array<Record<string, unknown>>)[0]!.root_requested_version = "6.0.0"; });
    await rejected((value) => { comparison(value).truncated = true; });
    await rejected((value) => { (value.latest_evidence as Record<string, unknown>).visibility = "COMPLETE"; (value.latest_evidence as Record<string, unknown>).coverage = { state: "COMPLETE", files_discovered: 2, files_scanned: 2, files_unsupported: 0, files_failed: 0, certificates_discovered: 0, certificates_analyzed: 0, certificates_failed: 0 }; });
    await rejected((value) => { npm(value).state = "LEGACY_NOT_RECORDED"; });
    await rejected((value) => { (value.latest_evidence as Record<string, unknown>).organization_policy = { state: "LEGACY_NOT_RECORDED" }; });
    await rejected((value) => { const evidence = value.latest_evidence as Record<string, unknown>; evidence.source_kind = "EXTERNAL_EVIDENCE_IMPORT"; evidence.trust = "CUSTOMER_ATTESTED"; evidence.organization_policy = { state: "IMPORT_NOT_APPLICABLE" }; });
  });

  it("validates history ordering, comparison authority and direct relationship bounds", async () => {
    const entry = (source: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT", id: string, observed: string) => ({ source_kind: source, evidence_id: id, observed_at: observed,
      trust: source === "NATIVE_SIGNED_SCAN" ? "LEASE_BOUND_HYBRID_SIGNED" : "CUSTOMER_ATTESTED", visibility: source === "NATIVE_SIGNED_SCAN" ? "COMPLETE" : "PARTIAL",
      pqc_status: source === "NATIVE_SIGNED_SCAN" ? "YELLOW" : "RED", classical_status: "YELLOW", standards_status: "YELLOW", organization_policy: { state: source === "NATIVE_SIGNED_SCAN" ? "LEGACY_NOT_RECORDED" : "IMPORT_NOT_APPLICABLE" } });
    const current = entry("NATIVE_SIGNED_SCAN", "scan-2", "2026-08-27T09:00:00Z");
    const baseline = entry("EXTERNAL_EVIDENCE_IMPORT", "import-1", "2026-08-20T09:00:00Z");
    let body: unknown = { schema_version: "1.1.0", snapshot_at: "2026-08-27T10:00:00Z", asset_id: "asset-001", total: 2, truncated: false, entries: [current, baseline] };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    expect((await repository.listAssetHistory("asset-001", { limit: 20 })).entries).toHaveLength(2);
    body = { schema_version: "1.1.0", snapshot_at: "2026-08-27T10:00:00Z", asset_id: "asset-002", total: 2, truncated: false, entries: [current, baseline] };
    await expect(repository.listAssetHistory("asset-001", { limit: 20 })).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    body = { schema_version: "1.1.0", asset_id: "asset-001", baseline, current, acquisition_equivalent: false,
      non_equivalence_reason: "NON_EQUIVALENT_ACQUISITION", pqc_changed: true, classical_changed: false, standards_changed: false };
    expect((await repository.compareEvidence("asset-001", { baseline_kind: "EXTERNAL_EVIDENCE_IMPORT", baseline_id: "import-1", current_kind: "NATIVE_SIGNED_SCAN", current_id: "scan-2" })).acquisition_equivalent).toBe(false);
    body = { schema_version: "1.0.0", snapshot_at: "2026-08-27T10:00:00Z", asset_id: "asset-001", total: 1, truncated: false, items: [{ id: "rel-1", version: 1,
      direction: "OUTBOUND", type_id: "calls", label: "calls", related_asset_id: "asset-002", related_asset_name: "Identity", related_asset_type: "repository",
      provenance_kind: "manual", provenance_confidence: "verified", valid_from: "2026-01-01T00:00:00Z" }] };
    expect((await repository.listAssetRelationships("asset-001", { limit: 20 })).items[0]?.related_asset_id).toBe("asset-002");
    const relationship = (body as { items: Array<Record<string, unknown>> }).items[0]!;
    relationship.attributes = { credential: "forbidden" };
    await expect(repository.listAssetRelationships("asset-001", { limit: 20 })).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });

  it("rejects reordered history and client-substituted equivalence", async () => {
    const current = { source_kind: "NATIVE_SIGNED_SCAN", evidence_id: "scan-2", observed_at: "2026-08-27T09:00:00Z", trust: "LEASE_BOUND_HYBRID_SIGNED", visibility: "COMPLETE",
      pqc_status: "YELLOW", classical_status: "GREEN", standards_status: "GREEN", organization_policy: { state: "LEGACY_NOT_RECORDED" } };
    const baseline = { ...current, evidence_id: "scan-1", observed_at: "2026-08-20T09:00:00Z", pqc_status: "RED" };
    let body: unknown = { schema_version: "1.1.0", snapshot_at: "2026-08-27T10:00:00Z", asset_id: "asset-001", total: 2, truncated: false, entries: [baseline, current] };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    await expect(repository.listAssetHistory("asset-001", { limit: 20 })).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    body = { schema_version: "1.1.0", asset_id: "asset-001", baseline, current, acquisition_equivalent: false,
      non_equivalence_reason: "NON_EQUIVALENT_ACQUISITION", pqc_changed: true, classical_changed: false, standards_changed: false };
    await expect(repository.compareEvidence("asset-001", { baseline_kind: "NATIVE_SIGNED_SCAN", baseline_id: "scan-1", current_kind: "NATIVE_SIGNED_SCAN", current_id: "scan-2" })).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });

  it("keeps organization-policy results separate and rejects substituted or full-text projection", async () => {
    const assessment = { state: "EVALUATED", evaluation: { outcome: "FAIL", profile_id: "org.rsa-minimum", profile_version: "1", profile_digest: `sha3-384:${"a".repeat(96)}`,
      evaluator_version: "requirement-evaluator-v1", evaluated_at: "2026-08-27T08:59:00Z", coverage_complete: true,
      counts: { pass: 0, fail: 1, unknown: 0, not_applicable: 0 } } };
    const detail: Record<string, unknown> = { schema_version: "1.4.0", snapshot_at: "2026-08-27T09:30:00Z", id: "asset-001", name: "Asset", type: "repository", platform: "GitHub",
      owner: { name: "Owner", email: "owner@example.test", authority: "GOVERNED_ASSET_RECORD", directory_status: "NOT_DIRECTORY_VERIFIED" }, updated_at: "2026-08-27T09:00:00Z",
      latest_evidence: { source_kind: "NATIVE_SIGNED_SCAN", evidence_id: "scan-1", observed_at: "2026-08-27T09:00:00Z", trust: "LEASE_BOUND_HYBRID_SIGNED", visibility: "COMPLETE",
        pqc_status: "RED", classical_status: "GRAY", standards_status: "GRAY", organization_policy: assessment, npm_reconciliation: { state: "LEGACY_NOT_RECORDED" },
        coverage: { state: "COMPLETE", files_discovered: 1, files_scanned: 1, files_unsupported: 0, files_failed: 0, certificates_discovered: 0, certificates_analyzed: 0, certificates_failed: 0 },
        algorithms: { total: 0, truncated: false, items: [] } } };
    const mockFetch: typeof globalThis.fetch = async () => new Response(JSON.stringify(detail), { status: 200, headers: { "Content-Type": "application/json" } });
    const repository = createHTTPDashboardRepository(createPQCScanClient(mockFetch));
    expect((await repository.getAssetDetail("asset-001")).latest_evidence?.organization_policy.evaluation?.outcome).toBe("FAIL");
    assessment.evaluation.outcome = "PASS";
    await expect(repository.getAssetDetail("asset-001")).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    assessment.evaluation.outcome = "FAIL";
    (assessment as Record<string, unknown>).rules = [{ reference: "private policy text" }];
    await expect(repository.getAssetDetail("asset-001")).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
    delete (assessment as Record<string, unknown>).rules;
    (detail.latest_evidence as Record<string, unknown>).source_kind = "EXTERNAL_EVIDENCE_IMPORT";
    await expect(repository.getAssetDetail("asset-001")).rejects.toEqual(expect.objectContaining({ status: 502, code: "invalid_response" }));
  });
});
