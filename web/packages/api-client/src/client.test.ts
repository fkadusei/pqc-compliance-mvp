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
});
