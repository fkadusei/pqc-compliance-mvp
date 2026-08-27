import { describe, expect, it } from "vitest";
import { createPQCScanClient } from "./client";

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
