import { readFileSync } from "node:fs";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen } from "@testing-library/react";
import { MemoryRouter } from "react-router";
import { describe, expect, it } from "vitest";
import { createHTTPDashboardRepository, createPQCScanClient, type AssetPage, type BrowserSession, type DashboardRepository, type PortfolioSummary } from "@pqcscan/api-client";
import { App } from "./App";

const qualificationInput = process.env.PQC_REAL_SCAN_DASHBOARD_INPUT;
const qualify = qualificationInput === undefined ? it.skip : it;

describe("real scan dashboard qualification", () => {
  qualify("renders parameters from the exact accepted BFF response", async () => {
    const body = readFileSync(qualificationInput!, "utf8");
    const upstream = createHTTPDashboardRepository(createPQCScanClient(async () => new Response(body, { status: 200, headers: { "Content-Type": "application/json" } })));
    const repository: DashboardRepository = {
      mode: "same-origin",
      getSession: async () => session,
      getPortfolioSummary: async () => emptySummary,
      listAssets: async () => emptyPage,
      getAssetDetail: (assetID, signal) => upstream.getAssetDetail(assetID, signal),
      listAssetHistory: (assetID, query, signal) => upstream.listAssetHistory(assetID, query, signal),
      compareEvidence: (assetID, query, signal) => upstream.compareEvidence(assetID, query, signal),
      listAssetRelationships: (assetID, query, signal) => upstream.listAssetRelationships(assetID, query, signal),
    };
    const queryClient = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
    render(<QueryClientProvider client={queryClient}><MemoryRouter initialEntries={["/assets/payments-api"]}><App repository={repository} /></MemoryRouter></QueryClientProvider>);
    expect(await screen.findByRole("heading", { level: 1, name: "Payments API" })).toBeVisible();
    expect(screen.getByLabelText("Cryptographic algorithm inventory")).toBeVisible();
    if (process.env.PQC_REAL_SCAN_EXPECT_RSA === "1") {
      expect(screen.getByText(/Key size: 2,048 bits, 3,072 bits/)).toBeVisible();
      expect(screen.getByText(/Estimated strength: 112 bits, 128 bits/)).toBeVisible();
      expect(screen.getByText(/key-generation \(HIGH\)/)).toBeVisible();
    }
  });
});

const session: BrowserSession = { authenticated: true, organization_id: "real-scan-qualification", subject: "qualification-analyst", roles: ["security-analyst"], strength: "AAL2", expires_at: "2027-08-27T00:00:00Z" };
const emptySummary: PortfolioSummary = { schema_version: "1.0.0", snapshot_at: "2026-08-27T00:00:00Z", total_assets: 0,
  source: { native: 0, imported: 0, no_evidence: 0 }, visibility: { complete: 0, partial: 0, no_evidence: 0 },
  pqc: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 }, classical: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 },
  standards: { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 } };
const emptyPage: AssetPage = { schema_version: "1.1.0", snapshot_at: "2026-08-27T00:00:00Z", items: [] };
