import { describe, expect, it } from "vitest";
import { DashboardAPIError } from "@pqcscan/api-client";
import { createFixtureDashboardRepository, fixtureAssetDetails, fixturePortfolioSummary } from "./index";

describe("deterministic dashboard fixtures", () => {
  it("conserves server-provided source and posture totals", () => {
    expect(fixturePortfolioSummary.source.native + fixturePortfolioSummary.source.imported + fixturePortfolioSummary.source.no_evidence).toBe(fixturePortfolioSummary.total_assets);
    expect(fixturePortfolioSummary.pqc.red + fixturePortfolioSummary.pqc.yellow + fixturePortfolioSummary.pqc.green + fixturePortfolioSummary.pqc.gray + fixturePortfolioSummary.pqc.no_evidence).toBe(fixturePortfolioSummary.total_assets);
  });

  it("paginates native, imported and no-evidence examples without merging provenance", async () => {
    const repository = createFixtureDashboardRepository();
    const first = await repository.listAssets({ limit: 5 });
    expect(first.items).toHaveLength(5);
    expect(first.next_cursor).toBe("fixture-page-2");
    const second = await repository.listAssets({ limit: 5, cursor: first.next_cursor! });
    expect(second.items).toHaveLength(2);
    expect(new Set([...first.items, ...second.items].map((item) => item.latest_evidence?.source_kind ?? "NO_EVIDENCE"))).toEqual(new Set(["NATIVE_SIGNED_SCAN", "EXTERNAL_EVIDENCE_IMPORT", "NO_EVIDENCE"]));
  });

  it("returns detail defensively and closes unknown cursors and assets", async () => {
    const repository = createFixtureDashboardRepository();
    const detail = await repository.getAssetDetail("payments-api");
    expect(detail.owner.email).toBe("payments-api@example.test");
    expect(detail).not.toBe(fixtureAssetDetails["payments-api"]);
    await expect(repository.listAssets({ cursor: "substituted" })).rejects.toEqual(expect.objectContaining({ status: 400, code: "invalid_cursor" }));
    await expect(repository.getAssetDetail("missing")).rejects.toBeInstanceOf(DashboardAPIError);
  });
});
