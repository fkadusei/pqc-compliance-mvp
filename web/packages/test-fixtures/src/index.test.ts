import { describe, expect, it } from "vitest";
import { portfolioAssets, portfolioSummary } from "./index";

describe("deterministic dashboard fixtures", () => {
  it("conserves server-provided source and posture totals", () => {
    expect(portfolioSummary.source.native + portfolioSummary.source.imported + portfolioSummary.source.noEvidence).toBe(portfolioSummary.totalAssets);
    expect(portfolioSummary.pqc.red + portfolioSummary.pqc.yellow + portfolioSummary.pqc.green + portfolioSummary.pqc.gray + portfolioSummary.pqc.noEvidence).toBe(portfolioSummary.totalAssets);
  });

  it("keeps native, imported and no-evidence examples distinct", () => {
    expect(new Set(portfolioAssets.map((asset) => asset.source))).toEqual(new Set(["NATIVE_SIGNED_SCAN", "EXTERNAL_EVIDENCE_IMPORT", "NO_EVIDENCE"]));
  });
});
