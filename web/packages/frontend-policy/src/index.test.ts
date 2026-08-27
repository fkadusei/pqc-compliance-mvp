import { describe, expect, it } from "vitest";
import { presentationForStatus, sourceLabel, type PostureStatus } from "./index";

describe("frontend status presentation", () => {
  it("maps every server posture without calculating a replacement decision", () => {
    const statuses: readonly PostureStatus[] = ["RED", "YELLOW", "GREEN", "GRAY"];
    expect(statuses.map((status) => presentationForStatus(status).status)).toEqual(statuses);
    for (const status of statuses) {
      const presentation = presentationForStatus(status);
      expect(presentation.description).toContain(status);
      expect(presentation.label.length).toBeGreaterThan(0);
      expect(presentation.symbol.length).toBeGreaterThan(0);
    }
  });

  it("fails closed on unknown status or provenance", () => {
    expect(() => presentationForStatus("BLUE" as PostureStatus)).toThrow("Unsupported server posture status");
    expect(() => sourceLabel("TARGET_SELECTED" as "NATIVE_SIGNED_SCAN")).toThrow("Unsupported evidence source");
  });
});
