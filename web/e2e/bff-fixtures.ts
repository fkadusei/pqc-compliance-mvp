import type { Page, Route } from "@playwright/test";
import { DashboardAPIError, type AssetPage, type AssetQuery, type DashboardPageQuery, type EvidenceComparisonQuery } from "@pqcscan/api-client";
import { createFixtureDashboardRepository } from "@pqcscan/test-fixtures";
import { sameOriginBaseURL } from "../playwright.config";

export type BrowserFixtureScenario = "empty" | "invalid-summary" | "ready" | "unauthenticated" | "unavailable" | "xss";

export interface BrowserRequestRecord {
  readonly method: string;
  readonly url: string;
  readonly headers: Readonly<Record<string, string>>;
}

export interface InstalledBrowserFixture {
  readonly requests: BrowserRequestRecord[];
  readonly deniedExternalURLs: string[];
}

const xssAssetName = `</script><img src=x onerror="globalThis.__pqcscan_xss_executed=true">`;

export async function installBrowserFixture(page: Page, scenario: BrowserFixtureScenario = "ready"): Promise<InstalledBrowserFixture> {
  const requests: BrowserRequestRecord[] = [];
  const deniedExternalURLs: string[] = [];
  const repository = createFixtureDashboardRepository({ scenario: scenario === "empty" ? "empty" : "ready" });

  await page.route("**/*", async (route) => {
    const request = route.request();
    const url = new URL(request.url());
    requests.push({ method: request.method(), url: url.toString(), headers: request.headers() });
    if (url.origin !== sameOriginBaseURL) {
      deniedExternalURLs.push(url.toString());
      await route.abort("blockedbyclient");
      return;
    }
    if (!isBFFPath(url.pathname)) {
      await route.continue();
      return;
    }
    if (request.method() !== "GET") {
      await errorJSON(route, 405, "method_not_allowed");
      return;
    }
    if (url.pathname === "/auth/session") {
      if (scenario === "unauthenticated") {
        await errorJSON(route, 401, "unauthenticated");
        return;
      }
      await successJSON(route, await repository.getSession());
      return;
    }
    if (scenario === "unavailable") {
      await errorJSON(route, 503, "dashboard_unavailable");
      return;
    }
    if (url.pathname === "/v1/dashboard/portfolio-summary") {
      const summary = await repository.getPortfolioSummary();
      await successJSON(route, scenario === "invalid-summary" ? { ...summary, unexpected_authority: "browser-selected" } : summary);
      return;
    }
    if (url.pathname === "/v1/dashboard/assets") {
      const query = assetQuery(url.searchParams);
      const result = await repository.listAssets(query);
      await successJSON(route, scenario === "xss" ? withXSSAssetName(result) : result);
      return;
    }
    try {
      const remainder = url.pathname.slice("/v1/dashboard/assets/".length);
      if (remainder.endsWith("/history/compare")) {
        const assetID = decodeURIComponent(remainder.slice(0, -"/history/compare".length));
        await successJSON(route, await repository.compareEvidence(assetID, comparisonQuery(url.searchParams)));
        return;
      }
      if (remainder.endsWith("/history")) {
        const assetID = decodeURIComponent(remainder.slice(0, -"/history".length));
        await successJSON(route, await repository.listAssetHistory(assetID, pageQuery(url.searchParams)));
        return;
      }
      if (remainder.endsWith("/relationships")) {
        const assetID = decodeURIComponent(remainder.slice(0, -"/relationships".length));
        await successJSON(route, await repository.listAssetRelationships(assetID, pageQuery(url.searchParams)));
        return;
      }
      await successJSON(route, await repository.getAssetDetail(decodeURIComponent(remainder)));
    } catch (error) {
      if (!(error instanceof DashboardAPIError) || error.status !== 404) throw error;
      await errorJSON(route, 404, "not_found");
    }
  });
  return { requests, deniedExternalURLs };
}

export { xssAssetName };

function isBFFPath(pathname: string): boolean {
  return pathname === "/auth/session" || pathname === "/v1/dashboard/portfolio-summary" || pathname === "/v1/dashboard/assets" || pathname.startsWith("/v1/dashboard/assets/");
}

function assetQuery(parameters: URLSearchParams): AssetQuery {
  const rawLimit = parameters.get("limit");
  const limit = rawLimit === null ? 5 : Number(rawLimit);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new Error("browser fixture received invalid page limit");
  const cursor = parameters.get("cursor");
  return cursor === null ? { limit } : { limit, cursor };
}

function pageQuery(parameters: URLSearchParams): DashboardPageQuery {
  const rawLimit = parameters.get("limit");
  const limit = rawLimit === null ? 20 : Number(rawLimit);
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 100) throw new Error("browser fixture received invalid context page limit");
  const cursor = parameters.get("cursor");
  return cursor === null ? { limit } : { limit, cursor };
}

function comparisonQuery(parameters: URLSearchParams): EvidenceComparisonQuery {
  const baselineKind = parameters.get("baseline_kind");
  const currentKind = parameters.get("current_kind");
  const baselineID = parameters.get("baseline_id");
  const currentID = parameters.get("current_id");
  if ((baselineKind !== "NATIVE_SIGNED_SCAN" && baselineKind !== "EXTERNAL_EVIDENCE_IMPORT") ||
    (currentKind !== "NATIVE_SIGNED_SCAN" && currentKind !== "EXTERNAL_EVIDENCE_IMPORT") || baselineID === null || currentID === null) {
    throw new Error("browser fixture received invalid comparison query");
  }
  return { baseline_kind: baselineKind, baseline_id: baselineID, current_kind: currentKind, current_id: currentID };
}

function withXSSAssetName(value: AssetPage): AssetPage {
  const first = value.items[0];
  if (first === undefined) return value;
  return { ...value, items: [{ ...first, name: xssAssetName }, ...value.items.slice(1)] };
}

async function successJSON(route: Route, value: unknown): Promise<void> {
  await route.fulfill({ status: 200, contentType: "application/json; charset=utf-8", headers: { "cache-control": "no-store" }, body: JSON.stringify(value) });
}

async function errorJSON(route: Route, status: number, code: string): Promise<void> {
  await route.fulfill({ status, contentType: "application/json; charset=utf-8", headers: { "cache-control": "no-store" }, body: JSON.stringify({ error: { code, message: "the request could not be completed" }, request_id: "req-browser-fixture" }) });
}
