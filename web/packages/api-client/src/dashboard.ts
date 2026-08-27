import type { Client } from "openapi-fetch";
import { createPQCScanClient } from "./client";
import { DashboardAPIError } from "./errors";
import type { components, operations, paths } from "./generated/schema";
import { parseAssetDetail, parseAssetPage, parseBrowserSession, parsePortfolioSummary } from "./validation";

export type BrowserSession = components["schemas"]["SessionSummary"];
export type PortfolioSummary = components["schemas"]["PortfolioSummary"];
export type AssetPage = components["schemas"]["dashboard-asset-page.schema"];
export type AssetDetail = components["schemas"]["dashboard-asset-detail.schema"];
export type AssetQuery = NonNullable<operations["listDashboardAssets"]["parameters"]["query"]>;
export type DashboardRepositoryMode = "fixture" | "same-origin";

export interface DashboardRepository {
  readonly mode: DashboardRepositoryMode;
  getSession(signal?: AbortSignal): Promise<BrowserSession>;
  getPortfolioSummary(signal?: AbortSignal): Promise<PortfolioSummary>;
  listAssets(query: AssetQuery, signal?: AbortSignal): Promise<AssetPage>;
  getAssetDetail(assetID: string, signal?: AbortSignal): Promise<AssetDetail>;
}

class HTTPDashboardRepository implements DashboardRepository {
  readonly mode = "same-origin" as const;
  readonly #client: Client<paths>;

  constructor(client: Client<paths>) {
    this.#client = client;
  }

  async getSession(signal?: AbortSignal): Promise<BrowserSession> {
    try {
      const options = signal === undefined ? {} : { signal };
      return parseBrowserSession(unwrap(await this.#client.GET("/auth/session", options)));
    } catch (error) {
      throw normalizeNetworkError(error);
    }
  }

  async getPortfolioSummary(signal?: AbortSignal): Promise<PortfolioSummary> {
    try {
      const options = signal === undefined ? {} : { signal };
      return parsePortfolioSummary(unwrap(await this.#client.GET("/v1/dashboard/portfolio-summary", options)));
    } catch (error) {
      throw normalizeNetworkError(error);
    }
  }

  async listAssets(query: AssetQuery, signal?: AbortSignal): Promise<AssetPage> {
    try {
      const options = signal === undefined ? { params: { query } } : { params: { query }, signal };
      return parseAssetPage(unwrap(await this.#client.GET("/v1/dashboard/assets", options)));
    } catch (error) {
      throw normalizeNetworkError(error);
    }
  }

  async getAssetDetail(assetID: string, signal?: AbortSignal): Promise<AssetDetail> {
    try {
      const base = { params: { path: { asset_id: assetID } } };
      const options = signal === undefined ? base : { ...base, signal };
      const detail = parseAssetDetail(unwrap(await this.#client.GET("/v1/dashboard/assets/{asset_id}", options)));
      if (detail.id !== assetID) throw new DashboardAPIError(502, "invalid_response");
      return detail;
    } catch (error) {
      throw normalizeNetworkError(error);
    }
  }
}

export function createHTTPDashboardRepository(client = createPQCScanClient()): DashboardRepository {
  return new HTTPDashboardRepository(client);
}

function unwrap({ data, error, response }: { readonly data?: unknown; readonly error?: unknown; readonly response: Response }): unknown {
  if (data !== undefined) return data;
  throw new DashboardAPIError(response.status, errorCode(error));
}

function errorCode(value: unknown): string {
  if (typeof value !== "object" || value === null || !("error" in value)) return "unknown_error";
  const nested = value.error;
  if (typeof nested !== "object" || nested === null || !("code" in nested) || typeof nested.code !== "string") return "unknown_error";
  return nested.code;
}

function normalizeNetworkError(value: unknown): DashboardAPIError {
  if (value instanceof DashboardAPIError) return value;
  if (value instanceof DOMException && value.name === "AbortError") return new DashboardAPIError(0, "request_cancelled");
  return new DashboardAPIError(0, "network_unavailable");
}
