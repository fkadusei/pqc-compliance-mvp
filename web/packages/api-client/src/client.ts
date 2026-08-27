import createClient from "openapi-fetch";
import type { paths } from "./generated/schema";

export function createPQCScanClient(fetchImplementation?: typeof globalThis.fetch) {
  const common = {
    baseUrl: globalThis.location.origin,
    credentials: "same-origin" as const,
    headers: { Accept: "application/json" },
  };
  return fetchImplementation === undefined
    ? createClient<paths>(common)
    : createClient<paths>({ ...common, fetch: fetchImplementation });
}
