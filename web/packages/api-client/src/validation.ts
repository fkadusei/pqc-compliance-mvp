import { DashboardAPIError } from "./errors";
import type { components } from "./generated/schema";

type BrowserSession = components["schemas"]["SessionSummary"];
type PortfolioSummary = components["schemas"]["PortfolioSummary"];
type AssetPage = components["schemas"]["dashboard-asset-page.schema"];
type AssetDetail = components["schemas"]["dashboard-asset-detail.schema"];

const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/u;
const assetIdentifier = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const rfc3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u;
const statuses = new Set(["RED", "YELLOW", "GREEN", "GRAY"]);
const roles = new Set(["organization-admin", "security-analyst", "auditor", "asset-owner", "platform-operator", "executive-viewer"]);

export function parseBrowserSession(value: unknown): BrowserSession {
  const object = strictObject(value, ["authenticated", "organization_id", "subject", "roles", "strength", "expires_at"]);
  const roleValues = object.roles;
  if (object.authenticated !== true || !boundedIdentifier(object.organization_id, 128) || !boundedIdentifier(object.subject, 256) ||
    !Array.isArray(roleValues) || roleValues.length < 1 || roleValues.length > 6 || new Set(roleValues).size !== roleValues.length ||
    roleValues.some((role) => typeof role !== "string" || !roles.has(role)) || !oneOf(object.strength, ["AAL1", "AAL2", "AAL3"]) || !dateTime(object.expires_at)) fail();
  if (roleValues.some((role, index) => index > 0 && typeof role === "string" && typeof roleValues[index - 1] === "string" && roleValues[index - 1] >= role)) fail();
  return object as BrowserSession;
}

export function parsePortfolioSummary(value: unknown): PortfolioSummary {
  const object = strictObject(value, ["schema_version", "snapshot_at", "total_assets", "source", "visibility", "pqc", "classical", "standards"]);
  if (object.schema_version !== "1.0.0" || !dateTime(object.snapshot_at) || !count(object.total_assets)) fail();
  const source = countObject(object.source, ["native", "imported", "no_evidence"]);
  const visibility = countObject(object.visibility, ["complete", "partial", "no_evidence"]);
  const pqc = countObject(object.pqc, ["red", "yellow", "green", "gray", "no_evidence"]);
  const classical = countObject(object.classical, ["red", "yellow", "green", "gray", "no_evidence"]);
  const standards = countObject(object.standards, ["red", "yellow", "green", "gray", "no_evidence"]);
  if (sum(source) !== object.total_assets || sum(visibility) !== object.total_assets || sum(pqc) !== object.total_assets || sum(classical) !== object.total_assets || sum(standards) !== object.total_assets) fail();
  return { schema_version: "1.0.0", snapshot_at: object.snapshot_at, total_assets: object.total_assets, source, visibility, pqc, classical, standards };
}

export function parseAssetPage(value: unknown): AssetPage {
  const object = strictObject(value, ["schema_version", "snapshot_at", "items"], ["next_cursor"]);
  if (object.schema_version !== "1.1.0" || !dateTime(object.snapshot_at) || !Array.isArray(object.items) || object.items.length > 100 ||
    (object.next_cursor !== undefined && !boundedString(object.next_cursor, 1, 2048))) fail();
  const items = object.items.map(parseAssetItem);
  const base: AssetPage = { schema_version: "1.1.0", snapshot_at: object.snapshot_at, items };
  return object.next_cursor === undefined ? base : { ...base, next_cursor: object.next_cursor };
}

export function parseAssetDetail(value: unknown): AssetDetail {
  const object = strictObject(value, ["schema_version", "snapshot_at", "id", "name", "type", "platform", "owner", "updated_at"], ["latest_evidence"]);
  if (object.schema_version !== "1.0.0" || !dateTime(object.snapshot_at) || !assetID(object.id) || !boundedString(object.name, 1, 256) ||
    !oneOf(object.type, ["repository", "tls-endpoint"]) || !boundedString(object.platform, 1, 128) || !dateTime(object.updated_at)) fail();
  const ownerObject = strictObject(object.owner, ["name", "email"], ["team"]);
  if (!boundedString(ownerObject.name, 1, 256) || !boundedString(ownerObject.email, 3, 320) ||
    (ownerObject.team !== undefined && !boundedString(ownerObject.team, 1, 256))) fail();
  const owner = ownerObject.team === undefined ? { name: ownerObject.name, email: ownerObject.email } : { name: ownerObject.name, email: ownerObject.email, team: ownerObject.team };
  const base: AssetDetail = { schema_version: "1.0.0", snapshot_at: object.snapshot_at, id: object.id, name: object.name,
    type: object.type, platform: object.platform, owner, updated_at: object.updated_at };
  if (object.latest_evidence === undefined) return base;
  return { ...base, latest_evidence: parseDetailEvidence(object.latest_evidence) };
}

function parseAssetItem(value: unknown): AssetPage["items"][number] {
  const object = strictObject(value, ["id", "name", "type", "platform", "owner", "updated_at"], ["latest_evidence"]);
  if (!assetID(object.id) || !boundedString(object.name, 1, 256) || !oneOf(object.type, ["repository", "tls-endpoint"]) ||
    !boundedString(object.platform, 1, 128) || !dateTime(object.updated_at)) fail();
  const ownerObject = strictObject(object.owner, ["name"], ["team"]);
  if (!boundedString(ownerObject.name, 1, 256) || (ownerObject.team !== undefined && !boundedString(ownerObject.team, 1, 256))) fail();
  const owner = ownerObject.team === undefined ? { name: ownerObject.name } : { name: ownerObject.name, team: ownerObject.team };
  const base: AssetPage["items"][number] = { id: object.id, name: object.name, type: object.type, platform: object.platform, owner, updated_at: object.updated_at };
  return object.latest_evidence === undefined ? base : { ...base, latest_evidence: parseEvidenceSummary(object.latest_evidence) };
}

function parseEvidenceSummary(value: unknown): NonNullable<AssetPage["items"][number]["latest_evidence"]> {
  const object = strictObject(value, ["source_kind", "observed_at", "trust", "visibility", "pqc_status", "classical_status", "standards_status"]);
  if (!oneOf(object.source_kind, ["NATIVE_SIGNED_SCAN", "EXTERNAL_EVIDENCE_IMPORT"]) || !dateTime(object.observed_at) ||
    !oneOf(object.trust, ["LEASE_BOUND_HYBRID_SIGNED", "CUSTOMER_ATTESTED"]) || !oneOf(object.visibility, ["COMPLETE", "PARTIAL"]) ||
    !status(object.pqc_status) || !status(object.classical_status) || !status(object.standards_status)) fail();
  if ((object.source_kind === "NATIVE_SIGNED_SCAN") !== (object.trust === "LEASE_BOUND_HYBRID_SIGNED") ||
    (object.source_kind === "NATIVE_SIGNED_SCAN") !== (object.visibility === "COMPLETE")) fail();
  return object as NonNullable<AssetPage["items"][number]["latest_evidence"]>;
}

function parseDetailEvidence(value: unknown): NonNullable<AssetDetail["latest_evidence"]> {
  const object = strictObject(value, ["source_kind", "evidence_id", "observed_at", "trust", "visibility", "pqc_status", "classical_status", "standards_status", "coverage"],
    ["source_name", "source_version", "integration_id", "signature_profile"]);
  const summary = parseEvidenceSummary({ source_kind: object.source_kind, observed_at: object.observed_at, trust: object.trust, visibility: object.visibility,
    pqc_status: object.pqc_status, classical_status: object.classical_status, standards_status: object.standards_status });
  if (!boundedString(object.evidence_id, 1, 512)) fail();
  for (const key of ["source_name", "source_version", "integration_id", "signature_profile"] as const) {
    if (object[key] !== undefined && !boundedString(object[key], 1, 512)) fail();
  }
  const coverageObject = strictObject(object.coverage, ["state", "files_discovered", "files_scanned", "files_unsupported", "files_failed", "certificates_discovered", "certificates_analyzed", "certificates_failed"]);
  if (!oneOf(coverageObject.state, ["COMPLETE", "PARTIAL"])) fail();
  const coverage = { state: coverageObject.state,
    files_discovered: countValue(coverageObject.files_discovered), files_scanned: countValue(coverageObject.files_scanned),
    files_unsupported: countValue(coverageObject.files_unsupported), files_failed: countValue(coverageObject.files_failed),
    certificates_discovered: countValue(coverageObject.certificates_discovered), certificates_analyzed: countValue(coverageObject.certificates_analyzed),
    certificates_failed: countValue(coverageObject.certificates_failed) };
  if (coverage.state !== summary.visibility || coverage.files_scanned > coverage.files_discovered || coverage.certificates_analyzed > coverage.certificates_discovered) fail();
  const optional = Object.fromEntries(["source_name", "source_version", "integration_id", "signature_profile"].filter((key) => object[key] !== undefined).map((key) => [key, object[key]]));
  return { ...summary, evidence_id: object.evidence_id, ...optional, coverage } as NonNullable<AssetDetail["latest_evidence"]>;
}

function strictObject(value: unknown, required: readonly string[], optional: readonly string[] = []): Record<string, unknown> {
  if (typeof value !== "object" || value === null || Array.isArray(value)) fail();
  const object = value as Record<string, unknown>;
  const allowed = new Set([...required, ...optional]);
  if (Object.keys(object).some((key) => !allowed.has(key)) || required.some((key) => !(key in object))) fail();
  return object;
}

function countObject<const T extends readonly string[]>(value: unknown, keys: T): { [K in T[number]]: number } {
  const object = strictObject(value, keys);
  for (const key of keys) if (!count(object[key])) fail();
  return object as { [K in T[number]]: number };
}

function sum(value: Record<string, number>): number { return Object.values(value).reduce((total, item) => total + item, 0); }
function count(value: unknown): value is number { return typeof value === "number" && Number.isSafeInteger(value) && value >= 0; }
function countValue(value: unknown): number { if (!count(value)) fail(); return value; }
function status(value: unknown): value is "RED" | "YELLOW" | "GREEN" | "GRAY" { return typeof value === "string" && statuses.has(value); }
function assetID(value: unknown): value is string { return typeof value === "string" && assetIdentifier.test(value); }
function boundedIdentifier(value: unknown, maximum: number): value is string { return boundedString(value, 1, maximum) && identifier.test(value); }
function boundedString(value: unknown, minimum: number, maximum: number): value is string { return typeof value === "string" && value.length >= minimum && value.length <= maximum && !/[\u0000-\u001f\u007f]/u.test(value); }
function dateTime(value: unknown): value is string { return boundedString(value, 1, 64) && rfc3339.test(value) && Number.isFinite(Date.parse(value)); }
function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T { return typeof value === "string" && allowed.includes(value as T); }
function fail(): never { throw new DashboardAPIError(502, "invalid_response"); }
