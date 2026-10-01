import { DashboardAPIError, type AssetDetail, type AssetHistory, type AssetPage, type AssetQuery, type BrowserSession, type DashboardPageQuery, type DashboardRepository, type EvidenceComparison, type EvidenceComparisonQuery, type EvidenceHistoryEntry, type PortfolioSummary, type RelationshipPage } from "@pqcscan/api-client";

export type FixtureScenario = "ready" | "empty" | "unauthenticated" | "unavailable";

export interface FixtureRepositoryOptions {
  readonly scenario?: FixtureScenario;
}

export const fixtureSession: BrowserSession = {
  authenticated: true,
  organization_id: "northstar-defense-labs",
  subject: "evaluation-admin",
  roles: ["organization-admin"],
  strength: "AAL2",
  expires_at: "2026-08-27T17:30:00Z",
};

export const fixturePortfolioSummary: PortfolioSummary = {
  schema_version: "1.0.0",
  snapshot_at: "2026-08-27T09:30:00Z",
  total_assets: 1284,
  source: { native: 1007, imported: 191, no_evidence: 86 },
  visibility: { complete: 1007, partial: 191, no_evidence: 86 },
  pqc: { red: 217, yellow: 684, green: 124, gray: 173, no_evidence: 86 },
  classical: { red: 91, yellow: 203, green: 731, gray: 173, no_evidence: 86 },
  standards: { red: 146, yellow: 438, green: 441, gray: 173, no_evidence: 86 },
};

const assets: AssetPage["items"] = [
  asset("identity-service", "Identity Service", "repository", "GitHub / Kubernetes", "Jordan Lee", "Identity", "2026-08-27T08:42:00Z", "NATIVE_SIGNED_SCAN", "RED", "GREEN", "YELLOW"),
  asset("payments-api", "Payments API", "repository", "GitHub / AWS", "Alex Morgan", "Payments", "2026-08-27T08:14:00Z", "NATIVE_SIGNED_SCAN", "YELLOW", "YELLOW", "YELLOW"),
  asset("edge-tls", "Public Edge TLS", "tls-endpoint", "External TLS", "Priya Shah", "Platform Security", "2026-08-27T07:58:00Z", "NATIVE_SIGNED_SCAN", "YELLOW", "GREEN", "GREEN"),
  asset("treasury-batch", "Treasury Batch", "repository", "Imported CMDB", "Morgan Chen", "Treasury", "2026-08-26T22:10:00Z", "EXTERNAL_EVIDENCE_IMPORT", "GRAY", "GRAY", "GRAY"),
  noEvidenceAsset("legacy-signing", "Legacy Signing Gateway", "repository", "Windows Server", "Sam Rivera", "Core Infrastructure"),
  asset("customer-portal", "Customer Portal", "repository", "GitHub / Azure", "Taylor Brooks", "Digital Channels", "2026-08-26T21:48:00Z", "NATIVE_SIGNED_SCAN", "GREEN", "GREEN", "GREEN"),
  asset("partner-tls", "Partner Exchange TLS", "tls-endpoint", "External TLS", "Avery Kim", "B2B Platform", "2026-08-26T20:32:00Z", "EXTERNAL_EVIDENCE_IMPORT", "GRAY", "YELLOW", "GRAY"),
] as const;

export const fixtureAssetDetails: Readonly<Record<string, AssetDetail>> = Object.fromEntries(assets.map((item) => [item.id, detail(item)]));

export function createFixtureDashboardRepository(options: FixtureRepositoryOptions = {}): DashboardRepository {
  return new FixtureDashboardRepository(options.scenario ?? "ready");
}

class FixtureDashboardRepository implements DashboardRepository {
  readonly mode = "fixture" as const;
  readonly #scenario: FixtureScenario;

  constructor(scenario: FixtureScenario) {
    this.#scenario = scenario;
  }

  async getSession(signal?: AbortSignal): Promise<BrowserSession> {
    this.#guard(signal);
    if (this.#scenario === "unauthenticated") throw new DashboardAPIError(401, "unauthenticated");
    return structuredClone(fixtureSession);
  }

  async getPortfolioSummary(signal?: AbortSignal): Promise<PortfolioSummary> {
    this.#guard(signal);
    if (this.#scenario === "empty") return emptySummary();
    return structuredClone(fixturePortfolioSummary);
  }

  async listAssets(query: AssetQuery, signal?: AbortSignal): Promise<AssetPage> {
    this.#guard(signal);
    if (this.#scenario === "empty") return { schema_version: "1.1.0", snapshot_at: fixturePortfolioSummary.snapshot_at, items: [] };
    const filtered = assets.filter((item) => matches(item, query));
    const offset = query.cursor === undefined ? 0 : query.cursor === "fixture-page-2" ? 5 : -1;
    if (offset < 0) throw new DashboardAPIError(400, "invalid_cursor");
    const limit = query.limit ?? 5;
    const page = filtered.slice(offset, offset + limit);
    const next = offset + limit < filtered.length ? "fixture-page-2" : undefined;
    const result: AssetPage = { schema_version: "1.1.0", snapshot_at: fixturePortfolioSummary.snapshot_at, items: page };
    return structuredClone(next === undefined ? result : { ...result, next_cursor: next });
  }

  async getAssetDetail(assetID: string, signal?: AbortSignal): Promise<AssetDetail> {
    this.#guard(signal);
    const value = fixtureAssetDetails[assetID];
    if (value === undefined || this.#scenario === "empty") throw new DashboardAPIError(404, "not_found");
    return structuredClone(value);
  }

  async listAssetHistory(assetID: string, query: DashboardPageQuery, signal?: AbortSignal): Promise<AssetHistory> {
    this.#guard(signal);
    if (fixtureAssetDetails[assetID] === undefined || this.#scenario === "empty") throw new DashboardAPIError(404, "not_found");
    const values = historyFor(assetID);
    const offset = pageOffset(query.cursor, "history");
    const limit = query.limit ?? 20;
    const entries = values.slice(offset, offset + limit);
    const nextCursor = offset + limit < values.length ? `history-${offset + limit}` : undefined;
    const base: AssetHistory = { schema_version: "1.1.0", snapshot_at: fixturePortfolioSummary.snapshot_at, asset_id: assetID,
      total: values.length, truncated: nextCursor !== undefined, entries };
    return structuredClone(nextCursor === undefined ? base : { ...base, next_cursor: nextCursor });
  }

  async compareEvidence(assetID: string, query: EvidenceComparisonQuery, signal?: AbortSignal): Promise<EvidenceComparison> {
    this.#guard(signal);
    const entries = historyFor(assetID);
    const baseline = entries.find((item) => item.source_kind === query.baseline_kind && item.evidence_id === query.baseline_id);
    const current = entries.find((item) => item.source_kind === query.current_kind && item.evidence_id === query.current_id);
    if (baseline === undefined || current === undefined) throw new DashboardAPIError(404, "not_found");
    if (Date.parse(baseline.observed_at) > Date.parse(current.observed_at)) throw new DashboardAPIError(400, "invalid_query");
    const equivalent = baseline.source_kind === current.source_kind;
    const base = { schema_version: "1.1.0" as const, asset_id: assetID, baseline, current, acquisition_equivalent: equivalent,
      pqc_changed: baseline.pqc_status !== current.pqc_status, classical_changed: baseline.classical_status !== current.classical_status,
      standards_changed: baseline.standards_status !== current.standards_status };
    return structuredClone(equivalent ? base : { ...base, non_equivalence_reason: "NON_EQUIVALENT_ACQUISITION" as const });
  }

  async listAssetRelationships(assetID: string, query: DashboardPageQuery, signal?: AbortSignal): Promise<RelationshipPage> {
    this.#guard(signal);
    if (fixtureAssetDetails[assetID] === undefined || this.#scenario === "empty") throw new DashboardAPIError(404, "not_found");
    const values = relationshipsFor(assetID);
    const offset = pageOffset(query.cursor, "relationships");
    const limit = query.limit ?? 20;
    const items = values.slice(offset, offset + limit);
    const nextCursor = offset + limit < values.length ? `relationships-${offset + limit}` : undefined;
    const base: RelationshipPage = { schema_version: "1.0.0", snapshot_at: fixturePortfolioSummary.snapshot_at, asset_id: assetID,
      total: values.length, truncated: nextCursor !== undefined, items };
    return structuredClone(nextCursor === undefined ? base : { ...base, next_cursor: nextCursor });
  }

  #guard(signal?: AbortSignal): void {
    if (signal?.aborted === true) throw new DashboardAPIError(0, "request_cancelled");
    if (this.#scenario === "unavailable") throw new DashboardAPIError(503, "dashboard_unavailable");
  }
}

function pageOffset(cursor: string | undefined, resource: "history" | "relationships"): number {
  if (cursor === undefined) return 0;
  const match = new RegExp(`^${resource}-(\\d{1,3})$`, "u").exec(cursor);
  if (match === null) throw new DashboardAPIError(400, "invalid_cursor");
  return Number.parseInt(match[1]!, 10);
}

function historyFor(assetID: string): EvidenceHistoryEntry[] {
  const current = fixtureAssetDetails[assetID]?.latest_evidence;
  if (current === undefined) return [];
  const latest: EvidenceHistoryEntry = { source_kind: current.source_kind, evidence_id: current.evidence_id, observed_at: current.observed_at,
    trust: current.trust, visibility: current.visibility, pqc_status: current.pqc_status, classical_status: current.classical_status, standards_status: current.standards_status, organization_policy: current.organization_policy };
  if (assetID !== "payments-api") return [latest];
  return [latest,
    { source_kind: "NATIVE_SIGNED_SCAN", evidence_id: "fixture-payments-previous", observed_at: "2026-08-20T08:14:00Z", trust: "LEASE_BOUND_HYBRID_SIGNED", visibility: "COMPLETE",
      pqc_status: "RED", classical_status: "YELLOW", standards_status: "YELLOW", organization_policy: { state: "LEGACY_NOT_RECORDED" } },
    { source_kind: "EXTERNAL_EVIDENCE_IMPORT", evidence_id: "fixture-payments-import", observed_at: "2026-08-13T08:14:00Z", trust: "CUSTOMER_ATTESTED", visibility: "PARTIAL",
      pqc_status: "RED", classical_status: "RED", standards_status: "YELLOW", organization_policy: { state: "IMPORT_NOT_APPLICABLE" } }];
}

function relationshipsFor(assetID: string): RelationshipPage["items"] {
  if (assetID === "payments-api") return [
    { id: "payments-calls-identity", version: 2, direction: "OUTBOUND", type_id: "calls", label: "calls", related_asset_id: "identity-service",
      related_asset_name: "Identity Service", related_asset_type: "repository", provenance_kind: "manual", provenance_confidence: "verified", valid_from: "2026-01-01T00:00:00Z" },
    { id: "payments-depends-edge", version: 1, direction: "OUTBOUND", type_id: "depends-on", label: "depends on", related_asset_id: "edge-tls",
      related_asset_name: "Public Edge TLS", related_asset_type: "tls-endpoint", provenance_kind: "import", provenance_confidence: "declared", valid_from: "2026-02-01T00:00:00Z" },
  ];
  if (assetID === "identity-service") return [
    { id: "payments-calls-identity", version: 2, direction: "INBOUND", type_id: "calls", label: "is called by", related_asset_id: "payments-api",
      related_asset_name: "Payments API", related_asset_type: "repository", provenance_kind: "manual", provenance_confidence: "verified", valid_from: "2026-01-01T00:00:00Z" },
  ];
  return [];
}

function asset(id: string, name: string, type: "repository" | "tls-endpoint", platform: string, ownerName: string, ownerTeam: string,
  observedAt: string, source: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT", pqc: "RED" | "YELLOW" | "GREEN" | "GRAY",
  classical: "RED" | "YELLOW" | "GREEN" | "GRAY", standards: "RED" | "YELLOW" | "GREEN" | "GRAY"): AssetPage["items"][number] {
  const imported = source === "EXTERNAL_EVIDENCE_IMPORT";
  return { id, name, type, platform, owner: { name: ownerName, team: ownerTeam }, updated_at: observedAt,
    latest_evidence: { source_kind: source, observed_at: observedAt, trust: imported ? "CUSTOMER_ATTESTED" : "LEASE_BOUND_HYBRID_SIGNED",
      visibility: imported ? "PARTIAL" : "COMPLETE", pqc_status: pqc, classical_status: classical, standards_status: standards } };
}

function noEvidenceAsset(id: string, name: string, type: "repository" | "tls-endpoint", platform: string, ownerName: string, ownerTeam: string): AssetPage["items"][number] {
  return { id, name, type, platform, owner: { name: ownerName, team: ownerTeam }, updated_at: "2026-08-20T12:00:00Z" };
}

function detail(item: AssetPage["items"][number]): AssetDetail {
  const base: AssetDetail = { schema_version: "1.4.0", snapshot_at: fixturePortfolioSummary.snapshot_at, id: item.id, name: item.name,
    type: item.type, platform: item.platform, owner: { name: item.owner.name, email: `${item.id}@example.test`, ...(item.owner.team === undefined ? {} : { team: item.owner.team }),
      authority: "GOVERNED_ASSET_RECORD", directory_status: "NOT_DIRECTORY_VERIFIED" }, updated_at: item.updated_at,
    enterprise_context: { version: 1, provenance_kind: item.id === "treasury-batch" ? "import" : "manual", confidence: item.id === "treasury-batch" ? "verified" : "declared",
      observed_at: item.updated_at, valid_from: "2026-01-01T00:00:00Z", fields: enterpriseFields(item.id) } };
  if (item.latest_evidence === undefined) return base;
  return { ...base, latest_evidence: { ...item.latest_evidence, evidence_id: `fixture-${item.id}`, organization_policy: fixturePolicyAssessment(item.id, item.latest_evidence.source_kind, item.latest_evidence.observed_at), npm_reconciliation: fixtureNPMAssessment(item.id, item.latest_evidence.source_kind), source_name: item.latest_evidence.source_kind === "NATIVE_SIGNED_SCAN" ? "PQCScan" : "Synthetic CMDB",
    source_version: "fixture-1", ...(item.latest_evidence.source_kind === "NATIVE_SIGNED_SCAN" ? { signature_profile: "ML-DSA-65+Ed25519-v1" } : { integration_id: "fixture-import" }),
    coverage: { state: item.latest_evidence.visibility, files_discovered: 120, files_scanned: item.latest_evidence.visibility === "COMPLETE" ? 120 : 84,
      files_unsupported: item.latest_evidence.visibility === "COMPLETE" ? 0 : 36, files_failed: 0, certificates_discovered: 3, certificates_analyzed: 3, certificates_failed: 0 },
    algorithms: algorithmInventory(item.id) } };
}

function fixtureNPMAssessment(assetID: string, source: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT"): NonNullable<AssetDetail["latest_evidence"]>["npm_reconciliation"] {
  if (source === "EXTERNAL_EVIDENCE_IMPORT") return { state: "IMPORT_NOT_APPLICABLE" };
  if (assetID !== "payments-api") return { state: "LEGACY_NOT_RECORDED" };
  return { state: "RECORDED_COMPARISON", comparison: { evidence_basis: "TARGET_CONTROLLED_RECORDS", total: 1, truncated: false,
    counts: { matched: 1, conflict: 0, unknown: 0 }, items: [{ name: "jose", scope: "runtime", requested_version: "6.0.0", root_requested_version: "6.0.0",
      top_level_recorded_version: "6.0.0", additional_recorded_versions: 1, state: "MATCHED_ROOT_RECORD", reason: "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH" }] } };
}

function fixturePolicyAssessment(assetID: string, source: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT", observedAt: string): NonNullable<AssetDetail["latest_evidence"]>["organization_policy"] {
  if (source === "EXTERNAL_EVIDENCE_IMPORT") return { state: "IMPORT_NOT_APPLICABLE" };
  if (assetID !== "payments-api") return { state: "LEGACY_NOT_RECORDED" };
  return { state: "EVALUATED", evaluation: { outcome: "FAIL", profile_id: "payments.rsa-minimum", profile_version: "2026.1",
    profile_digest: `sha3-384:${"a".repeat(96)}`, evaluator_version: "requirement-evaluator-v1", evaluated_at: observedAt,
    coverage_complete: true, counts: { pass: 0, fail: 1, unknown: 0, not_applicable: 0 } } };
}

function enterpriseFields(assetID: string): NonNullable<AssetDetail["enterprise_context"]>["fields"] {
  return [
    { id: "business_criticality", value: assetID === "legacy-signing" ? "critical" : "high" },
    { id: "business_unit", value: assetID === "payments-api" ? "Payments" : "Enterprise Platform" },
    { id: "data_classification", value: assetID === "treasury-batch" ? "restricted" : "confidential" },
    { id: "environment", value: "production" },
    { id: "regions", values: ["us-east-1", "us-west-2"] },
  ];
}

function algorithmInventory(assetID: string): NonNullable<AssetDetail["latest_evidence"]>["algorithms"] {
  const names = assetID.includes("tls") ? ["ECDSA", "TLS"] : assetID === "payments-api" ? ["AES", "RSA", "SHA-256"] : ["RSA", "SHA-256"];
  const items = names.map((name) => ({ algorithm: name, categories: [name.startsWith("AES") ? "symmetric" : name.startsWith("SHA") ? "hash" : name.startsWith("TLS") ? "protocol" : "asymmetric"],
    uses: [name.startsWith("AES") ? "encryption" : name.startsWith("SHA") ? "hashing" : name.startsWith("TLS") ? "transport-protection" : "signing"],
    evidence_bases: ["OBSERVED_FINDING"] as const, detection_count: 1, suppressed_detections: 0,
    pqc: { red: name === "RSA" || name === "ECDSA" ? 1 : 0, yellow: name === "TLS" ? 1 : 0,
      green: name.startsWith("AES") || name.startsWith("SHA") ? 1 : 0, gray: 0 }, parameters: fixtureParameters(name) }));
  return { total: items.length, truncated: false, items };
}

function fixtureParameters(algorithm: string): NonNullable<AssetDetail["latest_evidence"]>["algorithms"]["items"][number]["parameters"] {
  const empty = { truncated: false, key_sizes_bits: [], estimated_security_strengths_bits: [], curves: [], cipher_modes: [], paddings: [], digests: [], protocol_versions: [],
    key_establishment_groups: [], signature_algorithms: [], parameter_sets: [], pbkdf2_iterations: [], authentication_tag_bits: [], operations: [] };
  switch (algorithm) {
    case "RSA": return { ...empty, key_sizes_bits: [2048, 3072], estimated_security_strengths_bits: [112, 128], paddings: ["PSS"], digests: ["SHA-256"], operations: [{ operation: "key-generation", confidence: "HIGH" }, { operation: "signing", confidence: "HIGH" }] };
    case "AES": return { ...empty, key_sizes_bits: [256], cipher_modes: ["GCM"], authentication_tag_bits: [128], operations: [{ operation: "encryption", confidence: "HIGH" }] };
    case "ECDSA": return { ...empty, estimated_security_strengths_bits: [128], curves: ["P-256"], operations: [{ operation: "verification", confidence: "HIGH" }] };
    case "TLS": return { ...empty, protocol_versions: ["TLS 1.3"], key_establishment_groups: ["X25519MLKEM768"], operations: [{ operation: "transport-protection", confidence: "HIGH" }] };
    case "SHA-256": return { ...empty, digests: ["SHA-256"], operations: [{ operation: "hashing", confidence: "MEDIUM" }] };
    default: return empty;
  }
}

function matches(item: AssetPage["items"][number], query: AssetQuery): boolean {
  if (query.type !== undefined && item.type !== query.type) return false;
  if (query.platform !== undefined && item.platform !== query.platform) return false;
  if (query.owner_team !== undefined && item.owner.team !== query.owner_team) return false;
  if (query.source_kind !== undefined && item.latest_evidence?.source_kind !== query.source_kind) return false;
  if (query.pqc_status !== undefined && item.latest_evidence?.pqc_status !== query.pqc_status) return false;
  if (query.classical_status !== undefined && item.latest_evidence?.classical_status !== query.classical_status) return false;
  if (query.standards_status !== undefined && item.latest_evidence?.standards_status !== query.standards_status) return false;
  return true;
}

function emptySummary(): PortfolioSummary {
  const status = { red: 0, yellow: 0, green: 0, gray: 0, no_evidence: 0 } as const;
  return { schema_version: "1.0.0", snapshot_at: fixturePortfolioSummary.snapshot_at, total_assets: 0,
    source: { native: 0, imported: 0, no_evidence: 0 }, visibility: { complete: 0, partial: 0, no_evidence: 0 },
    pqc: status, classical: status, standards: status };
}
