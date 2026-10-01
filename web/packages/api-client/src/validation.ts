import { DashboardAPIError } from "./errors";
import type { components } from "./generated/schema";

type BrowserSession = components["schemas"]["SessionSummary"];
type PortfolioSummary = components["schemas"]["PortfolioSummary"];
type AssetPage = components["schemas"]["dashboard-asset-page.schema"];
type AssetDetail = components["schemas"]["dashboard-asset-detail.schema"];
type AssetHistory = components["schemas"]["dashboard-history-page.schema"];
type EvidenceHistoryEntry = AssetHistory["entries"][number];
type EvidenceComparison = components["schemas"]["dashboard-evidence-comparison.schema"];
type RelationshipPage = components["schemas"]["dashboard-relationship-page.schema"];
type PolicyAssessment = components["schemas"]["dashboard-policy-assessment.schema"];
type NPMReconciliation = components["schemas"]["dashboard-npm-reconciliation.schema"];
type NPMComparisonItem = NonNullable<NPMReconciliation["comparison"]>["items"][number];

const identifier = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,255}$/u;
const assetIdentifier = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const algorithmDisplay = /^[A-Za-z0-9][A-Za-z0-9 ._+:/#()\-]{0,127}$/u;
const rfc3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,9})?(?:Z|[+-]\d{2}:\d{2})$/u;
const policyDigest = /^(?:sha256:[0-9a-f]{64}|sha384:[0-9a-f]{96}|sha3-384:[0-9a-f]{96}|sha3-512:[0-9a-f]{128})$/u;
const policyID = /^[a-z0-9][a-z0-9._:-]{0,127}$/u;
const statuses = new Set(["RED", "YELLOW", "GREEN", "GRAY"]);
const roles = new Set(["organization-admin", "security-analyst", "auditor", "asset-owner", "platform-operator", "executive-viewer"]);
const contextFieldOrder = ["application_id", "business_criticality", "business_unit", "data_classification", "environment", "regions", "service_id"] as const;
const evidenceBases = new Set(["CBOM_DECLARATION", "OBSERVED_FINDING"]);
const cryptoOperations = new Set(["unknown", "key-generation", "signing", "verification", "encryption", "decryption", "legacy-read", "hashing", "non-security-checksum", "message-authentication", "key-derivation", "random-generation", "nonce-generation", "key-establishment", "transport-protection", "certificate-validation", "private-key-storage"]);
const npmName = /^(?:[a-z0-9_~][a-z0-9._~-]*|@[a-z0-9_~][a-z0-9._~-]*\/[a-z0-9_~][a-z0-9._~-]*)$/u;
const npmRequestVersion = /^[A-Za-z0-9*^~<>=|.+\- ]*$/u;
const npmRecordedVersion = /^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$/u;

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
  const object = strictObject(value, ["schema_version", "snapshot_at", "id", "name", "type", "platform", "owner", "updated_at"], ["enterprise_context", "latest_evidence"]);
  if (object.schema_version !== "1.4.0" || !dateTime(object.snapshot_at) || !assetID(object.id) || !boundedString(object.name, 1, 256) ||
    !oneOf(object.type, ["repository", "tls-endpoint"]) || !boundedString(object.platform, 1, 128) || !dateTime(object.updated_at)) fail();
  const ownerObject = strictObject(object.owner, ["name", "email", "authority", "directory_status"], ["team"]);
  if (!boundedString(ownerObject.name, 1, 256) || !boundedString(ownerObject.email, 3, 320) ||
    ownerObject.authority !== "GOVERNED_ASSET_RECORD" || ownerObject.directory_status !== "NOT_DIRECTORY_VERIFIED" ||
    (ownerObject.team !== undefined && !boundedString(ownerObject.team, 1, 256))) fail();
  const ownerAuthority = "GOVERNED_ASSET_RECORD" as const;
  const directoryStatus = "NOT_DIRECTORY_VERIFIED" as const;
  const owner = ownerObject.team === undefined ? { name: ownerObject.name, email: ownerObject.email, authority: ownerAuthority, directory_status: directoryStatus } :
    { name: ownerObject.name, email: ownerObject.email, team: ownerObject.team, authority: ownerAuthority, directory_status: directoryStatus };
  const base: AssetDetail = { schema_version: "1.4.0", snapshot_at: object.snapshot_at, id: object.id, name: object.name,
    type: object.type, platform: object.platform, owner, updated_at: object.updated_at };
  const withContext = object.enterprise_context === undefined ? base : { ...base, enterprise_context: parseEnterpriseContext(object.enterprise_context, object.snapshot_at) };
  if (object.latest_evidence === undefined) return withContext;
  const latest = parseDetailEvidence(object.latest_evidence);
  if (object.type !== "repository" && latest.npm_reconciliation.state === "RECORDED_COMPARISON") fail();
  return { ...withContext, latest_evidence: latest };
}

export function parseAssetHistory(value: unknown): AssetHistory {
  const object = strictObject(value, ["schema_version", "snapshot_at", "asset_id", "total", "truncated", "entries"], ["next_cursor"]);
  if (object.schema_version !== "1.1.0" || !dateTime(object.snapshot_at) || !assetID(object.asset_id) || !count(object.total) ||
    typeof object.truncated !== "boolean" || !Array.isArray(object.entries) || object.entries.length > 100 || object.entries.length > object.total ||
    (object.next_cursor !== undefined && !boundedString(object.next_cursor, 1, 2048)) || (object.next_cursor !== undefined) !== object.truncated) fail();
  const entries = object.entries.map(parseEvidenceHistoryEntry);
  for (let index = 1; index < entries.length; index += 1) {
    const previous = entries[index - 1]!;
    const current = entries[index]!;
    if (compareHistoryEntry(previous, current) >= 0) fail();
  }
  const base: AssetHistory = { schema_version: "1.1.0", snapshot_at: object.snapshot_at, asset_id: object.asset_id,
    total: object.total, truncated: object.truncated, entries };
  return object.next_cursor === undefined ? base : { ...base, next_cursor: object.next_cursor };
}

export function parseEvidenceComparison(value: unknown): EvidenceComparison {
  const object = strictObject(value, ["schema_version", "asset_id", "baseline", "current", "acquisition_equivalent", "pqc_changed", "classical_changed", "standards_changed"], ["non_equivalence_reason"]);
  if (object.schema_version !== "1.1.0" || !assetID(object.asset_id) || typeof object.acquisition_equivalent !== "boolean" ||
    typeof object.pqc_changed !== "boolean" || typeof object.classical_changed !== "boolean" || typeof object.standards_changed !== "boolean") fail();
  const baseline = parseEvidenceHistoryEntry(object.baseline);
  const current = parseEvidenceHistoryEntry(object.current);
  const equivalent = baseline.source_kind === current.source_kind;
  if (Date.parse(baseline.observed_at) > Date.parse(current.observed_at) || object.acquisition_equivalent !== equivalent ||
    (equivalent && object.non_equivalence_reason !== undefined) || (!equivalent && object.non_equivalence_reason !== "NON_EQUIVALENT_ACQUISITION") ||
    object.pqc_changed !== (baseline.pqc_status !== current.pqc_status) ||
    object.classical_changed !== (baseline.classical_status !== current.classical_status) ||
    object.standards_changed !== (baseline.standards_status !== current.standards_status)) fail();
  const base = { schema_version: "1.1.0" as const, asset_id: object.asset_id, baseline, current,
    acquisition_equivalent: object.acquisition_equivalent, pqc_changed: object.pqc_changed,
    classical_changed: object.classical_changed, standards_changed: object.standards_changed };
  return (object.non_equivalence_reason === undefined ? base : { ...base, non_equivalence_reason: "NON_EQUIVALENT_ACQUISITION" as const });
}

export function parseRelationshipPage(value: unknown): RelationshipPage {
  const object = strictObject(value, ["schema_version", "snapshot_at", "asset_id", "total", "truncated", "items"], ["next_cursor"]);
  if (object.schema_version !== "1.0.0" || !dateTime(object.snapshot_at) || !assetID(object.asset_id) || !count(object.total) ||
    typeof object.truncated !== "boolean" || !Array.isArray(object.items) || object.items.length > 100 || object.items.length > object.total ||
    (object.next_cursor !== undefined && !boundedString(object.next_cursor, 1, 2048)) || (object.next_cursor !== undefined) !== object.truncated) fail();
  const items = object.items.map((candidate) => {
    const item = strictObject(candidate, ["id", "version", "direction", "type_id", "label", "related_asset_id", "related_asset_name", "related_asset_type", "provenance_kind", "provenance_confidence", "valid_from"], ["valid_until"]);
    if (!boundedIdentifier(item.id, 128) || !positiveInteger(item.version, Number.MAX_SAFE_INTEGER) || !oneOf(item.direction, ["OUTBOUND", "INBOUND"]) ||
      !boundedIdentifier(item.type_id, 64) || !boundedString(item.label, 1, 128) || !assetID(item.related_asset_id) ||
      item.related_asset_id === object.asset_id || !boundedString(item.related_asset_name, 1, 256) || !oneOf(item.related_asset_type, ["repository", "tls-endpoint"]) ||
      !oneOf(item.provenance_kind, ["manual", "import"]) || !oneOf(item.provenance_confidence, ["declared", "verified"]) || !dateTime(item.valid_from) ||
      Date.parse(item.valid_from as string) > Date.parse(object.snapshot_at as string)) fail();
    if (item.valid_until !== undefined) {
      if (!dateTime(item.valid_until) || Date.parse(item.valid_until as string) <= Date.parse(object.snapshot_at as string)) fail();
    }
    const base = { id: item.id, version: item.version, direction: item.direction, type_id: item.type_id, label: item.label,
      related_asset_id: item.related_asset_id, related_asset_name: item.related_asset_name, related_asset_type: item.related_asset_type,
      provenance_kind: item.provenance_kind, provenance_confidence: item.provenance_confidence, valid_from: item.valid_from };
    return item.valid_until === undefined ? base : { ...base, valid_until: item.valid_until };
  });
  for (let index = 1; index < items.length; index += 1) {
    const previous = items[index - 1]!;
    const current = items[index]!;
    if (previous.type_id > current.type_id || (previous.type_id === current.type_id && previous.id >= current.id)) fail();
  }
  const base: RelationshipPage = { schema_version: "1.0.0", snapshot_at: object.snapshot_at, asset_id: object.asset_id,
    total: object.total, truncated: object.truncated, items: items as RelationshipPage["items"] };
  return object.next_cursor === undefined ? base : { ...base, next_cursor: object.next_cursor };
}

function parseEvidenceHistoryEntry(value: unknown): EvidenceHistoryEntry {
  const object = strictObject(value, ["source_kind", "evidence_id", "observed_at", "trust", "visibility", "pqc_status", "classical_status", "standards_status", "organization_policy"]);
  const summary = parseEvidenceSummary({ source_kind: object.source_kind, observed_at: object.observed_at, trust: object.trust, visibility: object.visibility,
    pqc_status: object.pqc_status, classical_status: object.classical_status, standards_status: object.standards_status });
  if (!boundedIdentifier(object.evidence_id, 128)) fail();
  return { ...summary, evidence_id: object.evidence_id, organization_policy: parsePolicyAssessment(object.organization_policy, summary.source_kind, summary.observed_at) };
}

function compareHistoryEntry(left: EvidenceHistoryEntry, right: EvidenceHistoryEntry): number {
  const leftTime = Date.parse(left.observed_at);
  const rightTime = Date.parse(right.observed_at);
  if (leftTime !== rightTime) return rightTime - leftTime;
  if (left.source_kind !== right.source_kind) return left.source_kind > right.source_kind ? -1 : 1;
  if (left.evidence_id !== right.evidence_id) return left.evidence_id > right.evidence_id ? -1 : 1;
  return 0;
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
    (object.source_kind === "EXTERNAL_EVIDENCE_IMPORT" && object.visibility !== "PARTIAL")) fail();
  return object as NonNullable<AssetPage["items"][number]["latest_evidence"]>;
}

function parseDetailEvidence(value: unknown): NonNullable<AssetDetail["latest_evidence"]> {
  const object = strictObject(value, ["source_kind", "evidence_id", "observed_at", "trust", "visibility", "pqc_status", "classical_status", "standards_status", "organization_policy", "npm_reconciliation", "coverage", "algorithms"],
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
  const organizationPolicy = parsePolicyAssessment(object.organization_policy, summary.source_kind, summary.observed_at);
  const npmReconciliation = parseNPMReconciliation(object.npm_reconciliation, summary.source_kind, summary.visibility);
  if (npmReconciliation.state === "RECORDED_COMPARISON" && organizationPolicy.state !== "EVALUATED") fail();
  return { ...summary, evidence_id: object.evidence_id, ...optional, organization_policy: organizationPolicy,
    npm_reconciliation: npmReconciliation, coverage, algorithms: parseAlgorithmInventory(object.algorithms) } as NonNullable<AssetDetail["latest_evidence"]>;
}

function parseNPMReconciliation(value: unknown, sourceKind: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT", visibility: "COMPLETE" | "PARTIAL"): NPMReconciliation {
  const object = strictObject(value, ["state"], ["comparison"]);
  if (sourceKind === "EXTERNAL_EVIDENCE_IMPORT") {
    if (object.state !== "IMPORT_NOT_APPLICABLE" || object.comparison !== undefined) fail();
    return { state: "IMPORT_NOT_APPLICABLE" };
  }
  if (object.state === "LEGACY_NOT_RECORDED") {
    if (object.comparison !== undefined) fail();
    return { state: "LEGACY_NOT_RECORDED" };
  }
  if (object.state !== "RECORDED_COMPARISON" || object.comparison === undefined) fail();
  const comparison = strictObject(object.comparison, ["evidence_basis", "total", "truncated", "counts", "items"]);
  if (comparison.evidence_basis !== "TARGET_CONTROLLED_RECORDS" || !positiveInteger(comparison.total, 256) || typeof comparison.truncated !== "boolean" ||
    !Array.isArray(comparison.items) || comparison.items.length < 1 || comparison.items.length > 100 ||
    (!comparison.truncated && comparison.items.length !== comparison.total) || (comparison.truncated && (comparison.items.length !== 100 || comparison.total <= 100))) fail();
  const counts = countObject(comparison.counts, ["matched", "conflict", "unknown"]);
  if (Object.values(counts).some((value) => value > 256) || sum(counts) !== comparison.total ||
    ((counts.conflict > 0 || counts.unknown > 0) && visibility !== "PARTIAL")) fail();
  const items = comparison.items.map(parseNPMComparisonItem);
  for (let index = 1; index < items.length; index += 1) if (items[index - 1]!.name >= items[index]!.name) fail();
  const visible = { matched: 0, conflict: 0, unknown: 0 };
  for (const item of items) {
    if (item.state === "MATCHED_ROOT_RECORD") visible.matched += 1;
    if (item.state === "CONFLICT") visible.conflict += 1;
    if (item.state === "UNKNOWN") visible.unknown += 1;
  }
  if (visible.matched > counts.matched || visible.conflict > counts.conflict || visible.unknown > counts.unknown ||
    (!comparison.truncated && (visible.matched !== counts.matched || visible.conflict !== counts.conflict || visible.unknown !== counts.unknown))) fail();
  return { state: "RECORDED_COMPARISON", comparison: { evidence_basis: "TARGET_CONTROLLED_RECORDS", total: comparison.total,
    truncated: comparison.truncated, counts, items } } as NPMReconciliation;
}

function parseNPMComparisonItem(value: unknown): NPMComparisonItem {
  const item = strictObject(value, ["name", "scope", "requested_version", "additional_recorded_versions", "state", "reason"], ["root_requested_version", "top_level_recorded_version"]);
  if (!boundedString(item.name, 1, 214) || !npmName.test(item.name) || !oneOf(item.scope, ["runtime", "development", "optional"]) ||
    !safeNPMVersion(item.requested_version) || (item.root_requested_version !== undefined && !safeNPMVersion(item.root_requested_version)) ||
    (item.top_level_recorded_version !== undefined && !exactNPMVersion(item.top_level_recorded_version)) ||
    !count(item.additional_recorded_versions) || item.additional_recorded_versions > 10000 || !oneOf(item.state, ["MATCHED_ROOT_RECORD", "CONFLICT", "UNKNOWN"])) fail();
  const exact = exactNPMVersion(item.requested_version);
  const root = item.root_requested_version ?? "";
  if (item.state === "MATCHED_ROOT_RECORD") {
    if (item.reason !== "EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH" || !exact || root !== item.requested_version || item.top_level_recorded_version !== item.requested_version) fail();
  } else if (item.state === "CONFLICT") {
    if (item.reason === "ROOT_IDENTITY_MISMATCH") {
      if (root !== "" || item.top_level_recorded_version !== undefined) fail();
    } else if (item.reason === "ROOT_SCOPE_MISMATCH") {
      if (root !== item.requested_version || item.top_level_recorded_version !== undefined) fail();
    } else if (item.reason === "ROOT_REQUEST_MISMATCH") {
      if (root === "" || root === item.requested_version || item.top_level_recorded_version !== undefined) fail();
    } else if (item.reason === "TOP_LEVEL_VERSION_MISMATCH") {
      if (!exact || root !== item.requested_version || item.top_level_recorded_version === undefined || item.top_level_recorded_version === item.requested_version) fail();
    } else fail();
  } else if (oneOf(item.reason, ["ROOT_RECORD_MISSING", "ROOT_IDENTITY_MISSING", "ROOT_REQUEST_MISSING", "WORKSPACE_LAYOUT_UNSUPPORTED"])) {
    if (root !== "" || item.top_level_recorded_version !== undefined) fail();
  } else if (item.reason === "REQUEST_RANGE_NOT_EVALUATED") {
    if (exact || root !== item.requested_version) fail();
  } else if (item.reason === "TOP_LEVEL_SLOT_MISSING") {
    if (!exact || root !== item.requested_version || item.top_level_recorded_version !== undefined) fail();
  } else fail();
  return item as NPMComparisonItem;
}

function safeNPMVersion(value: unknown): boolean {
  return typeof value === "string" && value.length <= 128 && npmRequestVersion.test(value) && !value.toUpperCase().includes("PRIVATE KEY");
}

function exactNPMVersion(value: unknown): boolean {
  if (typeof value !== "string" || value.length > 128 || !npmRecordedVersion.test(value)) return false;
  const preRelease = value.split("+", 1)[0]!.split("-", 2)[1];
  return preRelease === undefined || preRelease.split(".").every((part) => !/^\d+$/u.test(part) || part.length === 1 || !part.startsWith("0"));
}

function parsePolicyAssessment(value: unknown, sourceKind: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT", observedAt: string): PolicyAssessment {
  const object = strictObject(value, ["state"], ["evaluation"]);
  if (sourceKind === "EXTERNAL_EVIDENCE_IMPORT") {
    if (object.state !== "IMPORT_NOT_APPLICABLE" || object.evaluation !== undefined) fail();
    return { state: "IMPORT_NOT_APPLICABLE" };
  }
  if (object.state === "LEGACY_NOT_RECORDED") {
    if (object.evaluation !== undefined) fail();
    return { state: "LEGACY_NOT_RECORDED" };
  }
  if (object.state !== "EVALUATED" || object.evaluation === undefined) fail();
  const assessment = strictObject(object.evaluation, ["outcome", "profile_id", "profile_version", "profile_digest", "evaluator_version", "evaluated_at", "coverage_complete", "counts"]);
  if (!oneOf(assessment.outcome, ["PASS", "FAIL", "UNKNOWN", "NOT_APPLICABLE"]) || typeof assessment.profile_id !== "string" || !policyID.test(assessment.profile_id) ||
    !boundedString(assessment.profile_version, 1, 64) || typeof assessment.profile_digest !== "string" || !policyDigest.test(assessment.profile_digest) ||
    assessment.evaluator_version !== "requirement-evaluator-v1" || !dateTime(assessment.evaluated_at) || Date.parse(assessment.evaluated_at) > Date.parse(observedAt) ||
    typeof assessment.coverage_complete !== "boolean") fail();
  const counts = countObject(assessment.counts, ["pass", "fail", "unknown", "not_applicable"]);
  const total = counts.pass + counts.fail + counts.unknown + counts.not_applicable;
  if (total < 1 || total > 25000 || Object.values(counts).some((countValue) => countValue > 25000)) fail();
  const expected = counts.fail > 0 ? "FAIL" : counts.unknown > 0 || !assessment.coverage_complete ? "UNKNOWN" : counts.pass > 0 ? "PASS" : "NOT_APPLICABLE";
  if (assessment.outcome !== expected) fail();
  return { state: "EVALUATED", evaluation: { outcome: assessment.outcome, profile_id: assessment.profile_id, profile_version: assessment.profile_version,
    profile_digest: assessment.profile_digest, evaluator_version: "requirement-evaluator-v1", evaluated_at: assessment.evaluated_at,
    coverage_complete: assessment.coverage_complete, counts } } as PolicyAssessment;
}

function parseEnterpriseContext(value: unknown, snapshotAt: string): NonNullable<AssetDetail["enterprise_context"]> {
  const object = strictObject(value, ["version", "provenance_kind", "confidence", "observed_at", "valid_from", "fields"], ["valid_until"]);
  if (!positiveInteger(object.version, 2147483647) || !oneOf(object.provenance_kind, ["manual", "import"]) ||
    !oneOf(object.confidence, ["declared", "verified"]) || !dateTime(object.observed_at) || !dateTime(object.valid_from) ||
    (object.valid_until !== undefined && (!dateTime(object.valid_until) || Date.parse(object.valid_until) <= Date.parse(object.valid_from))) ||
    Date.parse(object.observed_at) > Date.parse(snapshotAt) + 5000 || !Array.isArray(object.fields) || object.fields.length < 1 || object.fields.length > 7) fail();
  let previousFieldIndex = -1;
  const fields = object.fields.map((candidate) => {
    const field = strictObject(candidate, ["id"], ["value", "values"]);
    if (!contextFieldOrder.includes(field.id as typeof contextFieldOrder[number])) fail();
    const fieldIndex = contextFieldOrder.indexOf(field.id as typeof contextFieldOrder[number]);
    if (fieldIndex <= previousFieldIndex) fail();
    previousFieldIndex = fieldIndex;
    const list = field.values;
    if (field.id === "regions") {
      if (field.value !== undefined || !stringArray(list, 1, 16, 256)) fail();
      return { id: field.id, values: list };
    }
    if (list !== undefined || !boundedString(field.value, 1, 256)) fail();
    return { id: field.id, value: field.value };
  });
  const base = { version: object.version, provenance_kind: object.provenance_kind, confidence: object.confidence, observed_at: object.observed_at,
    valid_from: object.valid_from, fields };
  return (object.valid_until === undefined ? base : { ...base, valid_until: object.valid_until }) as NonNullable<AssetDetail["enterprise_context"]>;
}

function parseAlgorithmInventory(value: unknown): NonNullable<AssetDetail["latest_evidence"]>["algorithms"] {
  const object = strictObject(value, ["total", "truncated", "items"]);
  if (!count(object.total) || object.total > 10000 || typeof object.truncated !== "boolean" || !Array.isArray(object.items) || object.items.length > 100 ||
    (!object.truncated && object.total !== object.items.length) || (object.truncated && (object.items.length !== 100 || object.total <= object.items.length))) fail();
  const rawItems = object.items as unknown[];
  const items = rawItems.map((candidate, index) => {
    const item = strictObject(candidate, ["algorithm", "categories", "uses", "evidence_bases", "detection_count", "suppressed_detections", "pqc", "parameters"]);
    if (!boundedString(item.algorithm, 1, 128) || !algorithmDisplay.test(item.algorithm) || !stringArray(item.categories, 0, 16, 128) || !stringArray(item.uses, 0, 32, 128) ||
      !Array.isArray(item.evidence_bases) || item.evidence_bases.length < 1 || item.evidence_bases.length > 2 || !sortedUnique(item.evidence_bases) ||
      item.evidence_bases.some((basis) => typeof basis !== "string" || !evidenceBases.has(basis)) || !count(item.detection_count) || item.detection_count > 10000 ||
      !count(item.suppressed_detections) || item.suppressed_detections > item.detection_count) fail();
    if (index > 0) {
      const previous = rawItems[index - 1] as Record<string, unknown>;
      if (typeof previous.algorithm !== "string" || compareAlgorithm(previous.algorithm, item.algorithm) >= 0) fail();
    }
    const pqc = countObject(item.pqc, ["red", "yellow", "green", "gray"]);
    if (Object.values(pqc).some((entry) => entry > 10000) || sum(pqc) !== item.detection_count - item.suppressed_detections) fail();
    return { algorithm: item.algorithm, categories: item.categories, uses: item.uses, evidence_bases: item.evidence_bases,
      detection_count: item.detection_count, suppressed_detections: item.suppressed_detections, pqc, parameters: parseAlgorithmParameters(item.parameters) };
  });
  return { total: object.total, truncated: object.truncated, items } as NonNullable<AssetDetail["latest_evidence"]>["algorithms"];
}

function parseAlgorithmParameters(value: unknown): NonNullable<AssetDetail["latest_evidence"]>["algorithms"]["items"][number]["parameters"] {
  const object = strictObject(value, ["truncated", "key_sizes_bits", "estimated_security_strengths_bits", "curves", "cipher_modes", "paddings", "digests", "protocol_versions",
    "key_establishment_groups", "signature_algorithms", "parameter_sets", "pbkdf2_iterations", "authentication_tag_bits", "operations"]);
  if (typeof object.truncated !== "boolean") fail();
  const keySizes = boundedIntegerArray(object.key_sizes_bits, 65536);
  const strengths = boundedIntegerArray(object.estimated_security_strengths_bits, 1024);
  const iterations = boundedIntegerArray(object.pbkdf2_iterations, 1000000000);
  const tagBits = boundedIntegerArray(object.authentication_tag_bits, 1024);
  const curves = sortedParameterTokens(object.curves);
  const modes = sortedEnumArray(object.cipher_modes, ["CBC", "ECB", "GCM"]);
  const paddings = sortedEnumArray(object.paddings, ["OAEP", "PKCS1v1.5", "PSS"]);
  const digests = sortedParameterTokens(object.digests);
  const protocols = sortedParameterTokens(object.protocol_versions);
  const groups = sortedParameterTokens(object.key_establishment_groups);
  const signatures = sortedParameterTokens(object.signature_algorithms);
  const sets = sortedParameterTokens(object.parameter_sets);
  if (!Array.isArray(object.operations) || object.operations.length > 64) fail();
  let previousOperation = "";
  const operations = object.operations.map((candidate) => {
    const operation = strictObject(candidate, ["operation", "confidence"]);
    if (typeof operation.operation !== "string" || !cryptoOperations.has(operation.operation) || !oneOf(operation.confidence, ["LOW", "MEDIUM", "HIGH"])) fail();
    const key = `${operation.operation}\u0000${operation.confidence}`;
    if (previousOperation !== "" && previousOperation >= key) fail();
    previousOperation = key;
    return { operation: operation.operation, confidence: operation.confidence };
  });
  return { truncated: object.truncated, key_sizes_bits: keySizes, estimated_security_strengths_bits: strengths, curves, cipher_modes: modes, paddings,
    digests, protocol_versions: protocols, key_establishment_groups: groups, signature_algorithms: signatures, parameter_sets: sets,
    pbkdf2_iterations: iterations, authentication_tag_bits: tagBits, operations } as NonNullable<AssetDetail["latest_evidence"]>["algorithms"]["items"][number]["parameters"];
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
function positiveInteger(value: unknown, maximum: number): value is number { return count(value) && value >= 1 && value <= maximum; }
function countValue(value: unknown): number { if (!count(value)) fail(); return value; }
function status(value: unknown): value is "RED" | "YELLOW" | "GREEN" | "GRAY" { return typeof value === "string" && statuses.has(value); }
function assetID(value: unknown): value is string { return typeof value === "string" && assetIdentifier.test(value); }
function boundedIdentifier(value: unknown, maximum: number): value is string { return boundedString(value, 1, maximum) && identifier.test(value); }
function boundedString(value: unknown, minimum: number, maximum: number): value is string { return typeof value === "string" && value.length >= minimum && value.length <= maximum && !/[\u0000-\u001f\u007f]/u.test(value); }
function dateTime(value: unknown): value is string { return boundedString(value, 1, 64) && rfc3339.test(value) && Number.isFinite(Date.parse(value)); }
function oneOf<T extends string>(value: unknown, allowed: readonly T[]): value is T { return typeof value === "string" && allowed.includes(value as T); }
function stringArray(value: unknown, minimum: number, maximum: number, stringMaximum: number): value is string[] {
  return Array.isArray(value) && value.length >= minimum && value.length <= maximum && value.every((entry) => boundedString(entry, 1, stringMaximum)) && new Set(value).size === value.length;
}
function boundedIntegerArray(value: unknown, maximum: number): number[] {
  if (!Array.isArray(value) || value.length > 64 || value.some((entry, index) => !positiveInteger(entry, maximum) || (index > 0 && (value[index - 1] as number) >= entry))) fail();
  return value as number[];
}
function sortedParameterTokens(value: unknown): string[] {
  if (!stringArray(value, 0, 64, 128) || !sortedUnique(value) || value.some((entry) => !algorithmDisplay.test(entry))) fail();
  return value;
}
function sortedEnumArray<T extends string>(value: unknown, allowed: readonly T[]): T[] {
  if (!Array.isArray(value) || value.length > 64 || !sortedUnique(value) || value.some((entry) => !oneOf(entry, allowed))) fail();
  return value as T[];
}
function sortedUnique(value: readonly unknown[]): boolean { return value.every((entry, index) => typeof entry === "string" && (index === 0 || (value[index - 1] as string) < entry)); }
function compareAlgorithm(left: string, right: string): number {
  const normalizedLeft = left.toLowerCase();
  const normalizedRight = right.toLowerCase();
  if (normalizedLeft < normalizedRight) return -1;
  if (normalizedLeft > normalizedRight) return 1;
  return left < right ? -1 : left > right ? 1 : 0;
}
function fail(): never { throw new DashboardAPIError(502, "invalid_response"); }
