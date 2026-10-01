import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import type { AssetDetail } from "@pqcscan/api-client";
import { sourceLabel } from "@pqcscan/frontend-policy";
import { EvidenceAbsentBadge, StatusBadge, Surface } from "@pqcscan/ui";
import { useDashboardRepository } from "../data/DashboardContext";
import { formatTime, numberFormat } from "../data/format";
import styles from "../App.module.css";
import { ErrorState, LoadingState, NotFoundState } from "./PageState";
import { AssetNavigation } from "./AssetNavigation";
import { PolicyAssessmentBadge } from "./PolicyAssessmentView";
import { NPMComparisonView } from "./NPMComparisonView";

const assetIDPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;

export function AssetDetailPage() {
  const repository = useDashboardRepository();
  const params = useParams<{ assetId: string }>();
  const assetID = params.assetId ?? "";
  const valid = assetIDPattern.test(assetID);
  const detail = useQuery({ queryKey: ["asset-detail", assetID], queryFn: ({ signal }) => repository.getAssetDetail(assetID, signal), enabled: valid });
  if (!valid) return <NotFoundState />;
  if (detail.isPending) return <LoadingState label="Loading asset detail" />;
  if (detail.isError) {
    const status = typeof detail.error === "object" && detail.error !== null && "status" in detail.error ? detail.error.status : 0;
    if (status === 404) return <NotFoundState />;
    return <ErrorState onRetry={() => { void detail.refetch(); }} />;
  }
  const asset = detail.data;
  const evidence = asset.latest_evidence;
  const context = asset.enterprise_context;
  return <>
    <div className={styles.breadcrumb}><Link to="/">Overview</Link><span aria-hidden="true">/</span><span>{asset.name}</span></div>
    <section className={styles.intro} aria-labelledby="asset-title"><div><p className={styles.eyebrow}>Governed asset</p><h1 id="asset-title">{asset.name}</h1><p>{asset.type} · {asset.platform} · Updated {formatTime(asset.updated_at)}</p></div>{evidence === undefined ? <EvidenceAbsentBadge /> : <StatusBadge status={evidence.pqc_status} />}</section>
    <AssetNavigation assetID={asset.id} />
    <div className={styles.detailGrid}>
      <Surface className={styles.detailCard!} label="Asset ownership"><p className={styles.eyebrow}>Ownership</p><h2>{asset.owner.name}</h2><dl className={styles.detailList}><div><dt>Email</dt><dd>{asset.owner.email}</dd></div><div><dt>Team</dt><dd>{asset.owner.team ?? "Not provided"}</dd></div><div><dt>Platform</dt><dd>{asset.platform}</dd></div><div><dt>Authority</dt><dd>Governed asset record</dd></div><div><dt>Directory</dt><dd>Not directory verified</dd></div></dl></Surface>
      <Surface className={styles.detailCard!} label="Latest evidence posture"><p className={styles.eyebrow}>Latest evidence</p>{evidence === undefined ? <NoEvidenceDetail /> : <><div className={styles.statusGrid}><div><span>PQC</span><StatusBadge status={evidence.pqc_status} compact /></div><div><span>Classical</span><StatusBadge status={evidence.classical_status} compact /></div><div><span>Standards</span><StatusBadge status={evidence.standards_status} compact /></div></div><dl className={styles.detailList}><div><dt>Source</dt><dd>{sourceLabel(evidence.source_kind)}</dd></div><div><dt>Visibility</dt><dd>{enumLabel(evidence.visibility)}</dd></div><div><dt>Trust</dt><dd>{enumLabel(evidence.trust)}</dd></div><div><dt>Observed</dt><dd>{formatTime(evidence.observed_at)}</dd></div></dl>{evidence.source_kind === "EXTERNAL_EVIDENCE_IMPORT" && <p className={styles.callout}><strong>Partial evidence:</strong> This imported record is not equivalent to a native signed scan.</p>}</>}</Surface>
      {evidence !== undefined && <Surface className={styles.detailCard!} label="Organization policy decision"><p className={styles.eyebrow}>Organization policy</p><h2><PolicyAssessmentBadge value={evidence.organization_policy} /></h2>{evidence.organization_policy.evaluation === undefined ? <p className={styles.mutedCopy}>No policy result is available for this evidence class. This is not a PASS or a readiness claim.</p> : <><dl className={styles.detailList}><div><dt>Evaluated policy</dt><dd>{evidence.organization_policy.evaluation.profile_id}@{evidence.organization_policy.evaluation.profile_version}</dd></div><div><dt>Checks</dt><dd>{numberFormat.format(evidence.organization_policy.evaluation.counts.fail)} failed · {numberFormat.format(evidence.organization_policy.evaluation.counts.unknown)} unknown · {numberFormat.format(evidence.organization_policy.evaluation.counts.pass)} passed</dd></div><div><dt>Evaluated</dt><dd>{formatTime(evidence.organization_policy.evaluation.evaluated_at)}</dd></div></dl><p className={styles.contextNote}>This scoped requirement outcome is separate from PQC, classical and standards posture. Full policy text is not included in this view.</p></>}</Surface>}
      <Surface className={styles.detailCard!} label="Enterprise context"><p className={styles.eyebrow}>Enterprise context</p><h2>{context === undefined ? "No reviewed context" : `Version ${numberFormat.format(context.version)}`}</h2>{context === undefined ? <p className={styles.mutedCopy}>No reviewed enterprise fields are currently valid for this asset.</p> : <><dl className={styles.detailList}>{context.fields.map((field) => <div key={field.id}><dt>{contextLabel(field.id)}</dt><dd>{"values" in field && field.values !== undefined ? field.values.join(", ") : field.value}</dd></div>)}</dl><p className={styles.contextNote}>{context.provenance_kind === "import" ? "Imported" : "Manually governed"} · {context.confidence} · observed {formatTime(context.observed_at)}</p></>}</Surface>
    </div>
    {evidence !== undefined && <Surface className={styles.algorithmCard!} label="Cryptographic algorithm inventory"><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Cryptographic inventory</p><h2>Algorithms and parameters reported for this asset</h2></div><span>{numberFormat.format(evidence.algorithms.total)} unique algorithms</span></div>{evidence.algorithms.items.length === 0 ? <p className={styles.mutedCopy}>This evidence contains no normalized algorithm observations or CBOM declarations.</p> : <div className={styles.tableScroller} role="region" aria-label="Scrollable cryptographic algorithm table" tabIndex={0}><table className={styles.algorithmTable}><caption>Cryptographic algorithms and typed parameters from the latest authorized evidence</caption><thead><tr><th>Algorithm</th><th>Typed parameters</th><th>Observed use</th><th>Evidence basis</th><th>Detections</th><th>PQC finding counts</th></tr></thead><tbody>{evidence.algorithms.items.map((item) => <tr key={item.algorithm}><th scope="row"><strong>{item.algorithm}</strong><small>{item.categories.length === 0 ? "Category not reported" : item.categories.join(", ")}</small></th><td><span className={styles.parameterList}>{parameterLines(item.parameters).map((line) => <span className={styles.parameterLine} key={line}>{line}</span>)}</span></td><td>{item.uses.length === 0 ? "Use not established" : item.uses.join(", ")}</td><td>{item.evidence_bases.map(evidenceBasisLabel).join("; ")}</td><td>{numberFormat.format(item.detection_count)}<small>{numberFormat.format(item.suppressed_detections)} suppressed</small></td><td><PostureCounts value={item.pqc} /></td></tr>)}</tbody></table></div>}{evidence.algorithms.truncated && <p className={styles.callout}>The bounded detail view shows the first 100 algorithms. Use the governed CBOM view for complete pagination.</p>}</Surface>}
    {evidence !== undefined && asset.type === "repository" && <NPMComparisonView value={evidence.npm_reconciliation} />}
    {evidence !== undefined && <Surface className={styles.coverageCard!} label="Evidence coverage"><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Coverage</p><h2>{evidence.coverage.state === "COMPLETE" ? "Complete acquisition" : "Partial acquisition"}</h2></div><span>{numberFormat.format(evidence.coverage.files_scanned)} of {numberFormat.format(evidence.coverage.files_discovered)} files analyzed</span></div><progress className={styles.coverageProgress} value={evidence.coverage.files_scanned} max={Math.max(evidence.coverage.files_discovered, 1)} aria-label="Files analyzed" /><dl className={styles.coverageList}><div><dt>Unsupported</dt><dd>{numberFormat.format(evidence.coverage.files_unsupported)}</dd></div><div><dt>Failed</dt><dd>{numberFormat.format(evidence.coverage.files_failed)}</dd></div><div><dt>Certificates analyzed</dt><dd>{numberFormat.format(evidence.coverage.certificates_analyzed)}</dd></div><div><dt>Certificate failures</dt><dd>{numberFormat.format(evidence.coverage.certificates_failed)}</dd></div></dl></Surface>}
  </>;
}

function contextLabel(id: NonNullable<AssetDetail["enterprise_context"]>["fields"][number]["id"]): string {
  return ({ application_id: "Application ID", business_criticality: "Business criticality", business_unit: "Business unit", data_classification: "Data classification",
    environment: "Environment", regions: "Regions", service_id: "Service ID" } as Record<string, string>)[id] ?? "Context";
}

function evidenceBasisLabel(value: "CBOM_DECLARATION" | "OBSERVED_FINDING"): string {
  return value === "OBSERVED_FINDING" ? "Observed finding" : "CBOM declaration (use not proven)";
}

function enumLabel(value: string): string {
  return value.replaceAll("_", " ");
}

function PostureCounts({ value }: { readonly value: { readonly red: number; readonly yellow: number; readonly green: number; readonly gray: number } }) {
  return <span className={styles.postureCounts} role="group" aria-label={`RED ${value.red}, YELLOW ${value.yellow}, GREEN ${value.green}, GRAY ${value.gray}`}>
    {(["RED", "YELLOW", "GREEN", "GRAY"] as const).map((status) => <span className={styles.postureCount} data-status={status} key={status} aria-hidden="true">{status} {numberFormat.format(value[status.toLowerCase() as "red" | "yellow" | "green" | "gray"])}</span>)}
  </span>;
}

function parameterLines(value: NonNullable<AssetDetail["latest_evidence"]>["algorithms"]["items"][number]["parameters"]): string[] {
  const lines: string[] = [];
  if (value.key_sizes_bits.length > 0) lines.push(`Key size: ${value.key_sizes_bits.map((item) => `${numberFormat.format(item)} bits`).join(", ")}`);
  if (value.estimated_security_strengths_bits.length > 0) lines.push(`Estimated strength: ${value.estimated_security_strengths_bits.map((item) => `${numberFormat.format(item)} bits`).join(", ")}`);
  if (value.curves.length > 0) lines.push(`Curve: ${value.curves.join(", ")}`);
  if (value.cipher_modes.length > 0) lines.push(`Mode: ${value.cipher_modes.join(", ")}`);
  if (value.paddings.length > 0) lines.push(`Padding: ${value.paddings.join(", ")}`);
  if (value.digests.length > 0) lines.push(`Digest: ${value.digests.join(", ")}`);
  if (value.protocol_versions.length > 0) lines.push(`Protocol: ${value.protocol_versions.join(", ")}`);
  if (value.key_establishment_groups.length > 0) lines.push(`Group: ${value.key_establishment_groups.join(", ")}`);
  if (value.signature_algorithms.length > 0) lines.push(`Signature: ${value.signature_algorithms.join(", ")}`);
  if (value.parameter_sets.length > 0) lines.push(`Parameter set: ${value.parameter_sets.join(", ")}`);
  if (value.pbkdf2_iterations.length > 0) lines.push(`PBKDF2 iterations: ${value.pbkdf2_iterations.map((item) => numberFormat.format(item)).join(", ")}`);
  if (value.authentication_tag_bits.length > 0) lines.push(`Authentication tag: ${value.authentication_tag_bits.map((item) => `${numberFormat.format(item)} bits`).join(", ")}`);
  if (value.operations.length > 0) lines.push(`Operations: ${value.operations.map((item) => `${item.operation} (${item.confidence})`).join(", ")}`);
  if (value.truncated) lines.push("Additional parameter values were truncated");
  return lines.length === 0 ? ["Parameters not established"] : lines;
}

function NoEvidenceDetail() {
  return <div className={styles.noEvidenceDetail}><EvidenceAbsentBadge /><p>No current evidence is available. PQCScan does not manufacture PQC, classical or standards status for this asset.</p></div>;
}
