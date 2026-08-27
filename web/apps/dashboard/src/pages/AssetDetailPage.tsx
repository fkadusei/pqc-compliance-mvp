import { useQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { sourceLabel } from "@pqcscan/frontend-policy";
import { EvidenceAbsentBadge, StatusBadge, Surface } from "@pqcscan/ui";
import { useDashboardRepository } from "../data/DashboardContext";
import { formatTime, numberFormat } from "../data/format";
import styles from "../App.module.css";
import { ErrorState, LoadingState, NotFoundState } from "./PageState";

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
  return <>
    <div className={styles.breadcrumb}><Link to="/">Overview</Link><span aria-hidden="true">/</span><span>{asset.name}</span></div>
    <section className={styles.intro} aria-labelledby="asset-title"><div><p className={styles.eyebrow}>Governed asset</p><h1 id="asset-title">{asset.name}</h1><p>{asset.type} · {asset.platform} · Updated {formatTime(asset.updated_at)}</p></div>{evidence === undefined ? <EvidenceAbsentBadge /> : <StatusBadge status={evidence.pqc_status} />}</section>
    <div className={styles.detailGrid}>
      <Surface className={styles.detailCard!} label="Asset ownership"><p className={styles.eyebrow}>Ownership</p><h2>{asset.owner.name}</h2><dl className={styles.detailList}><div><dt>Email</dt><dd>{asset.owner.email}</dd></div><div><dt>Team</dt><dd>{asset.owner.team ?? "Not provided"}</dd></div><div><dt>Platform</dt><dd>{asset.platform}</dd></div></dl></Surface>
      <Surface className={styles.detailCard!} label="Latest evidence posture"><p className={styles.eyebrow}>Latest evidence</p>{evidence === undefined ? <NoEvidenceDetail /> : <><div className={styles.statusGrid}><div><span>PQC</span><StatusBadge status={evidence.pqc_status} /></div><div><span>Classical</span><StatusBadge status={evidence.classical_status} /></div><div><span>Standards</span><StatusBadge status={evidence.standards_status} /></div></div><dl className={styles.detailList}><div><dt>Source</dt><dd>{sourceLabel(evidence.source_kind)}</dd></div><div><dt>Visibility</dt><dd>{evidence.visibility}</dd></div><div><dt>Trust</dt><dd>{evidence.trust}</dd></div><div><dt>Observed</dt><dd>{formatTime(evidence.observed_at)}</dd></div></dl>{evidence.source_kind === "EXTERNAL_EVIDENCE_IMPORT" && <p className={styles.callout}><strong>Partial evidence:</strong> This imported record is not equivalent to a native signed scan.</p>}</>}</Surface>
    </div>
    {evidence !== undefined && <Surface className={styles.coverageCard!} label="Evidence coverage"><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Coverage</p><h2>{evidence.coverage.state === "COMPLETE" ? "Complete acquisition" : "Partial acquisition"}</h2></div><span>{numberFormat.format(evidence.coverage.files_scanned)} of {numberFormat.format(evidence.coverage.files_discovered)} files analyzed</span></div><progress className={styles.coverageProgress} value={evidence.coverage.files_scanned} max={Math.max(evidence.coverage.files_discovered, 1)} aria-label="Files analyzed" /><dl className={styles.coverageList}><div><dt>Unsupported</dt><dd>{numberFormat.format(evidence.coverage.files_unsupported)}</dd></div><div><dt>Failed</dt><dd>{numberFormat.format(evidence.coverage.files_failed)}</dd></div><div><dt>Certificates analyzed</dt><dd>{numberFormat.format(evidence.coverage.certificates_analyzed)}</dd></div><div><dt>Certificate failures</dt><dd>{numberFormat.format(evidence.coverage.certificates_failed)}</dd></div></dl></Surface>}
  </>;
}

function NoEvidenceDetail() {
  return <div className={styles.noEvidenceDetail}><EvidenceAbsentBadge /><p>No current evidence is available. PQCScan does not manufacture PQC, classical or standards status for this asset.</p></div>;
}
