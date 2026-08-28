import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { Link } from "react-router";
import type { AssetPage, PortfolioSummary } from "@pqcscan/api-client";
import { sourceLabel, type PostureStatus } from "@pqcscan/frontend-policy";
import { ActionButton, EvidenceAbsentBadge, StatusBadge, Surface } from "@pqcscan/ui";
import { useDashboardRepository } from "../data/DashboardContext";
import { formatTime, numberFormat } from "../data/format";
import styles from "../App.module.css";
import { EmptyState, ErrorState, LoadingState } from "./PageState";

const pageLimit = 5;
const maximumPages = 5;

export function OverviewPage() {
  const repository = useDashboardRepository();
  const summary = useQuery({ queryKey: ["portfolio-summary"], queryFn: ({ signal }) => repository.getPortfolioSummary(signal) });
  const assets = useInfiniteQuery({
    queryKey: ["asset-page", pageLimit],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => repository.listAssets(pageParam === null ? { limit: pageLimit } : { limit: pageLimit, cursor: pageParam }, signal),
    getNextPageParam: (lastPage, pages) => pages.length >= maximumPages ? undefined : lastPage.next_cursor,
  });

  if (summary.isPending || assets.isPending) return <LoadingState />;
  if (summary.isError || assets.isError) return <ErrorState onRetry={() => { void summary.refetch(); void assets.refetch(); }} />;
  const rows = assets.data.pages.flatMap((page) => page.items);
  if (summary.data.total_assets === 0 || rows.length === 0) return <EmptyState />;

  return (
    <>
      <section className={styles.intro} aria-labelledby="overview-title">
        <div><p className={styles.eyebrow}>Organization overview</p><h1 id="overview-title">Cryptographic posture</h1><p>Server-authored PQC, classical and standards decisions stay separate. Unknown and missing evidence remain visible.</p></div>
        <div className={styles.legend} aria-label="Posture status examples"><StatusBadge status="RED" compact /><StatusBadge status="YELLOW" compact /><StatusBadge status="GREEN" compact /><StatusBadge status="GRAY" compact /></div>
      </section>
      <section className={styles.metrics} aria-label="Server-provided portfolio summary">
        <Metric label="Governed assets" value={summary.data.total_assets} detail="Exact server total" tone="neutral" />
        <Metric label="PQC RED" value={summary.data.pqc.red} detail="Action required" tone="red" />
        <Metric label="PQC YELLOW" value={summary.data.pqc.yellow} detail="Transition state" tone="yellow" />
        <Metric label="No evidence" value={summary.data.pqc.no_evidence} detail="Never treated as GREEN" tone="gray" />
      </section>
      <div className={styles.twoColumn}>
        <Distribution summary={summary.data} />
        <Provenance summary={summary.data} />
      </div>
      <AssetTable pages={assets.data.pages} rows={rows} hasNextPage={assets.hasNextPage} isFetchingNextPage={assets.isFetchingNextPage} fetchNextPage={() => { void assets.fetchNextPage(); }} />
    </>
  );
}

function Distribution({ summary }: { readonly summary: PortfolioSummary }) {
  return <Surface label="PQC readiness distribution" className={styles.distributionCard!}><div className={styles.cardHeader}><div><p className={styles.eyebrow}>PQC readiness</p><h2>Server-provided distribution</h2></div><span>All {numberFormat.format(summary.total_assets)} assets</span></div><div className={styles.distribution} role="list" aria-label="PQC status counts"><DistributionRow status="RED" value={summary.pqc.red} total={summary.total_assets} /><DistributionRow status="YELLOW" value={summary.pqc.yellow} total={summary.total_assets} /><DistributionRow status="GREEN" value={summary.pqc.green} total={summary.total_assets} /><DistributionRow status="GRAY" value={summary.pqc.gray} total={summary.total_assets} /><div className={styles.noEvidenceRow} role="listitem"><span>No evidence</span><strong>{numberFormat.format(summary.pqc.no_evidence)}</strong></div></div></Surface>;
}

function Provenance({ summary }: { readonly summary: PortfolioSummary }) {
  return <Surface label="Evidence provenance" className={styles.provenanceCard!}><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Evidence provenance</p><h2>Acquisition remains explicit</h2></div></div><dl className={styles.provenanceList}><div><dt>Native signed scans</dt><dd>{numberFormat.format(summary.source.native)}</dd></div><div><dt>Imported evidence</dt><dd>{numberFormat.format(summary.source.imported)}</dd></div><div><dt>No evidence</dt><dd>{numberFormat.format(summary.source.no_evidence)}</dd></div></dl><p className={styles.callout}><strong>Trust boundary:</strong> Imported evidence remains partial and is never presented as equivalent to a native signed scan.</p></Surface>;
}

function AssetTable({ pages, rows, hasNextPage, isFetchingNextPage, fetchNextPage }: { readonly pages: readonly AssetPage[]; readonly rows: AssetPage["items"]; readonly hasNextPage: boolean; readonly isFetchingNextPage: boolean; readonly fetchNextPage: () => void }) {
  return <Surface label="Governed assets" className={styles.tableCard!}><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Governed assets</p><h2>Latest authorized evidence</h2></div><span>{rows.length} loaded across {pages.length} bounded page{pages.length === 1 ? "" : "s"}</span></div><div className={styles.tableScroller} role="region" aria-label="Scrollable governed asset table" tabIndex={0}><table><caption>Governed cryptographic assets and server-authored posture dimensions</caption><thead><tr><th scope="col">Asset</th><th scope="col">Platform</th><th scope="col">Owner</th><th scope="col">Source</th><th scope="col">PQC</th><th scope="col">Classical</th><th scope="col">Standards</th><th scope="col">Evidence time</th></tr></thead><tbody>{rows.map((item) => <AssetRow key={item.id} item={item} />)}</tbody></table></div>{hasNextPage && <div className={styles.pagination}><ActionButton variant="quiet" onPress={fetchNextPage} isDisabled={isFetchingNextPage}>{isFetchingNextPage ? "Loading next page" : "Load next page"}</ActionButton><span>At most {pageLimit * maximumPages} assets are retained in this view.</span></div>}</Surface>;
}

function AssetRow({ item }: { readonly item: AssetPage["items"][number] }) {
  const evidence = item.latest_evidence;
  return <tr><th scope="row"><Link className={styles.assetLink} to={`/assets/${encodeURIComponent(item.id)}`}><strong>{item.name}</strong></Link><small>{item.type}</small></th><td>{item.platform}</td><td><strong>{item.owner.name}</strong><small>{item.owner.team}</small></td><td>{evidence === undefined ? "No evidence" : sourceLabel(evidence.source_kind)}</td><td>{evidence === undefined ? <EvidenceAbsentBadge /> : <StatusBadge status={evidence.pqc_status} compact />}</td><td>{evidence === undefined ? <EvidenceAbsentBadge /> : <StatusBadge status={evidence.classical_status} compact />}</td><td>{evidence === undefined ? <EvidenceAbsentBadge /> : <StatusBadge status={evidence.standards_status} compact />}</td><td>{formatTime(evidence?.observed_at)}</td></tr>;
}

function Metric({ label, value, detail, tone }: { readonly label: string; readonly value: number; readonly detail: string; readonly tone: "neutral" | "red" | "yellow" | "gray" }) {
  return <Surface className={`${styles.metric} ${styles[tone]}`}><p>{label}</p><strong>{numberFormat.format(value)}</strong><span>{detail}</span></Surface>;
}

function DistributionRow({ status, value, total }: { readonly status: PostureStatus; readonly value: number; readonly total: number }) {
  const percentage = total === 0 ? 0 : Math.round((value / total) * 100);
  return <div className={styles.distributionRow} role="listitem"><StatusBadge status={status} compact /><progress className={styles.bar} data-status={status} value={value} max={total} aria-label={`${status} assets`} /><strong>{numberFormat.format(value)}</strong><span>{percentage}%</span></div>;
}
