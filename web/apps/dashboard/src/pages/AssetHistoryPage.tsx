import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { useState } from "react";
import { Link, useParams } from "react-router";
import type { EvidenceComparison, EvidenceHistoryEntry } from "@pqcscan/api-client";
import { sourceLabel } from "@pqcscan/frontend-policy";
import { ActionButton, StatusBadge, Surface } from "@pqcscan/ui";
import { useDashboardRepository } from "../data/DashboardContext";
import { formatTime, numberFormat } from "../data/format";
import styles from "../App.module.css";
import { AssetNavigation } from "./AssetNavigation";
import { ErrorState, LoadingState, NotFoundState } from "./PageState";
import { PolicyAssessmentBadge } from "./PolicyAssessmentView";

const assetIDPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const pageLimit = 20;
const maximumPages = 5;

export function AssetHistoryPage() {
  const repository = useDashboardRepository();
  const assetID = useParams<{ assetId: string }>().assetId ?? "";
  const valid = assetIDPattern.test(assetID);
  const history = useInfiniteQuery({
    queryKey: ["asset-history", assetID, pageLimit],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => repository.listAssetHistory(assetID, pageParam === null ? { limit: pageLimit } : { limit: pageLimit, cursor: pageParam }, signal),
    getNextPageParam: (lastPage, pages) => pages.length >= maximumPages ? undefined : lastPage.next_cursor,
    enabled: valid,
  });
  const [baselineSelection, setBaselineSelection] = useState<string>();
  const [currentSelection, setCurrentSelection] = useState<string>();
  const entries = history.data?.pages.flatMap((page) => page.entries) ?? [];
  const baselineKey = baselineSelection ?? evidenceKey(entries[1]);
  const currentKey = currentSelection ?? evidenceKey(entries[0]);
  const baseline = entries.find((entry) => evidenceKey(entry) === baselineKey);
  const current = entries.find((entry) => evidenceKey(entry) === currentKey);
  const comparable = baseline !== undefined && current !== undefined && baselineKey !== currentKey && Date.parse(baseline.observed_at) <= Date.parse(current.observed_at);
  const comparison = useQuery({
    queryKey: ["evidence-comparison", assetID, baselineKey, currentKey],
    queryFn: ({ signal }) => repository.compareEvidence(assetID, { baseline_kind: baseline!.source_kind, baseline_id: baseline!.evidence_id,
      current_kind: current!.source_kind, current_id: current!.evidence_id }, signal),
    enabled: comparable,
  });
  if (!valid) return <NotFoundState />;
  if (history.isPending) return <LoadingState label="Loading evidence history" />;
  if (history.isError) return <ErrorState onRetry={() => { void history.refetch(); }} />;
  return <>
    <Breadcrumb assetID={assetID} label="History" />
    <section className={styles.intro} aria-labelledby="history-title"><div><p className={styles.eyebrow}>Immutable evidence</p><h1 id="history-title">Scan history and comparison</h1><p>Review bounded evidence over time. Only the server decides whether two acquisitions are equivalent and which posture dimensions changed.</p></div></section>
    <AssetNavigation assetID={assetID} />
    <Surface className={styles.tableCard!} label="Evidence history"><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Evidence timeline</p><h2>Server-ordered observations</h2></div><span>{numberFormat.format(history.data.pages[0]?.total ?? 0)} immutable records</span></div>
      {entries.length === 0 ? <p className={styles.mutedCopy}>No evidence history is available for this asset. No posture is inferred.</p> : <div className={styles.tableScroller} role="region" aria-label="Scrollable evidence history table" tabIndex={0}><table className={styles.historyTable}><caption>Immutable evidence history ordered by server evidence time, with separate organization-policy outcomes</caption><thead><tr><th>Evidence time</th><th>Source</th><th>Visibility</th><th>PQC</th><th>Classical</th><th>Standards</th><th>Organization policy</th></tr></thead><tbody>{entries.map((entry) => <HistoryRow key={evidenceKey(entry)} entry={entry} />)}</tbody></table></div>}
      {history.hasNextPage && <div className={styles.pagination}><ActionButton variant="quiet" onPress={() => { void history.fetchNextPage(); }} isDisabled={history.isFetchingNextPage}>{history.isFetchingNextPage ? "Loading history" : "Load more history"}</ActionButton><span>At most {pageLimit * maximumPages} records are retained in this view.</span></div>}
    </Surface>
    {entries.length >= 2 && <Surface className={styles.comparisonCard!} label="Evidence comparison"><div className={styles.cardHeader}><div><p className={styles.eyebrow}>Direct comparison</p><h2>Compare two authorized records</h2></div><span>Same governed asset only</span></div>
      <div className={styles.comparisonControls}><label>Baseline<select aria-label="Baseline evidence" value={baselineKey} onChange={(event) => setBaselineSelection(event.currentTarget.value)}>{entries.map((entry) => <option key={evidenceKey(entry)} value={evidenceKey(entry)}>{optionLabel(entry)}</option>)}</select></label><label>Current<select aria-label="Current evidence" value={currentKey} onChange={(event) => setCurrentSelection(event.currentTarget.value)}>{entries.map((entry) => <option key={evidenceKey(entry)} value={evidenceKey(entry)}>{optionLabel(entry)}</option>)}</select></label></div>
      {!comparable ? <p className={styles.callout}>Choose two different records with the baseline no later than the current record.</p> : comparison.isPending ? <p className={styles.mutedCopy}>Requesting the server-authored comparison…</p> : comparison.isError ? <p className={styles.callout}>The comparison closed without exposing evidence details. Choose another pair or retry later.</p> : <ComparisonResult comparison={comparison.data} />}
    </Surface>}
  </>;
}

function HistoryRow({ entry }: { readonly entry: EvidenceHistoryEntry }) {
  return <tr><th scope="row"><strong>{formatTime(entry.observed_at)}</strong><small>{entry.evidence_id}</small></th><td>{sourceLabel(entry.source_kind)}<small>{entry.trust.replaceAll("_", " ")}</small></td><td>{entry.visibility}</td><td><StatusBadge status={entry.pqc_status} compact /></td><td><StatusBadge status={entry.classical_status} compact /></td><td><StatusBadge status={entry.standards_status} compact /></td><td><PolicyAssessmentBadge value={entry.organization_policy} compact />{entry.organization_policy.evaluation !== undefined && <small>{entry.organization_policy.evaluation.profile_id}@{entry.organization_policy.evaluation.profile_version}</small>}</td></tr>;
}

function ComparisonResult({ comparison }: { readonly comparison: EvidenceComparison }) {
  return <div className={styles.comparisonResult}><p className={comparison.acquisition_equivalent ? styles.equivalentNotice : styles.callout}><strong>{comparison.acquisition_equivalent ? "Equivalent acquisition class" : "Non-equivalent acquisition classes"}:</strong> {comparison.acquisition_equivalent ? " Both records came through the same acquisition class." : " Native and imported evidence must not be treated as interchangeable."}</p><div className={styles.comparisonGrid}><ComparisonDimension label="PQC" baseline={comparison.baseline.pqc_status} current={comparison.current.pqc_status} changed={comparison.pqc_changed} /><ComparisonDimension label="Classical" baseline={comparison.baseline.classical_status} current={comparison.current.classical_status} changed={comparison.classical_changed} /><ComparisonDimension label="Standards" baseline={comparison.baseline.standards_status} current={comparison.current.standards_status} changed={comparison.standards_changed} /></div><p className={styles.policyComparison}><strong>Organization policy (separate):</strong> <PolicyAssessmentBadge value={comparison.baseline.organization_policy} compact /> <span aria-hidden="true">→</span> <PolicyAssessmentBadge value={comparison.current.organization_policy} compact /></p></div>;
}

function ComparisonDimension({ label, baseline, current, changed }: { readonly label: string; readonly baseline: "RED" | "YELLOW" | "GREEN" | "GRAY"; readonly current: "RED" | "YELLOW" | "GREEN" | "GRAY"; readonly changed: boolean }) {
  return <div><strong>{label}</strong><span><StatusBadge status={baseline} compact /><span aria-hidden="true">→</span><StatusBadge status={current} compact /></span><small>{changed ? "Server reports a change" : "Server reports no change"}</small></div>;
}

function evidenceKey(entry: EvidenceHistoryEntry | undefined): string { return entry === undefined ? "" : `${entry.source_kind}|${entry.evidence_id}`; }
function optionLabel(entry: EvidenceHistoryEntry): string { return `${formatTime(entry.observed_at)} · ${sourceLabel(entry.source_kind)} · ${entry.evidence_id}`; }
function Breadcrumb({ assetID, label }: { readonly assetID: string; readonly label: string }) { return <div className={styles.breadcrumb}><Link to="/">Overview</Link><span aria-hidden="true">/</span><Link to={`/assets/${encodeURIComponent(assetID)}`}>{assetID}</Link><span aria-hidden="true">/</span><span>{label}</span></div>; }
