import { useInfiniteQuery } from "@tanstack/react-query";
import { Link, useParams } from "react-router";
import { ActionButton, Surface } from "@pqcscan/ui";
import { useDashboardRepository } from "../data/DashboardContext";
import { formatTime, numberFormat } from "../data/format";
import styles from "../App.module.css";
import { AssetNavigation } from "./AssetNavigation";
import { ErrorState, LoadingState, NotFoundState } from "./PageState";

const assetIDPattern = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u;
const pageLimit = 20;
const maximumPages = 5;

export function AssetRelationshipsPage() {
  const repository = useDashboardRepository();
  const assetID = useParams<{ assetId: string }>().assetId ?? "";
  const valid = assetIDPattern.test(assetID);
  const relationships = useInfiniteQuery({
    queryKey: ["asset-relationships", assetID, pageLimit],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => repository.listAssetRelationships(assetID, pageParam === null ? { limit: pageLimit } : { limit: pageLimit, cursor: pageParam }, signal),
    getNextPageParam: (lastPage, pages) => pages.length >= maximumPages ? undefined : lastPage.next_cursor,
    enabled: valid,
  });
  if (!valid) return <NotFoundState />;
  if (relationships.isPending) return <LoadingState label="Loading asset relationships" />;
  if (relationships.isError) return <ErrorState onRetry={() => { void relationships.refetch(); }} />;
  const items = relationships.data.pages.flatMap((page) => page.items);
  return <>
    <div className={styles.breadcrumb}><Link to="/">Overview</Link><span aria-hidden="true">/</span><Link to={`/assets/${encodeURIComponent(assetID)}`}>{assetID}</Link><span aria-hidden="true">/</span><span>Relationships</span></div>
    <section className={styles.intro} aria-labelledby="relationships-title"><div><p className={styles.eyebrow}>Governed context</p><h1 id="relationships-title">Direct asset relationships</h1><p>This view contains only current one-hop descriptions. It does not traverse the graph, authorize scans, trigger work, or affect cryptographic posture.</p></div></section>
    <AssetNavigation assetID={assetID} />
    <Surface className={styles.tableCard!} label="Direct asset relationships"><div className={styles.cardHeader}><div><p className={styles.eyebrow}>One-hop only</p><h2>Current governed connections</h2></div><span>{numberFormat.format(relationships.data.pages[0]?.total ?? 0)} direct relationships</span></div>
      {items.length === 0 ? <p className={styles.mutedCopy}>No current direct relationships are registered for this asset.</p> : <div className={styles.tableScroller} role="region" aria-label="Scrollable direct relationship table" tabIndex={0}><table className={styles.relationshipTable}><caption>Current direct one-hop governed asset relationships</caption><thead><tr><th>Related asset</th><th>Direction</th><th>Relationship</th><th>Type</th><th>Provenance</th><th>Valid from</th></tr></thead><tbody>{items.map((item) => <tr key={`${item.id}:${item.version}`}><th scope="row"><Link className={styles.assetLink} to={`/assets/${encodeURIComponent(item.related_asset_id)}`}><strong>{item.related_asset_name}</strong></Link><small>{item.related_asset_id}</small></th><td>{item.direction === "OUTBOUND" ? "Outbound" : "Inbound"}</td><td>{item.label}</td><td>{item.related_asset_type}</td><td>{item.provenance_kind === "manual" ? "Manually governed" : "Governed import"}<small>{item.provenance_confidence}</small></td><td>{formatTime(item.valid_from)}</td></tr>)}</tbody></table></div>}
      {relationships.hasNextPage && <div className={styles.pagination}><ActionButton variant="quiet" onPress={() => { void relationships.fetchNextPage(); }} isDisabled={relationships.isFetchingNextPage}>{relationships.isFetchingNextPage ? "Loading relationships" : "Load more relationships"}</ActionButton><span>At most {pageLimit * maximumPages} direct relationships are retained. Recursive traversal is unavailable.</span></div>}
    </Surface>
  </>;
}
