import type { AssetDetail } from "@pqcscan/api-client";
import { Surface } from "@pqcscan/ui";
import { numberFormat } from "../data/format";
import styles from "../App.module.css";

type Assessment = NonNullable<AssetDetail["latest_evidence"]>["npm_reconciliation"];
type Claim = NonNullable<Assessment["comparison"]>["items"][number];

const reasonText: Readonly<Record<Claim["reason"], string>> = {
  EXACT_ROOT_AND_TOP_LEVEL_RECORD_MATCH: "Exact root request and top-level record agree.",
  ROOT_RECORD_MISSING: "The lockfile root record was not available.",
  ROOT_IDENTITY_MISSING: "Project identity could not be established.",
  ROOT_IDENTITY_MISMATCH: "Project identities disagree.",
  ROOT_REQUEST_MISSING: "The lockfile root request was not recorded.",
  ROOT_SCOPE_MISMATCH: "Dependency scopes disagree.",
  ROOT_REQUEST_MISMATCH: "Requested versions disagree.",
  REQUEST_RANGE_NOT_EVALUATED: "A version range was not resolved.",
  TOP_LEVEL_SLOT_MISSING: "The top-level package record was not present.",
  TOP_LEVEL_VERSION_MISMATCH: "The top-level recorded version disagrees.",
  WORKSPACE_LAYOUT_UNSUPPORTED: "Workspace layout needs separate review.",
};

function comparisonLabel(state: Claim["state"]): string {
  switch (state) {
    case "MATCHED_ROOT_RECORD": return "Records agree";
    case "CONFLICT": return "Conflicting records";
    case "UNKNOWN": return "Unresolved";
  }
}

export function NPMComparisonView({ value }: { readonly value: Assessment }) {
  if (value.state !== "RECORDED_COMPARISON" || value.comparison === undefined) {
    const historical = value.state === "LEGACY_NOT_RECORDED";
    return <Surface className={styles.algorithmCard!} label="Package record comparison"><p className={styles.eyebrow}>Dependency evidence</p>
      <h2>Package record comparison {historical ? "not recorded" : "not applicable"}</h2>
      <p className={styles.mutedCopy}>{historical ? "This native scan predates the governed npm comparison. An absent comparison is not an exact match." :
        "Imported evidence is not a native PQCScan npm root-pair comparison."}</p></Surface>;
  }
  const comparison = value.comparison;
  return <Surface className={styles.algorithmCard!} label="Package record comparison">
    <div className={styles.cardHeader}><div><p className={styles.eyebrow}>Dependency evidence</p><h2>Package record comparison</h2></div>
      <span>{numberFormat.format(comparison.total)} recorded package {comparison.total === 1 ? "claim" : "claims"}</span></div>
    <p className={styles.contextNote}>A signed native scan compared target-controlled package.json and package-lock.json records. Agreement does not prove a package was installed, loaded, used for cryptography, or secure. These labels do not change PQC, classical, standards or organization-policy decisions.</p>
    <p>{numberFormat.format(comparison.counts.matched)} records agree · {numberFormat.format(comparison.counts.conflict)} conflict · {numberFormat.format(comparison.counts.unknown)} unresolved</p>
    <div className={styles.tableScroller} role="region" aria-label="Scrollable npm package record comparison" tabIndex={0}>
      <table className={styles.algorithmTable}><caption>Requested and recorded npm package metadata from the latest accepted native scan</caption>
        <thead><tr><th>Package / scope</th><th>Manifest request</th><th>Lock root request</th><th>Top-level record</th><th>Other versions</th><th>Comparison</th></tr></thead>
        <tbody>{comparison.items.map((item) => <tr key={item.name}><th scope="row"><strong>{item.name}</strong><small>{item.scope}</small></th>
          <td>{item.requested_version || "Not specified"}</td><td>{item.root_requested_version ?? "Not recorded"}</td>
          <td>{item.top_level_recorded_version ?? "Not recorded"}</td><td>{numberFormat.format(item.additional_recorded_versions)}</td>
          <td><strong>{comparisonLabel(item.state)}</strong><small>{reasonText[item.reason]}</small></td></tr>)}</tbody></table>
    </div>
    {comparison.truncated && <p className={styles.callout}>Showing the first 100 of {numberFormat.format(comparison.total)} claims. This bounded view is incomplete; the remaining claims are not shown here.</p>}
  </Surface>;
}
