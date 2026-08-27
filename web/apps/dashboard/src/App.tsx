import { useState } from "react";
import { NavLink } from "react-router";
import { portfolioAssets, portfolioSummary } from "@pqcscan/test-fixtures";
import { sourceLabel } from "@pqcscan/frontend-policy";
import { ActionButton, StatusBadge, Surface } from "@pqcscan/ui";
import styles from "./App.module.css";

type Theme = "light" | "dark";

const numberFormat = new Intl.NumberFormat("en-US");
const timeFormat = new Intl.DateTimeFormat("en-US", {
  dateStyle: "medium",
  timeStyle: "short",
  timeZone: "UTC",
});

function formatTime(value: string | undefined): string {
  return value === undefined ? "No evidence received" : `${timeFormat.format(new Date(value))} UTC`;
}

export function App() {
  const [theme, setTheme] = useState<Theme>("dark");
  const nextTheme: Theme = theme === "dark" ? "light" : "dark";

  return (
    <div className={styles.app} data-theme={theme}>
      <a className={styles.skipLink} href="#main-content">Skip to main content</a>
      <aside className={styles.sidebar} aria-label="Primary navigation">
        <div className={styles.brand}>
          <span className={styles.brandMark} aria-hidden="true">P</span>
          <span><strong>PQCScan</strong><small>Cryptographic posture</small></span>
        </div>
        <nav className={styles.nav} aria-label="Product areas">
          <p>Workspace</p>
          <NavLink className={({ isActive }) => isActive ? styles.activeLink : styles.navLink} to="/">Overview</NavLink>
          <span className={styles.plannedLink}>Assets <small>Next slice</small></span>
          <p>Operations</p>
          <span className={styles.plannedLink}>Scans <small>Planned</small></span>
          <span className={styles.plannedLink}>Discovery <small>Planned</small></span>
          <p>Governance</p>
          <span className={styles.plannedLink}>Policies <small>Planned</small></span>
          <span className={styles.plannedLink}>Audit <small>Planned</small></span>
        </nav>
        <div className={styles.sidebarNote}>
          <span className={styles.connectionDot} aria-hidden="true" />
          <span><strong>Evaluation fixture</strong><small>No live API or customer evidence</small></span>
        </div>
      </aside>

      <div className={styles.workspace}>
        <header className={styles.topbar}>
          <div>
            <p className={styles.organization}>Northstar Defense Labs <span>Synthetic organization</span></p>
          </div>
          <div className={styles.topActions}>
            <span className={styles.snapshot}>Snapshot: {formatTime(portfolioSummary.snapshotAt)}</span>
            <ActionButton variant="quiet" onPress={() => setTheme(nextTheme)} ariaLabel={`Switch to ${nextTheme} theme`}>
              {theme === "dark" ? "Light mode" : "Dark mode"}
            </ActionButton>
            <span className={styles.avatar} aria-label="Signed in as evaluation administrator">EA</span>
          </div>
        </header>

        <main id="main-content" className={styles.main} tabIndex={-1}>
          <section className={styles.intro} aria-labelledby="overview-title">
            <div>
              <p className={styles.eyebrow}>Organization overview</p>
              <h1 id="overview-title">Cryptographic posture</h1>
              <p>Server-authored PQC, classical and standards decisions stay separate. Unknown and missing evidence remain visible.</p>
            </div>
            <div className={styles.legend} aria-label="Posture status examples">
              <StatusBadge status="RED" compact />
              <StatusBadge status="YELLOW" compact />
              <StatusBadge status="GREEN" compact />
              <StatusBadge status="GRAY" compact />
            </div>
          </section>

          <section className={styles.metrics} aria-label="Server-provided portfolio summary">
            <Metric label="Governed assets" value={portfolioSummary.totalAssets} detail="Exact server total" tone="neutral" />
            <Metric label="PQC RED" value={portfolioSummary.pqc.red} detail="Action required" tone="red" />
            <Metric label="PQC YELLOW" value={portfolioSummary.pqc.yellow} detail="Transition state" tone="yellow" />
            <Metric label="No evidence" value={portfolioSummary.pqc.noEvidence} detail="Never treated as GREEN" tone="gray" />
          </section>

          <div className={styles.twoColumn}>
            <Surface label="PQC readiness distribution" className={styles.distributionCard!}>
              <div className={styles.cardHeader}><div><p className={styles.eyebrow}>PQC readiness</p><h2>Server-provided distribution</h2></div><span>All {numberFormat.format(portfolioSummary.totalAssets)} assets</span></div>
              <div className={styles.distribution} role="list" aria-label="PQC status counts">
                <DistributionRow status="RED" value={portfolioSummary.pqc.red} total={portfolioSummary.totalAssets} />
                <DistributionRow status="YELLOW" value={portfolioSummary.pqc.yellow} total={portfolioSummary.totalAssets} />
                <DistributionRow status="GREEN" value={portfolioSummary.pqc.green} total={portfolioSummary.totalAssets} />
                <DistributionRow status="GRAY" value={portfolioSummary.pqc.gray} total={portfolioSummary.totalAssets} />
                <div className={styles.noEvidenceRow} role="listitem"><span>No evidence</span><strong>{numberFormat.format(portfolioSummary.pqc.noEvidence)}</strong></div>
              </div>
            </Surface>

            <Surface label="Evidence provenance" className={styles.provenanceCard!}>
              <div className={styles.cardHeader}><div><p className={styles.eyebrow}>Evidence provenance</p><h2>Acquisition remains explicit</h2></div></div>
              <dl className={styles.provenanceList}>
                <div><dt>Native signed scans</dt><dd>{numberFormat.format(portfolioSummary.source.native)}</dd></div>
                <div><dt>Imported evidence</dt><dd>{numberFormat.format(portfolioSummary.source.imported)}</dd></div>
                <div><dt>No evidence</dt><dd>{numberFormat.format(portfolioSummary.source.noEvidence)}</dd></div>
              </dl>
              <p className={styles.callout}><strong>Trust boundary:</strong> Imported evidence remains partial and is never presented as equivalent to a native signed scan.</p>
            </Surface>
          </div>

          <Surface label="Representative assets" className={styles.tableCard!}>
            <div className={styles.cardHeader}><div><p className={styles.eyebrow}>Representative assets</p><h2>Latest governed evidence</h2></div><span>Deterministic fixture only</span></div>
            <div className={styles.tableScroller}>
              <table>
                <caption>Representative synthetic cryptographic assets and server-authored posture dimensions</caption>
                <thead><tr><th scope="col">Asset</th><th scope="col">Platform</th><th scope="col">Owner</th><th scope="col">Source</th><th scope="col">PQC</th><th scope="col">Classical</th><th scope="col">Standards</th><th scope="col">Evidence time</th></tr></thead>
                <tbody>{portfolioAssets.map((asset) => (
                  <tr key={asset.id}>
                    <th scope="row"><strong>{asset.name}</strong><small>{asset.type}</small></th>
                    <td>{asset.platform}</td>
                    <td><strong>{asset.owner.name}</strong><small>{asset.owner.team}</small></td>
                    <td>{asset.source === "NO_EVIDENCE" ? "No evidence" : sourceLabel(asset.source)}</td>
                    <td><StatusBadge status={asset.pqc} compact /></td>
                    <td><StatusBadge status={asset.classical} compact /></td>
                    <td><StatusBadge status={asset.standards} compact /></td>
                    <td>{formatTime(asset.observedAt)}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </Surface>
        </main>
      </div>
    </div>
  );
}

interface MetricProps {
  readonly label: string;
  readonly value: number;
  readonly detail: string;
  readonly tone: "neutral" | "red" | "yellow" | "gray";
}

function Metric({ label, value, detail, tone }: MetricProps) {
  return <Surface className={`${styles.metric} ${styles[tone]}`}><p>{label}</p><strong>{numberFormat.format(value)}</strong><span>{detail}</span></Surface>;
}

function DistributionRow({ status, value, total }: { readonly status: "RED" | "YELLOW" | "GREEN" | "GRAY"; readonly value: number; readonly total: number }) {
  const percentage = total === 0 ? 0 : Math.round((value / total) * 100);
  return <div className={styles.distributionRow} role="listitem"><StatusBadge status={status} compact /><progress className={styles.bar} data-status={status} value={value} max={total} aria-label={`${status} assets`} /><strong>{numberFormat.format(value)}</strong><span>{percentage}%</span></div>;
}
