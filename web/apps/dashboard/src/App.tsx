import { useState, type ReactNode } from "react";
import { useQuery } from "@tanstack/react-query";
import { NavLink, Route, Routes } from "react-router";
import { DashboardAPIError, type BrowserSession, type DashboardRepository } from "@pqcscan/api-client";
import { ActionButton } from "@pqcscan/ui";
import { DashboardRepositoryProvider } from "./data/DashboardContext";
import { formatTime } from "./data/format";
import { AssetDetailPage } from "./pages/AssetDetailPage";
import { AssetHistoryPage } from "./pages/AssetHistoryPage";
import { AssetRelationshipsPage } from "./pages/AssetRelationshipsPage";
import { OverviewPage } from "./pages/OverviewPage";
import { ErrorState, LoadingState, NotFoundState, SessionExpiredState } from "./pages/PageState";
import styles from "./App.module.css";

export type DashboardTheme = "dark" | "light" | "contrast";

const themeOrder: readonly DashboardTheme[] = ["dark", "light", "contrast"];
const themeLabels: Readonly<Record<DashboardTheme, string>> = {
  dark: "Dark",
  light: "Light",
  contrast: "High contrast",
};

export function App({ repository, initialTheme = "dark" }: { readonly repository: DashboardRepository; readonly initialTheme?: DashboardTheme }) {
  const session = useQuery({ queryKey: ["browser-session"], queryFn: ({ signal }) => repository.getSession(signal) });
  if (session.isPending) return <StateFrame><LoadingState label="Validating browser session" /></StateFrame>;
  if (session.isError) {
    if (session.error instanceof DashboardAPIError && session.error.status === 401) return <StateFrame><SessionExpiredState /></StateFrame>;
    return <StateFrame><ErrorState onRetry={() => { void session.refetch(); }} /></StateFrame>;
  }
  return <DashboardRepositoryProvider repository={repository}><AuthenticatedShell session={session.data} repository={repository} initialTheme={initialTheme} /></DashboardRepositoryProvider>;
}

function AuthenticatedShell({ session, repository, initialTheme }: { readonly session: BrowserSession; readonly repository: DashboardRepository; readonly initialTheme: DashboardTheme }) {
  const [theme, setTheme] = useState<DashboardTheme>(initialTheme);
  const themeIndex = themeOrder.indexOf(theme);
  const nextTheme = themeOrder[(themeIndex + 1) % themeOrder.length] ?? "dark";
  const evaluation = repository.mode === "fixture";
  const initials = session.subject.slice(0, 2).toUpperCase();
  return <div className={styles.app} data-theme={theme}>
    <a className={styles.skipLink} href="#main-content">Skip to main content</a>
    <aside className={styles.sidebar} aria-label="Primary navigation">
      <div className={styles.brand}><span className={styles.brandMark} aria-hidden="true">P</span><span><strong>PQCScan</strong><small>Cryptographic posture</small></span></div>
      <nav className={styles.nav} aria-label="Product areas"><p>Workspace</p><NavLink className={navClass} end to="/">Overview</NavLink><NavLink className={navClass} to="/assets">Assets</NavLink><p>Operations</p><span className={styles.plannedLink}>Scans <small>Planned</small></span><span className={styles.plannedLink}>Discovery <small>Planned</small></span><p>Governance</p><span className={styles.plannedLink}>Policies <small>Planned</small></span><span className={styles.plannedLink}>Audit <small>Planned</small></span></nav>
      <div className={styles.sidebarNote}><span className={styles.connectionDot} aria-hidden="true" /><span><strong>{evaluation ? "Evaluation fixture" : "Authenticated BFF"}</strong><small>{evaluation ? "Synthetic responses only" : "Same-origin session reads"}</small></span></div>
    </aside>
    <div className={styles.workspace}>
      <header className={styles.topbar}>
        <div className={styles.topbarContext}><span>Organization workspace</span><p className={styles.organization}>{session.organization_id} {evaluation && <strong>Synthetic organization</strong>}</p></div>
        <div className={styles.topActions}>
          <span className={styles.snapshot}><span>Session expires</span><strong>{formatTime(session.expires_at)}</strong></span>
          <ActionButton variant="quiet" onPress={() => setTheme(nextTheme)} ariaLabel={`Switch to ${themeLabels[nextTheme]} theme`}>Theme: {themeLabels[theme]}</ActionButton>
          <span className={styles.avatar} aria-label={`Signed in as ${session.subject}`}>{initials}</span>
        </div>
      </header>
      <main id="main-content" className={styles.main} tabIndex={-1}><Routes><Route path="/" element={<OverviewPage />} /><Route path="/assets" element={<OverviewPage />} /><Route path="/assets/:assetId" element={<AssetDetailPage />} /><Route path="/assets/:assetId/history" element={<AssetHistoryPage />} /><Route path="/assets/:assetId/relationships" element={<AssetRelationshipsPage />} /><Route path="*" element={<NotFoundState />} /></Routes></main>
    </div>
  </div>;
}

function StateFrame({ children }: { readonly children: ReactNode }) {
  return <div className={styles.stateFrame} data-theme="dark"><main className={styles.stateMain}>{children}</main></div>;
}

function navClass({ isActive }: { readonly isActive: boolean }): string {
  return isActive ? styles.activeLink! : styles.navLink!;
}
