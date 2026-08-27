import { Link } from "react-router";
import { ActionButton, Surface } from "@pqcscan/ui";
import styles from "../App.module.css";

export function LoadingState({ label = "Loading governed data" }: { readonly label?: string }) {
  return <Surface className={styles.stateCard!} label={label}><span className={styles.loadingMark} aria-hidden="true" /><h1>{label}</h1><p>PQCScan is waiting for a bounded server response.</p></Surface>;
}

export function EmptyState() {
  return <Surface className={styles.stateCard!} label="No governed assets"><span className={styles.stateSymbol} aria-hidden="true">0</span><h2>No governed assets</h2><p>No assets are visible for this session and query. PQCScan does not infer posture from an empty response.</p></Surface>;
}

export function ErrorState({ onRetry }: { readonly onRetry: () => void }) {
  return <Surface className={styles.stateCard!} label="Dashboard unavailable"><span className={styles.stateSymbol} aria-hidden="true">!</span><h1>Dashboard unavailable</h1><p>The request closed without exposing provider or customer details. You can retry safely.</p><ActionButton onPress={onRetry}>Retry</ActionButton></Surface>;
}

export function SessionExpiredState() {
  return <Surface className={styles.stateCard!} label="Session unavailable"><span className={styles.stateSymbol} aria-hidden="true">↻</span><h1>Your session is unavailable</h1><p>Sign in again to re-establish current organization and role authority.</p><a className={styles.primaryLink} href="/auth/login?return_route=portfolio">Sign in again</a></Surface>;
}

export function NotFoundState() {
  return <Surface className={styles.stateCard!} label="Page not found"><span className={styles.stateSymbol} aria-hidden="true">?</span><h1>Page not found</h1><p>This route is not part of the authorized dashboard surface.</p><Link className={styles.primaryLink} to="/">Return to overview</Link></Surface>;
}
