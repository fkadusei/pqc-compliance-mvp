import styles from "./ui.module.css";

export function EvidenceAbsentBadge() {
  return <span className={`${styles.badge} ${styles.noEvidence}`} aria-label="No evidence available"><span className={styles.symbol} aria-hidden="true">—</span><strong>No evidence</strong></span>;
}
