import type { PostureStatus } from "@pqcscan/frontend-policy";
import { presentationForStatus } from "@pqcscan/frontend-policy";
import styles from "./ui.module.css";

export interface StatusBadgeProps {
  readonly status: PostureStatus;
  readonly compact?: boolean;
}

export function StatusBadge({ status, compact = false }: StatusBadgeProps) {
  const presentation = presentationForStatus(status);
  return (
    <span className={`${styles.badge} ${styles[presentation.tone]}`} aria-label={`${status}: ${presentation.label}`}>
      <span className={styles.symbol} aria-hidden="true">{presentation.symbol}</span>
      <strong>{status}</strong>
      {!compact && <span>{presentation.label}</span>}
    </span>
  );
}
