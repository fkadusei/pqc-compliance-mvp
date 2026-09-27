import type { AssetDetail } from "@pqcscan/api-client";
import styles from "../App.module.css";

type PolicyAssessment = NonNullable<AssetDetail["latest_evidence"]>["organization_policy"];

export function PolicyAssessmentBadge({ value, compact = false }: { readonly value: PolicyAssessment; readonly compact?: boolean }) {
  if (value.state === "EVALUATED" && value.evaluation !== undefined) {
    return <span className={styles.policyBadge} data-outcome={value.evaluation.outcome}><span aria-hidden="true">●</span>{compact ? value.evaluation.outcome : `Organization policy ${value.evaluation.outcome}`}</span>;
  }
  const label = value.state === "LEGACY_NOT_RECORDED" ? "No recorded policy decision (legacy scan)" : "Not evaluated by PQCScan policy (import)";
  return <span className={styles.policyBadge} data-state={value.state}>{label}</span>;
}
