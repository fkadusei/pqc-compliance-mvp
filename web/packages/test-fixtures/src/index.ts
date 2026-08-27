import type { PostureStatus } from "@pqcscan/frontend-policy";

export interface PortfolioSummaryFixture {
  readonly snapshotAt: string;
  readonly totalAssets: number;
  readonly source: { readonly native: number; readonly imported: number; readonly noEvidence: number };
  readonly pqc: Readonly<Record<"red" | "yellow" | "green" | "gray" | "noEvidence", number>>;
}

export interface AssetFixture {
  readonly id: string;
  readonly name: string;
  readonly type: "repository" | "tls-endpoint";
  readonly platform: string;
  readonly owner: { readonly name: string; readonly team: string };
  readonly source: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT" | "NO_EVIDENCE";
  readonly observedAt?: string;
  readonly pqc: PostureStatus;
  readonly classical: PostureStatus;
  readonly standards: PostureStatus;
}

export const portfolioSummary: PortfolioSummaryFixture = {
  snapshotAt: "2026-08-27T09:30:00Z",
  totalAssets: 1284,
  source: { native: 1007, imported: 191, noEvidence: 86 },
  pqc: { red: 217, yellow: 684, green: 124, gray: 173, noEvidence: 86 },
};

export const portfolioAssets: readonly AssetFixture[] = [
  { id: "identity-service", name: "Identity Service", type: "repository", platform: "GitHub / Kubernetes", owner: { name: "Jordan Lee", team: "Identity" }, source: "NATIVE_SIGNED_SCAN", observedAt: "2026-08-27T08:42:00Z", pqc: "RED", classical: "GREEN", standards: "YELLOW" },
  { id: "payments-api", name: "Payments API", type: "repository", platform: "GitHub / AWS", owner: { name: "Alex Morgan", team: "Payments" }, source: "NATIVE_SIGNED_SCAN", observedAt: "2026-08-27T08:14:00Z", pqc: "YELLOW", classical: "YELLOW", standards: "YELLOW" },
  { id: "edge-tls", name: "Public Edge TLS", type: "tls-endpoint", platform: "External TLS", owner: { name: "Priya Shah", team: "Platform Security" }, source: "NATIVE_SIGNED_SCAN", observedAt: "2026-08-27T07:58:00Z", pqc: "YELLOW", classical: "GREEN", standards: "GREEN" },
  { id: "treasury-batch", name: "Treasury Batch", type: "repository", platform: "Imported CMDB", owner: { name: "Morgan Chen", team: "Treasury" }, source: "EXTERNAL_EVIDENCE_IMPORT", observedAt: "2026-08-26T22:10:00Z", pqc: "GRAY", classical: "GRAY", standards: "GRAY" },
  { id: "legacy-signing", name: "Legacy Signing Gateway", type: "repository", platform: "Windows Server", owner: { name: "Sam Rivera", team: "Core Infrastructure" }, source: "NO_EVIDENCE", pqc: "GRAY", classical: "GRAY", standards: "GRAY" },
] as const;
