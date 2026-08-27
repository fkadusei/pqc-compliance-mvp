export type PostureStatus = "RED" | "YELLOW" | "GREEN" | "GRAY";
export type StatusTone = "critical" | "transition" | "ready" | "review";

export interface StatusPresentation {
  readonly status: PostureStatus;
  readonly label: string;
  readonly description: string;
  readonly symbol: string;
  readonly tone: StatusTone;
}

const statusPresentation: Readonly<Record<PostureStatus, StatusPresentation>> = {
  RED: { status: "RED", label: "Action required", description: "Server policy returned RED", symbol: "!", tone: "critical" },
  YELLOW: { status: "YELLOW", label: "Transition", description: "Server policy returned YELLOW", symbol: "↗", tone: "transition" },
  GREEN: { status: "GREEN", label: "Ready", description: "Server policy returned GREEN", symbol: "✓", tone: "ready" },
  GRAY: { status: "GRAY", label: "Review needed", description: "Server policy returned GRAY", symbol: "?", tone: "review" },
};

export function presentationForStatus(status: PostureStatus): StatusPresentation {
  const presentation = (statusPresentation as Partial<Record<string, StatusPresentation>>)[status];
  if (presentation === undefined) {
    throw new Error("Unsupported server posture status");
  }
  return presentation;
}

export function sourceLabel(source: "NATIVE_SIGNED_SCAN" | "EXTERNAL_EVIDENCE_IMPORT"): string {
  switch (source) {
    case "NATIVE_SIGNED_SCAN": return "Native signed scan";
    case "EXTERNAL_EVIDENCE_IMPORT": return "Imported evidence";
    default: throw new Error("Unsupported evidence source");
  }
}
