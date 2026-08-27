import type { ReactNode } from "react";
import styles from "./ui.module.css";

export interface SurfaceProps {
  readonly children: ReactNode;
  readonly label?: string;
  readonly className?: string;
}

export function Surface({ children, label, className = "" }: SurfaceProps) {
  return <section className={`${styles.surface} ${className}`} aria-label={label}>{children}</section>;
}
