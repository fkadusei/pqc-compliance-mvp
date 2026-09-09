import type { ReactNode } from "react";
import { Button } from "react-aria-components";
import styles from "./ui.module.css";

export interface ActionButtonProps {
  readonly children: ReactNode;
  readonly onPress?: () => void;
  readonly variant?: "primary" | "quiet";
  readonly ariaLabel?: string;
  readonly isDisabled?: boolean;
	readonly type?: "button" | "submit";
}

export function ActionButton({ children, onPress, variant = "primary", ariaLabel, isDisabled = false, type = "button" }: ActionButtonProps) {
  const pressProps = onPress === undefined ? {} : { onPress };
  const labelProps = ariaLabel === undefined ? {} : { "aria-label": ariaLabel };
  return (
    <Button type={type} className={`${styles.button} ${styles[variant]}`} isDisabled={isDisabled} {...pressProps} {...labelProps}>
      {children}
    </Button>
  );
}
