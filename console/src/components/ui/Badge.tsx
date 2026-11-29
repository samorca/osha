import type {
  HTMLAttributes,
  ReactNode,
} from "react";

export type BadgeSize = "sm" | "md";

export type BadgeVariant =
  | "neutral"
  | "brand"
  | "success"
  | "info"
  | "warning"
  | "critical";

export interface BadgeProps
  extends HTMLAttributes<HTMLSpanElement> {
  children: ReactNode;
  variant?: BadgeVariant;
  size?: BadgeSize;
  dot?: boolean;
  icon?: ReactNode;
  uppercase?: boolean;
}

export function Badge({
  children,
  variant = "neutral",
  size = "md",
  dot = false,
  icon,
  uppercase = false,
  className,
  ...props
}: BadgeProps) {
  const classes = [
    "ui-badge",
    `ui-badge--${variant}`,
    `ui-badge--${size}`,
    uppercase ? "ui-badge--uppercase" : "",
    className ?? "",
  ].filter(Boolean);

  return (
    <span className={classes.join(" ")} {...props}>
      {dot && <span className="ui-badge__dot" aria-hidden="true" />}
      {icon && <span className="ui-badge__icon" aria-hidden="true">{icon}</span>}
      <span className="ui-badge__label">{children}</span>
    </span>
  );
}

export default Badge;
