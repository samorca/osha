import {
  AlertTriangle,
  CheckCircle2,
  Info,
  X,
  XCircle,
} from "lucide-react";

import type {
  HTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Alert
   ========================================================= */

export type AlertVariant =
  | "info"
  | "success"
  | "warning"
  | "critical";

export interface AlertProps
  extends Omit<HTMLAttributes<HTMLDivElement>, "title"> {
  variant?: AlertVariant;

  title?: ReactNode;

  children?: ReactNode;

  actions?: ReactNode;

  icon?: ReactNode;

  dismissible?: boolean;

  onDismiss?: () => void;
}


/* =========================================================
   Default Icons
   ========================================================= */

function getDefaultIcon(
  variant: AlertVariant,
): ReactNode {
  switch (variant) {
    case "success":
      return (
        <CheckCircle2
          size={19}
          strokeWidth={1.8}
        />
      );

    case "warning":
      return (
        <AlertTriangle
          size={19}
          strokeWidth={1.8}
        />
      );

    case "critical":
      return (
        <XCircle
          size={19}
          strokeWidth={1.8}
        />
      );

    case "info":
    default:
      return (
        <Info
          size={19}
          strokeWidth={1.8}
        />
      );
  }
}


/* =========================================================
   Alert
   ========================================================= */

export function Alert({
  variant = "info",
  title,
  children,
  actions,
  icon,
  dismissible = false,
  onDismiss,
  className,
  ...props
}: AlertProps) {
  const classes = [
    "ui-alert",
    `ui-alert--${variant}`,
  ];

  if (className) {
    classes.push(className);
  }

  const alertIcon =
    icon ?? getDefaultIcon(variant);

  return (
    <div
      className={classes.join(" ")}
      role={
        variant === "critical"
          ? "alert"
          : "status"
      }
      {...props}
    >
      <div
        className="ui-alert__icon"
        aria-hidden="true"
      >
        {alertIcon}
      </div>

      <div className="ui-alert__body">
        {title && (
          <div className="ui-alert__title">
            {title}
          </div>
        )}

        {children && (
          <div className="ui-alert__content">
            {children}
          </div>
        )}

        {actions && (
          <div className="ui-alert__actions">
            {actions}
          </div>
        )}
      </div>

      {dismissible && (
        <button
          type="button"
          className="ui-alert__dismiss"
          aria-label="Dismiss alert"
          onClick={onDismiss}
          disabled={!onDismiss}
        >
          <X
            size={16}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        </button>
      )}
    </div>
  );
}


export default Alert;
