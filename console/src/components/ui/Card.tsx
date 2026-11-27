import type {
  HTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Card
   ========================================================= */

export type CardVariant =
  | "default"
  | "elevated"
  | "success"
  | "warning"
  | "critical"
  | "info";

export type CardPadding =
  | "none"
  | "sm"
  | "md"
  | "lg";

export interface CardProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;

  variant?: CardVariant;

  padding?: CardPadding;

  interactive?: boolean;
}


/* =========================================================
   Card
   ========================================================= */

export function Card({
  children,
  variant = "default",
  padding = "md",
  interactive = false,
  className,
  ...props
}: CardProps) {
  const classes = [
    "ui-card",
    `ui-card--${variant}`,
    `ui-card--padding-${padding}`,
  ];

  if (interactive) {
    classes.push("ui-card--interactive");
  }

  if (className) {
    classes.push(className);
  }

  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </div>
  );
}


/* =========================================================
   Card Header
   ========================================================= */

export interface CardHeaderProps
  extends HTMLAttributes<HTMLDivElement> {
  title?: ReactNode;

  description?: ReactNode;

  icon?: ReactNode;

  action?: ReactNode;
}


export function CardHeader({
  title,
  description,
  icon,
  action,
  className,
  ...props
}: CardHeaderProps) {
  const classes = [
    "ui-card__header",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      <div className="ui-card__heading">
        {icon && (
          <div
            className="ui-card__header-icon"
            aria-hidden="true"
          >
            {icon}
          </div>
        )}

        <div className="ui-card__heading-copy">
          {title && (
            <div className="ui-card__title">
              {title}
            </div>
          )}

          {description && (
            <div className="ui-card__description">
              {description}
            </div>
          )}
        </div>
      </div>

      {action && (
        <div className="ui-card__action">
          {action}
        </div>
      )}
    </div>
  );
}


/* =========================================================
   Card Content
   ========================================================= */

export interface CardContentProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
}


export function CardContent({
  children,
  className,
  ...props
}: CardContentProps) {
  const classes = [
    "ui-card__content",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </div>
  );
}


/* =========================================================
   Card Footer
   ========================================================= */

export interface CardFooterProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;
}


export function CardFooter({
  children,
  className,
  ...props
}: CardFooterProps) {
  const classes = [
    "ui-card__footer",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      {children}
    </div>
  );
}


/* =========================================================
   Metric Card Content
   ========================================================= */

export interface CardMetricProps
  extends HTMLAttributes<HTMLDivElement> {
  value: ReactNode;

  label?: ReactNode;

  unit?: ReactNode;

  trend?: ReactNode;

  status?: ReactNode;
}


export function CardMetric({
  value,
  label,
  unit,
  trend,
  status,
  className,
  ...props
}: CardMetricProps) {
  const classes = [
    "ui-card__metric",
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <div
      className={classes.join(" ")}
      {...props}
    >
      {label && (
        <div className="ui-card__metric-label">
          {label}
        </div>
      )}

      <div className="ui-card__metric-row">
        <div className="ui-card__metric-value">
          {value}

          {unit && (
            <span className="ui-card__metric-unit">
              {unit}
            </span>
          )}
        </div>

        {status && (
          <div className="ui-card__metric-status">
            {status}
          </div>
        )}
      </div>

      {trend && (
        <div className="ui-card__metric-trend">
          {trend}
        </div>
      )}
    </div>
  );
}


export default Card;
