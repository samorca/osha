import type {
  HTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Content Area
   ========================================================= */

export type ContentAreaSize =
  | "default"
  | "wide"
  | "full";

export interface ContentAreaProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;

  size?: ContentAreaSize;

  padded?: boolean;
}


/* =========================================================
   ContentArea
   ========================================================= */

export function ContentArea({
  children,
  size = "default",
  padded = true,
  className,
  ...props
}: ContentAreaProps) {
  const classes = [
    "content-area",
    `content-area--${size}`,
  ];

  if (padded) {
    classes.push("content-area--padded");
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
   Content Section
   ========================================================= */

export interface ContentSectionProps
  extends HTMLAttributes<HTMLElement> {
  children: ReactNode;

  title?: string;

  description?: string;

  actions?: ReactNode;
}


export function ContentSection({
  children,
  title,
  description,
  actions,
  className,
  ...props
}: ContentSectionProps) {
  const classes = [
    "content-section",
  ];

  if (className) {
    classes.push(className);
  }

  const hasHeader =
    Boolean(title) ||
    Boolean(description) ||
    Boolean(actions);

  return (
    <section
      className={classes.join(" ")}
      {...props}
    >
      {hasHeader && (
        <div className="content-section__header">
          <div className="content-section__heading">
            {title && (
              <h2 className="content-section__title">
                {title}
              </h2>
            )}

            {description && (
              <p className="content-section__description">
                {description}
              </p>
            )}
          </div>

          {actions && (
            <div className="content-section__actions">
              {actions}
            </div>
          )}
        </div>
      )}

      <div className="content-section__body">
        {children}
      </div>
    </section>
  );
}


/* =========================================================
   Dashboard Grid
   ========================================================= */

export interface ContentGridProps
  extends HTMLAttributes<HTMLDivElement> {
  children: ReactNode;

  columns?: 1 | 2 | 3 | 4 | 6 | 12;
}


export function ContentGrid({
  children,
  columns = 12,
  className,
  ...props
}: ContentGridProps) {
  const classes = [
    "content-grid",
    `content-grid--${columns}`,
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


export default ContentArea;
