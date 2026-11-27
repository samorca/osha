import type {
  CSSProperties,
  HTMLAttributes,
} from "react";


/* =========================================================
   OSHA Console
   Skeleton
   ========================================================= */

export type SkeletonVariant =
  | "text"
  | "rect"
  | "circle";

export interface SkeletonProps
  extends HTMLAttributes<HTMLDivElement> {
  variant?: SkeletonVariant;

  width?: string | number;

  height?: string | number;

  animated?: boolean;
}


/* =========================================================
   Size Helper
   ========================================================= */

function normalizeSize(
  value: string | number | undefined,
): string | undefined {
  if (value === undefined) {
    return undefined;
  }

  if (typeof value === "number") {
    return `${value}px`;
  }

  return value;
}


/* =========================================================
   Skeleton
   ========================================================= */

export function Skeleton({
  variant = "rect",
  width,
  height,
  animated = true,
  className,
  style,
  ...props
}: SkeletonProps) {
  const classes = [
    "ui-skeleton",
    `ui-skeleton--${variant}`,
  ];

  if (animated) {
    classes.push(
      "ui-skeleton--animated",
    );
  }

  if (className) {
    classes.push(className);
  }


  const skeletonStyle: CSSProperties = {
    ...style,

    width:
      normalizeSize(width) ??
      style?.width,

    height:
      normalizeSize(height) ??
      style?.height,
  };


  return (
    <div
      className={classes.join(" ")}
      style={skeletonStyle}
      aria-hidden="true"
      {...props}
    />
  );
}


/* =========================================================
   Skeleton Text
   ========================================================= */

export interface SkeletonTextProps {
  lines?: number;

  lastLineWidth?: string;

  gap?: string;
}


export function SkeletonText({
  lines = 3,
  lastLineWidth = "70%",
  gap = "0.5rem",
}: SkeletonTextProps) {
  const safeLines =
    Math.max(1, lines);

  return (
    <div
      className="ui-skeleton-text"
      style={{ gap }}
      aria-hidden="true"
    >
      {Array.from({
        length: safeLines,
      }).map((_, index) => (
        <Skeleton
          key={index}
          variant="text"
          width={
            index === safeLines - 1
              ? lastLineWidth
              : "100%"
          }
        />
      ))}
    </div>
  );
}


/* =========================================================
   Skeleton Metric
   ========================================================= */

export function SkeletonMetric() {
  return (
    <div
      className="ui-skeleton-metric"
      aria-hidden="true"
    >
      <Skeleton
        variant="text"
        width="42%"
        height={10}
      />

      <Skeleton
        variant="text"
        width="58%"
        height={30}
      />

      <Skeleton
        variant="text"
        width="34%"
        height={10}
      />
    </div>
  );
}


/* =========================================================
   Skeleton Card
   ========================================================= */

export interface SkeletonCardProps {
  lines?: number;

  showHeader?: boolean;
}


export function SkeletonCard({
  lines = 3,
  showHeader = true,
}: SkeletonCardProps) {
  return (
    <div
      className="ui-skeleton-card"
      aria-hidden="true"
    >
      {showHeader && (
        <div className="ui-skeleton-card__header">
          <Skeleton
            variant="rect"
            width={32}
            height={32}
          />

          <div className="ui-skeleton-card__heading">
            <Skeleton
              variant="text"
              width="45%"
            />

            <Skeleton
              variant="text"
              width="65%"
            />
          </div>
        </div>
      )}

      <SkeletonText lines={lines} />
    </div>
  );
}


export default Skeleton;
