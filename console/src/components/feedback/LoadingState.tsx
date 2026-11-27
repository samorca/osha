import Skeleton, {
  SkeletonCard,
  SkeletonMetric,
  SkeletonText,
} from "@/components/ui/Skeleton";

import Spinner, {
  LoadingArea,
} from "@/components/ui/Spinner";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Loading State
   ========================================================= */

export type LoadingStateVariant =
  | "spinner"
  | "skeleton"
  | "metrics"
  | "cards"
  | "table"
  | "inline";

export interface LoadingStateProps {
  variant?: LoadingStateVariant;

  label?: ReactNode;

  description?: ReactNode;

  count?: number;

  rows?: number;

  columns?: number;

  minHeight?: string | number;

  className?: string;
}


/* =========================================================
   Loading State
   ========================================================= */

export function LoadingState({
  variant = "spinner",
  label = "Loading",
  description,
  count = 4,
  rows = 6,
  columns = 5,
  minHeight = 180,
  className,
}: LoadingStateProps) {
  const classes = [
    "feedback-loading",
    `feedback-loading--${variant}`,
  ];

  if (className) {
    classes.push(className);
  }


  /* -------------------------------------------------------
     Inline
     ------------------------------------------------------- */

  if (variant === "inline") {
    return (
      <div
        className={classes.join(" ")}
        role="status"
        aria-live="polite"
      >
        <Spinner
          size="sm"
          label={label}
        />
      </div>
    );
  }


  /* -------------------------------------------------------
     Spinner
     ------------------------------------------------------- */

  if (variant === "spinner") {
    return (
      <div className={classes.join(" ")}>
        <LoadingArea
          label={label}
          description={description}
          minHeight={minHeight}
        />
      </div>
    );
  }


  /* -------------------------------------------------------
     Metrics
     ------------------------------------------------------- */

  if (variant === "metrics") {
    return (
      <div
        className={classes.join(" ")}
        aria-hidden="true"
      >
        <div className="feedback-loading__metrics">
          {Array.from({
            length: Math.max(1, count),
          }).map((_, index) => (
            <div
              key={index}
              className="feedback-loading__metric-card"
            >
              <SkeletonMetric />
            </div>
          ))}
        </div>
      </div>
    );
  }


  /* -------------------------------------------------------
     Cards
     ------------------------------------------------------- */

  if (variant === "cards") {
    return (
      <div
        className={classes.join(" ")}
        aria-hidden="true"
      >
        <div className="feedback-loading__cards">
          {Array.from({
            length: Math.max(1, count),
          }).map((_, index) => (
            <SkeletonCard
              key={index}
              lines={3}
            />
          ))}
        </div>
      </div>
    );
  }


  /* -------------------------------------------------------
     Table
     ------------------------------------------------------- */

  if (variant === "table") {
    const safeRows =
      Math.max(1, rows);

    const safeColumns =
      Math.max(1, columns);

    return (
      <div
        className={classes.join(" ")}
        aria-hidden="true"
      >
        <div className="feedback-loading__table">
          <div className="feedback-loading__table-header">
            {Array.from({
              length: safeColumns,
            }).map((_, index) => (
              <Skeleton
                key={index}
                variant="text"
                width={
                  index === 0
                    ? "75%"
                    : "60%"
                }
                height={10}
              />
            ))}
          </div>

          <div className="feedback-loading__table-body">
            {Array.from({
              length: safeRows,
            }).map((_, rowIndex) => (
              <div
                key={rowIndex}
                className="feedback-loading__table-row"
              >
                {Array.from({
                  length: safeColumns,
                }).map((_, columnIndex) => (
                  <Skeleton
                    key={columnIndex}
                    variant="text"
                    width={
                      columnIndex === 0
                        ? "80%"
                        : `${55 + ((rowIndex + columnIndex) % 4) * 10}%`
                    }
                    height={11}
                  />
                ))}
              </div>
            ))}
          </div>
        </div>
      </div>
    );
  }


  /* -------------------------------------------------------
     Generic Skeleton
     ------------------------------------------------------- */

  return (
    <div
      className={classes.join(" ")}
      aria-hidden="true"
    >
      <SkeletonText
        lines={Math.max(1, rows)}
        lastLineWidth="72%"
      />
    </div>
  );
}


export default LoadingState;
