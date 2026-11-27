import {
  LoaderCircle,
} from "lucide-react";

import type {
  HTMLAttributes,
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Spinner
   ========================================================= */

export type SpinnerSize =
  | "xs"
  | "sm"
  | "md"
  | "lg"
  | "xl";

export type SpinnerVariant =
  | "brand"
  | "current"
  | "success"
  | "warning"
  | "critical";

export interface SpinnerProps
  extends HTMLAttributes<HTMLDivElement> {
  size?: SpinnerSize;

  variant?: SpinnerVariant;

  label?: ReactNode;

  centered?: boolean;
}


/* =========================================================
   Icon Sizes
   ========================================================= */

const SPINNER_SIZES: Record<
  SpinnerSize,
  number
> = {
  xs: 14,
  sm: 16,
  md: 20,
  lg: 28,
  xl: 40,
};


/* =========================================================
   Spinner
   ========================================================= */

export function Spinner({
  size = "md",
  variant = "brand",
  label,
  centered = false,
  className,
  ...props
}: SpinnerProps) {
  const classes = [
    "ui-spinner",
    `ui-spinner--${size}`,
    `ui-spinner--${variant}`,
  ];

  if (centered) {
    classes.push(
      "ui-spinner--centered",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      role="status"
      aria-live="polite"
      {...props}
    >
      <LoaderCircle
        className="ui-spinner__icon"
        size={SPINNER_SIZES[size]}
        strokeWidth={1.8}
        aria-hidden="true"
      />

      {label && (
        <span className="ui-spinner__label">
          {label}
        </span>
      )}

      <span className="sr-only">
        Loading
      </span>
    </div>
  );
}


/* =========================================================
   Loading Area
   ========================================================= */

export interface LoadingAreaProps {
  label?: ReactNode;

  description?: ReactNode;

  size?: SpinnerSize;

  minHeight?: string | number;
}


export function LoadingArea({
  label = "Loading",
  description,
  size = "lg",
  minHeight = 180,
}: LoadingAreaProps) {
  const normalizedMinHeight =
    typeof minHeight === "number"
      ? `${minHeight}px`
      : minHeight;


  return (
    <div
      className="ui-loading-area"
      style={{
        minHeight: normalizedMinHeight,
      }}
      role="status"
      aria-live="polite"
    >
      <Spinner
        size={size}
        variant="brand"
      />

      <div className="ui-loading-area__content">
        {label && (
          <div className="ui-loading-area__label">
            {label}
          </div>
        )}

        {description && (
          <div className="ui-loading-area__description">
            {description}
          </div>
        )}
      </div>
    </div>
  );
}


export default Spinner;
