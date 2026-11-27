import {
  AlertTriangle,
  RefreshCw,
  ServerOff,
  ShieldAlert,
  WifiOff,
} from "lucide-react";

import Button from "@/components/ui/Button";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Error State
   ========================================================= */

export type ErrorStateVariant =
  | "generic"
  | "network"
  | "server"
  | "permission"
  | "critical";

export type ErrorStateSize =
  | "sm"
  | "md"
  | "lg";

export interface ErrorStateProps {
  title?: ReactNode;

  description?: ReactNode;

  variant?: ErrorStateVariant;

  size?: ErrorStateSize;

  error?: unknown;

  retrying?: boolean;

  onRetry?: () => void;

  retryLabel?: ReactNode;

  secondaryAction?: ReactNode;

  showTechnicalDetails?: boolean;

  bordered?: boolean;

  className?: string;
}


/* =========================================================
   Error Helpers
   ========================================================= */

function getErrorMessage(
  error: unknown,
): string | null {
  if (!error) {
    return null;
  }

  if (error instanceof Error) {
    return error.message;
  }

  if (typeof error === "string") {
    return error;
  }

  return null;
}


function getVariantIcon(
  variant: ErrorStateVariant,
) {
  switch (variant) {
    case "network":
      return WifiOff;

    case "server":
      return ServerOff;

    case "permission":
      return ShieldAlert;

    case "critical":
    case "generic":
    default:
      return AlertTriangle;
  }
}


function getDefaultTitle(
  variant: ErrorStateVariant,
): string {
  switch (variant) {
    case "network":
      return "Connection unavailable";

    case "server":
      return "Service unavailable";

    case "permission":
      return "Access unavailable";

    case "critical":
      return "Operation failed";

    case "generic":
    default:
      return "Unable to load data";
  }
}


function getDefaultDescription(
  variant: ErrorStateVariant,
): string {
  switch (variant) {
    case "network":
      return "The console could not reach the OSHA service. Check the connection and try again.";

    case "server":
      return "The OSHA service did not complete the request. Try again when the service is available.";

    case "permission":
      return "Your current session does not have access to this operation or resource.";

    case "critical":
      return "The requested operation could not be completed.";

    case "generic":
    default:
      return "The requested data could not be retrieved.";
  }
}


/* =========================================================
   ErrorState
   ========================================================= */

export function ErrorState({
  title,
  description,
  variant = "generic",
  size = "md",
  error,
  retrying = false,
  onRetry,
  retryLabel = "Retry",
  secondaryAction,
  showTechnicalDetails = false,
  bordered = true,
  className,
}: ErrorStateProps) {
  const Icon =
    getVariantIcon(variant);

  const technicalMessage =
    getErrorMessage(error);


  const classes = [
    "feedback-error",
    `feedback-error--${variant}`,
    `feedback-error--${size}`,
  ];

  if (bordered) {
    classes.push(
      "feedback-error--bordered",
    );
  }

  if (className) {
    classes.push(className);
  }


  const hasActions =
    Boolean(onRetry) ||
    Boolean(secondaryAction);


  return (
    <div
      className={classes.join(" ")}
      role="alert"
    >
      <div
        className="feedback-error__icon"
        aria-hidden="true"
      >
        <Icon
          size={24}
          strokeWidth={1.7}
        />
      </div>

      <div className="feedback-error__content">
        <h3 className="feedback-error__title">
          {title ??
            getDefaultTitle(variant)}
        </h3>

        <p className="feedback-error__description">
          {description ??
            getDefaultDescription(variant)}
        </p>

        {showTechnicalDetails &&
          technicalMessage && (
            <div className="feedback-error__technical">
              <span className="feedback-error__technical-label">
                Details
              </span>

              <code className="feedback-error__technical-message">
                {technicalMessage}
              </code>
            </div>
          )}

        {hasActions && (
          <div className="feedback-error__actions">
            {secondaryAction}

            {onRetry && (
              <Button
                variant="secondary"
                size="sm"
                loading={retrying}
                leftIcon={
                  <RefreshCw
                    size={15}
                    strokeWidth={1.8}
                  />
                }
                onClick={onRetry}
              >
                {retrying
                  ? "Retrying"
                  : retryLabel}
              </Button>
            )}
          </div>
        )}
      </div>
    </div>
  );
}


export default ErrorState;
