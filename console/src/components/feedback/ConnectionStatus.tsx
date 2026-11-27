import {
  AlertTriangle,
  CheckCircle2,
  LoaderCircle,
  RefreshCw,
  WifiOff,
} from "lucide-react";

import Button from "@/components/ui/Button";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Connection Status
   ========================================================= */

export type ConnectionState =
  | "connected"
  | "connecting"
  | "reconnecting"
  | "degraded"
  | "disconnected";

export type ConnectionStatusSize =
  | "sm"
  | "md";

export interface ConnectionStatusProps {
  state: ConnectionState;

  label?: ReactNode;

  detail?: ReactNode;

  size?: ConnectionStatusSize;

  showLabel?: boolean;

  showIcon?: boolean;

  showReconnect?: boolean;

  reconnecting?: boolean;

  onReconnect?: () => void;

  className?: string;
}


/* =========================================================
   State Configuration
   ========================================================= */

interface ConnectionDefinition {
  label: string;

  icon: typeof CheckCircle2;
}


const CONNECTION_DEFINITIONS: Record<
  ConnectionState,
  ConnectionDefinition
> = {
  connected: {
    label: "Connected",
    icon: CheckCircle2,
  },

  connecting: {
    label: "Connecting",
    icon: LoaderCircle,
  },

  reconnecting: {
    label: "Reconnecting",
    icon: LoaderCircle,
  },

  degraded: {
    label: "Degraded",
    icon: AlertTriangle,
  },

  disconnected: {
    label: "Disconnected",
    icon: WifiOff,
  },
};


/* =========================================================
   ConnectionStatus
   ========================================================= */

export function ConnectionStatus({
  state,
  label,
  detail,
  size = "sm",
  showLabel = true,
  showIcon = false,
  showReconnect = false,
  reconnecting = false,
  onReconnect,
  className,
}: ConnectionStatusProps) {
  const definition =
    CONNECTION_DEFINITIONS[state];

  const Icon =
    definition.icon;

  const isPending =
    state === "connecting" ||
    state === "reconnecting" ||
    reconnecting;

  const classes = [
    "feedback-connection",
    `feedback-connection--${state}`,
    `feedback-connection--${size}`,
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      role="status"
      aria-live="polite"
      data-connection-state={state}
    >
      <div className="feedback-connection__summary">
        <span
          className={[
            "feedback-connection__dot",
            isPending
              ? "feedback-connection__dot--pulse"
              : "",
          ]
            .filter(Boolean)
            .join(" ")}
          aria-hidden="true"
        />

        {showIcon && (
          <Icon
            className={[
              "feedback-connection__icon",
              isPending
                ? "feedback-connection__icon--spin"
                : "",
            ]
              .filter(Boolean)
              .join(" ")}
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />
        )}

        {showLabel && (
          <span className="feedback-connection__label">
            {label ??
              definition.label}
          </span>
        )}
      </div>

      {detail && (
        <span className="feedback-connection__detail">
          {detail}
        </span>
      )}

      {showReconnect &&
        onReconnect &&
        state !== "connected" && (
          <Button
            variant="ghost"
            size="sm"
            loading={reconnecting}
            leftIcon={
              <RefreshCw
                size={14}
                strokeWidth={1.8}
              />
            }
            onClick={onReconnect}
            className="feedback-connection__reconnect"
          >
            Reconnect
          </Button>
        )}
    </div>
  );
}


export default ConnectionStatus;
