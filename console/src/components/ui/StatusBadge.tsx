import {
  AlertTriangle,
  CheckCircle2,
  CircleHelp,
  CircleOff,
  Info,
  XCircle,
} from "lucide-react";

import Badge from "@/components/ui/Badge";

import type {
  BadgeSize,
  BadgeVariant,
} from "@/components/ui/Badge";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Operational Status Badge
   ========================================================= */

export type OperationalStatus =
  | "healthy"
  | "success"
  | "info"
  | "warning"
  | "degraded"
  | "critical"
  | "failed"
  | "unknown"
  | "offline";


export interface StatusBadgeProps {
  status: OperationalStatus;

  label?: ReactNode;

  size?: BadgeSize;

  showIcon?: boolean;

  showDot?: boolean;

  uppercase?: boolean;

  className?: string;
}


/* =========================================================
   Status Configuration
   ========================================================= */

interface StatusDefinition {
  label: string;

  variant: BadgeVariant;

  icon: ReactNode;
}


const STATUS_DEFINITIONS: Record<
  OperationalStatus,
  StatusDefinition
> = {
  healthy: {
    label: "Healthy",
    variant: "success",
    icon: (
      <CheckCircle2
        size={13}
        strokeWidth={2}
      />
    ),
  },

  success: {
    label: "Success",
    variant: "success",
    icon: (
      <CheckCircle2
        size={13}
        strokeWidth={2}
      />
    ),
  },

  info: {
    label: "Info",
    variant: "info",
    icon: (
      <Info
        size={13}
        strokeWidth={2}
      />
    ),
  },

  warning: {
    label: "Warning",
    variant: "warning",
    icon: (
      <AlertTriangle
        size={13}
        strokeWidth={2}
      />
    ),
  },

  degraded: {
    label: "Degraded",
    variant: "warning",
    icon: (
      <AlertTriangle
        size={13}
        strokeWidth={2}
      />
    ),
  },

  critical: {
    label: "Critical",
    variant: "critical",
    icon: (
      <XCircle
        size={13}
        strokeWidth={2}
      />
    ),
  },

  failed: {
    label: "Failed",
    variant: "critical",
    icon: (
      <XCircle
        size={13}
        strokeWidth={2}
      />
    ),
  },

  unknown: {
    label: "Unknown",
    variant: "neutral",
    icon: (
      <CircleHelp
        size={13}
        strokeWidth={2}
      />
    ),
  },

  offline: {
    label: "Offline",
    variant: "neutral",
    icon: (
      <CircleOff
        size={13}
        strokeWidth={2}
      />
    ),
  },
};


/* =========================================================
   StatusBadge
   ========================================================= */

export function StatusBadge({
  status,
  label,
  size = "md",
  showIcon = false,
  showDot = true,
  uppercase = false,
  className,
}: StatusBadgeProps) {
  const definition =
    STATUS_DEFINITIONS[status];

  const classes = [
    "ui-status-badge",
    `ui-status-badge--${status}`,
  ];

  if (className) {
    classes.push(className);
  }

  return (
    <Badge
      variant={definition.variant}
      size={size}
      dot={showDot && !showIcon}
      icon={
        showIcon
          ? definition.icon
          : undefined
      }
      uppercase={uppercase}
      className={classes.join(" ")}
      data-status={status}
    >
      {label ?? definition.label}
    </Badge>
  );
}


/* =========================================================
   Health Status Helpers
   ========================================================= */

export function normalizeOperationalStatus(
  value: string | null | undefined,
): OperationalStatus {
  if (!value) {
    return "unknown";
  }

  const normalized =
    value
      .trim()
      .toLowerCase();

  switch (normalized) {
    case "healthy":
    case "ok":
    case "ready":
    case "running":
    case "active":
    case "connected":
      return "healthy";

    case "success":
    case "completed":
    case "resolved":
      return "success";

    case "info":
    case "informational":
      return "info";

    case "warning":
    case "warn":
      return "warning";

    case "degraded":
      return "degraded";

    case "critical":
    case "severe":
      return "critical";

    case "failed":
    case "error":
    case "failure":
      return "failed";

    case "offline":
    case "disconnected":
    case "unavailable":
      return "offline";

    default:
      return "unknown";
  }
}


export default StatusBadge;
