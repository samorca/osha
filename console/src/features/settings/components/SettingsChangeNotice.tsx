import {
  AlertOctagon,
  CheckCircle2,
  Clock3,
  Info,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
} from "lucide-react";

import type {
  HTMLAttributes,
  ReactNode,
} from "react";

import type {
  LucideIcon,
} from "lucide-react";

import "./SettingsChangeNotice.css";


/* =========================================================
   OSHA Console
   Settings Change Notice
   ========================================================= */

export type SettingsChangeNoticeTone =
  | "info"
  | "warning"
  | "success"
  | "critical";


export type SettingsChangeNoticeKind =
  | "general"
  | "audit"
  | "delayed"
  | "reconnect"
  | "restart";


export interface SettingsChangeNoticeProps
  extends Omit<
    HTMLAttributes<HTMLDivElement>,
    "title" | "children"
  > {
  title?: ReactNode;

  children: ReactNode;

  tone?: SettingsChangeNoticeTone;

  kind?: SettingsChangeNoticeKind;

  icon?: ReactNode;

  action?: ReactNode;

  compact?: boolean;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function defaultTitle(
  kind: SettingsChangeNoticeKind,
): string {
  switch (kind) {
    case "audit":
      return "This change will be audit recorded";

    case "delayed":
      return "This change is not immediate";

    case "reconnect":
      return "This change requires reconnection";

    case "restart":
      return "This change requires a restart";

    default:
      return "Configuration notice";
  }
}


function defaultIcon(
  kind: SettingsChangeNoticeKind,
): LucideIcon {
  switch (kind) {
    case "audit":
      return ShieldCheck;

    case "delayed":
      return Clock3;

    case "reconnect":
    case "restart":
      return RefreshCw;

    default:
      return Info;
  }
}


function toneIcon(
  tone: SettingsChangeNoticeTone,
): LucideIcon {
  switch (tone) {
    case "success":
      return CheckCircle2;

    case "warning":
      return TriangleAlert;

    case "critical":
      return AlertOctagon;

    default:
      return Info;
  }
}


/* =========================================================
   SettingsChangeNotice
   ========================================================= */

export function SettingsChangeNotice({
  title,
  children,
  tone = "info",
  kind = "general",
  icon,
  action,
  compact = false,
  className,
  ...noticeProps
}: SettingsChangeNoticeProps) {
  const classes = [
    "settings-change-notice",
    `settings-change-notice--${tone}`,
    `settings-change-notice--${kind}`,
  ];

  if (compact) {
    classes.push(
      "settings-change-notice--compact",
    );
  }

  if (className) {
    classes.push(
      className,
    );
  }


  const DefaultIcon =
    kind === "general"
      ? toneIcon(tone)
      : defaultIcon(kind);


  return (
    <div
      {...noticeProps}
      className={classes.join(" ")}
      role={
        tone === "critical"
          ? "alert"
          : "note"
      }
    >
      {/* =================================================
          Icon
          ================================================= */}

      <div
        className="settings-change-notice__icon"
        aria-hidden="true"
      >
        {icon ?? (
          <DefaultIcon
            size={16}
            strokeWidth={1.8}
          />
        )}
      </div>


      {/* =================================================
          Copy
          ================================================= */}

      <div className="settings-change-notice__content">
        <strong className="settings-change-notice__title">
          {title ??
            defaultTitle(kind)}
        </strong>

        <div className="settings-change-notice__description">
          {children}
        </div>
      </div>


      {/* =================================================
          Action
          ================================================= */}

      {action && (
        <div className="settings-change-notice__action">
          {action}
        </div>
      )}
    </div>
  );
}


export default SettingsChangeNotice;
