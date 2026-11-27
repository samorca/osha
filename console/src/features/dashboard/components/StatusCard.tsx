import {
  ArrowDownRight,
  ArrowRight,
  ArrowUpRight,
  ChevronRight,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import Card, {
  CardContent,
  CardFooter,
  CardHeader,
} from "@/components/ui/Card";

import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Dashboard Status Card
   ========================================================= */

export type StatusCardTrend =
  | "up"
  | "down"
  | "stable"
  | "unknown";

export interface StatusCardProps {
  title: ReactNode;

  value: ReactNode;

  label?: ReactNode;

  description?: ReactNode;

  icon?: ReactNode;

  status?: OperationalStatus;

  statusLabel?: ReactNode;

  trend?: StatusCardTrend;

  change?: ReactNode;

  changeLabel?: ReactNode;

  href?: string;

  linkLabel?: ReactNode;

  footer?: ReactNode;

  loading?: boolean;

  className?: string;
}


/* =========================================================
   Trend Icon
   ========================================================= */

function StatusTrendIcon({
  trend,
}: {
  trend: StatusCardTrend;
}) {
  switch (trend) {
    case "up":
      return (
        <ArrowUpRight
          size={13}
          strokeWidth={2}
          aria-hidden="true"
        />
      );

    case "down":
      return (
        <ArrowDownRight
          size={13}
          strokeWidth={2}
          aria-hidden="true"
        />
      );

    case "stable":
      return (
        <ArrowRight
          size={13}
          strokeWidth={2}
          aria-hidden="true"
        />
      );

    case "unknown":
    default:
      return null;
  }
}


/* =========================================================
   StatusCard
   ========================================================= */

export function StatusCard({
  title,
  value,
  label,
  description,
  icon,
  status,
  statusLabel,
  trend = "unknown",
  change,
  changeLabel,
  href,
  linkLabel = "View details",
  footer,
  loading = false,
  className,
}: StatusCardProps) {
  const classes = [
    "dashboard-status-card",
  ];

  if (loading) {
    classes.push(
      "dashboard-status-card--loading",
    );
  }

  if (className) {
    classes.push(className);
  }


  const hasTrend =
    trend !== "unknown" ||
    Boolean(change) ||
    Boolean(changeLabel);


  const generatedFooter =
    footer ?? (
      <>
        {status && !loading && (
          <StatusBadge
            status={status}
            label={statusLabel}
            size="sm"
          />
        )}

        {href && (
          <Link
            to={href}
            className="dashboard-status-card__link"
          >
            {linkLabel}

            <ChevronRight
              size={13}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </Link>
        )}
      </>
    );


  return (
    <Card className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <CardHeader
        title={title}
        description={description}
        icon={icon}
      />


      {/* ---------------------------------------------------
          Content
          --------------------------------------------------- */}

      <CardContent>
        {loading ? (
          <div
            className="dashboard-status-card__loading"
            aria-hidden="true"
          >
            <div className="dashboard-status-card__value-skeleton" />
            <div className="dashboard-status-card__label-skeleton" />
          </div>
        ) : (
          <>
            <div className="dashboard-status-card__value">
              {value}
            </div>

            {label && (
              <div className="dashboard-status-card__label">
                {label}
              </div>
            )}

            {hasTrend && (
              <div
                className={[
                  "dashboard-status-card__trend",
                  `dashboard-status-card__trend--${trend}`,
                ].join(" ")}
              >
                <StatusTrendIcon
                  trend={trend}
                />

                {change && (
                  <span className="dashboard-status-card__change">
                    {change}
                  </span>
                )}

                {changeLabel && (
                  <span className="dashboard-status-card__change-label">
                    {changeLabel}
                  </span>
                )}
              </div>
            )}
          </>
        )}
      </CardContent>


      {/* ---------------------------------------------------
          Footer
          --------------------------------------------------- */}

      {(footer ||
        status ||
        href) && (
        <CardFooter>
          {generatedFooter}
        </CardFooter>
      )}

    </Card>
  );
}


export default StatusCard;
