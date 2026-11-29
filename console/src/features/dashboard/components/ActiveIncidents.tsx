import {
  ChevronRight,
  Clock3,
  Server,
  Siren,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import {
  incidentRoute,
  ROUTES,
} from "@/app/routes";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";

import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";


/* =========================================================
   OSHA Console
   Active Incidents
   ========================================================= */

export type IncidentSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info";


export interface DashboardIncident {
  id: string;

  title: string;

  severity: IncidentSeverity;

  status?: string;

  resource?: string;

  environment?: string;

  startedAt?: string;

  relativeTime?: string;
}


export interface ActiveIncidentsProps {
  incidents?: DashboardIncident[];

  totalCount?: number;

  error?: string;

  loading?: boolean;

  maxItems?: number;

  className?: string;
}


/* =========================================================
   Severity Helpers
   ========================================================= */

function severityStatus(
  severity: IncidentSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "info":
      return "info";

    default:
      return "unknown";
  }
}


function severityLabel(
  severity: IncidentSeverity,
): string {
  switch (severity) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "info":
      return "Info";
  }
}


/* =========================================================
   Incident Item
   ========================================================= */

function IncidentItem({
  incident,
}: {
  incident: DashboardIncident;
}) {
  return (
    <Link
      to={incidentRoute(incident.id)}
      className="active-incidents__item"
    >
      <div className="active-incidents__item-main">
        <div className="active-incidents__item-heading">
          <div className="active-incidents__item-title">
            {incident.title}
          </div>

          <StatusBadge
            status={
              severityStatus(
                incident.severity,
              )
            }
            label={
              severityLabel(
                incident.severity,
              )
            }
            size="sm"
            showDot
          />
        </div>

        <div className="active-incidents__metadata">
          <span className="active-incidents__id">
            {incident.id}
          </span>

          {incident.resource && (
            <span className="active-incidents__metadata-item">
              <Server
                size={12}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              {incident.resource}
            </span>
          )}

          {incident.environment && (
            <span className="active-incidents__metadata-item">
              {incident.environment}
            </span>
          )}

          {(incident.relativeTime ||
            incident.startedAt) && (
            <span className="active-incidents__metadata-item">
              <Clock3
                size={12}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              {incident.relativeTime ??
                incident.startedAt}
            </span>
          )}
        </div>
      </div>

      <ChevronRight
        className="active-incidents__chevron"
        size={16}
        strokeWidth={1.8}
        aria-hidden="true"
      />
    </Link>
  );
}


/* =========================================================
   Loading Item
   ========================================================= */

function IncidentSkeleton() {
  return (
    <div
      className="active-incidents__item active-incidents__item--loading"
      aria-hidden="true"
    >
      <div className="active-incidents__item-main">
        <div className="active-incidents__skeleton active-incidents__skeleton--title" />

        <div className="active-incidents__skeleton-row">
          <div className="active-incidents__skeleton active-incidents__skeleton--small" />
          <div className="active-incidents__skeleton active-incidents__skeleton--medium" />
        </div>
      </div>
    </div>
  );
}


/* =========================================================
   ActiveIncidents
   ========================================================= */

export function ActiveIncidents({
  incidents = [],
  totalCount = incidents.length,
  error,
  loading = false,
  maxItems = 5,
  className,
}: ActiveIncidentsProps) {
  const visibleIncidents =
    incidents.slice(
      0,
      Math.max(1, maxItems),
    );


  const classes = [
    "active-incidents",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <Card className={classes.join(" ")}>
      <CardHeader
        title="Active Incidents"
        description="Operational incidents currently requiring attention."
        icon={
          <Siren
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          <Link
            to={ROUTES.incidents.root}
            className="active-incidents__view-all"
          >
            View all

            <ChevronRight
              size={13}
              strokeWidth={1.8}
              aria-hidden="true"
            />
          </Link>
        }
      />

      <CardContent>
        {loading ? (
          <div className="active-incidents__list">
            {Array.from({
              length: Math.min(
                Math.max(
                  maxItems,
                  1,
                ),
                4,
              ),
            }).map((_, index) => (
              <IncidentSkeleton
                key={index}
              />
            ))}
          </div>
        ) : error ? (
          <EmptyState
            title="Incident data unavailable"
            description={error}
            icon={<Siren size={24} />}
            compact
          />
        ) : visibleIncidents.length > 0 ? (
          <div className="active-incidents__list">
            {visibleIncidents.map(
              (incident) => (
                <IncidentItem
                  key={incident.id}
                  incident={incident}
                />
              ),
            )}
          </div>
        ) : (
          <EmptyState
            title="No active incidents"
            description="The incidents API currently reports no open, investigating, or mitigated incidents."
            icon={
              <Siren
                size={24}
              />
            }
            compact
          />
        )}
      </CardContent>

      {!loading &&
        totalCount > visibleIncidents.length && (
          <div className="active-incidents__more">
            +{
              totalCount -
              visibleIncidents.length
            } more active incidents
          </div>
        )}
    </Card>
  );
}


export default ActiveIncidents;
