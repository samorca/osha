import {
  Activity,
  BrainCircuit,
  ChevronRight,
  Clock3,
  FileClock,
  Server,
  ShieldCheck,
  Siren,
  Sparkles,
  Wrench,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";

import type {
  ReactNode,
} from "react";


/* =========================================================
   OSHA Console
   Recent Activity
   ========================================================= */

export type ActivityType =
  | "infrastructure"
  | "anomaly"
  | "incident"
  | "forecast"
  | "remediation"
  | "model"
  | "security"
  | "audit"
  | "system";


export type ActivityTone =
  | "neutral"
  | "info"
  | "success"
  | "warning"
  | "critical";


export interface DashboardActivity {
  id: string;

  type: ActivityType;

  title: string;

  description?: string;

  resource?: string;

  timestamp?: string;

  relativeTime?: string;

  href?: string;

  tone?: ActivityTone;

  icon?: ReactNode;
}


export interface RecentActivityProps {
  activities?: DashboardActivity[];

  error?: string;

  loading?: boolean;

  maxItems?: number;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function getDefaultIcon(
  type: ActivityType,
): ReactNode {
  switch (type) {
    case "infrastructure":
      return (
        <Server
          size={16}
          strokeWidth={1.8}
        />
      );

    case "anomaly":
      return (
        <BrainCircuit
          size={16}
          strokeWidth={1.8}
        />
      );

    case "incident":
      return (
        <Siren
          size={16}
          strokeWidth={1.8}
        />
      );

    case "forecast":
      return (
        <Sparkles
          size={16}
          strokeWidth={1.8}
        />
      );

    case "remediation":
      return (
        <Wrench
          size={16}
          strokeWidth={1.8}
        />
      );

    case "security":
      return (
        <ShieldCheck
          size={16}
          strokeWidth={1.8}
        />
      );

    case "audit":
      return (
        <FileClock
          size={16}
          strokeWidth={1.8}
        />
      );

    case "model":
    case "system":
    default:
      return (
        <Activity
          size={16}
          strokeWidth={1.8}
        />
      );
  }
}


function getDefaultTone(
  type: ActivityType,
): ActivityTone {
  switch (type) {
    case "incident":
      return "critical";

    case "anomaly":
      return "warning";

    case "forecast":
      return "info";

    case "remediation":
      return "success";

    case "security":
      return "warning";

    case "infrastructure":
    case "model":
    case "audit":
    case "system":
    default:
      return "neutral";
  }
}


/* =========================================================
   Activity Content
   ========================================================= */

function ActivityContent({
  activity,
}: {
  activity: DashboardActivity;
}) {
  const tone =
    activity.tone ??
    getDefaultTone(
      activity.type,
    );

  const icon =
    activity.icon ??
    getDefaultIcon(
      activity.type,
    );


  return (
    <>
      <div
        className={[
          "recent-activity__icon",
          `recent-activity__icon--${tone}`,
        ].join(" ")}
        aria-hidden="true"
      >
        {icon}
      </div>

      <div className="recent-activity__content">
        <div className="recent-activity__title">
          {activity.title}
        </div>

        {activity.description && (
          <div className="recent-activity__description">
            {activity.description}
          </div>
        )}

        <div className="recent-activity__metadata">
          {activity.resource && (
            <span className="recent-activity__metadata-item">
              <Server
                size={11}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              {activity.resource}
            </span>
          )}

          {(activity.relativeTime ||
            activity.timestamp) && (
            <span className="recent-activity__metadata-item">
              <Clock3
                size={11}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              {activity.relativeTime ??
                activity.timestamp}
            </span>
          )}
        </div>
      </div>

      {activity.href && (
        <ChevronRight
          className="recent-activity__chevron"
          size={15}
          strokeWidth={1.8}
          aria-hidden="true"
        />
      )}
    </>
  );
}


/* =========================================================
   Activity Item
   ========================================================= */

function ActivityItem({
  activity,
}: {
  activity: DashboardActivity;
}) {
  if (activity.href) {
    return (
      <Link
        to={activity.href}
        className="recent-activity__item recent-activity__item--interactive"
      >
        <ActivityContent
          activity={activity}
        />
      </Link>
    );
  }


  return (
    <div className="recent-activity__item">
      <ActivityContent
        activity={activity}
      />
    </div>
  );
}


/* =========================================================
   Skeleton
   ========================================================= */

function ActivitySkeleton() {
  return (
    <div
      className="recent-activity__item recent-activity__item--loading"
      aria-hidden="true"
    >
      <div className="recent-activity__skeleton-icon" />

      <div className="recent-activity__skeleton-content">
        <div className="recent-activity__skeleton recent-activity__skeleton--title" />

        <div className="recent-activity__skeleton recent-activity__skeleton--description" />

        <div className="recent-activity__skeleton recent-activity__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   RecentActivity
   ========================================================= */

export function RecentActivity({
  activities = [],
  error,
  loading = false,
  maxItems = 8,
  className,
}: RecentActivityProps) {
  const visibleActivities =
    activities.slice(
      0,
      Math.max(
        1,
        maxItems,
      ),
    );


  const classes = [
    "recent-activity",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <Card className={classes.join(" ")}>
      <CardHeader
        title="Recent Activity"
        description="Most recently updated incidents reported by the API."
        icon={
          <Activity
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          <Link
            to={ROUTES.incidents.root}
            className="recent-activity__view-all"
          >
            Incidents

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
          <div className="recent-activity__list">
            {Array.from({
              length: Math.min(
                Math.max(
                  maxItems,
                  1,
                ),
                5,
              ),
            }).map((_, index) => (
              <ActivitySkeleton
                key={index}
              />
            ))}
          </div>
        ) : error ? (
          <EmptyState
            title="Incident activity unavailable"
            description={error}
            icon={<Activity size={24} />}
            compact
          />
        ) : visibleActivities.length > 0 ? (
          <div className="recent-activity__list">
            {visibleActivities.map(
              (activity) => (
                <ActivityItem
                  key={activity.id}
                  activity={activity}
                />
              ),
            )}
          </div>
        ) : (
          <EmptyState
            title="No incident activity"
            description="The incidents API returned no recent incidents."
            icon={
              <Activity
                size={24}
              />
            }
            compact
          />
        )}
      </CardContent>

      {!loading &&
        activities.length >
          visibleActivities.length && (
          <div className="recent-activity__more">
            +{
              activities.length -
              visibleActivities.length
            } more events
          </div>
        )}
    </Card>
  );
}


export default RecentActivity;
