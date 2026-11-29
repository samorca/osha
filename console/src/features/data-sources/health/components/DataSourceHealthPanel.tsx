import {
  Activity,
  CheckCircle2,
  Clock3,
  Database,
  Gauge,
  RadioTower,
  Server,
  ShieldCheck,
  TriangleAlert,
  XCircle,
} from "lucide-react";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./DataSourceHealthPanel.css";


/* =========================================================
   OSHA Console
   Data Source Health Panel
   ========================================================= */

export type DataSourceHealthState =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type DataSourceCollectionState =
  | "current"
  | "stale"
  | "stalled"
  | "never"
  | "unknown";


export interface DataSourceHealthIssue {
  id: string;

  sourceId: string;

  sourceName: string;

  provider?: string;

  category?: string;

  health?: DataSourceHealthState;

  status?: OperationalStatus;

  collectionState?: DataSourceCollectionState;

  message?: string;

  lastError?: string;

  lastAttemptAt?: string;

  lastSuccessfulCollectionAt?: string;

  collectionLatencyMs?: number | null;

  errorRate?: number | null;
}


export interface DataSourceHealthSummary {
  status?: OperationalStatus;

  health?: DataSourceHealthState;

  totalSources?: number | null;

  healthySources?: number | null;

  warningSources?: number | null;

  criticalSources?: number | null;

  connectedSources?: number | null;

  disabledSources?: number | null;

  staleSources?: number | null;

  neverCollectedSources?: number | null;

  resourcesDiscovered?: number | null;

  metricsCollected?: number | null;

  logsCollected?: number | null;

  eventsCollected?: number | null;

  tracesCollected?: number | null;

  averageLatencyMs?: number | null;

  errorRate?: number | null;

  lastCollectionAt?: string;

  lastSuccessfulCollectionAt?: string;

  issues?: DataSourceHealthIssue[];
}


export interface DataSourceHealthPanelProps {
  health?: DataSourceHealthSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onIssueSelect?: (
    issue: DataSourceHealthIssue,
  ) => void;

  className?: string;
}


/* =========================================================
   Formatting
   ========================================================= */

function formatNumber(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
  ).format(value);
}


function formatLatency(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  if (value >= 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(
      value / 1000,
    )}s`;
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 0,
    },
  ).format(value)}ms`;
}


/*
 * errorRate is intentionally modeled as a ratio between
 * 0 and 1.
 */
function formatRate(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const bounded =
    Math.min(
      1,
      Math.max(
        0,
        value,
      ),
    );

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 2,
    },
  ).format(bounded);
}


function formatTimestamp(
  value?: string,
): string {
  if (!value) {
    return "--";
  }

  const date =
    new Date(value);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return value;
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


/* =========================================================
   Health Helpers
   ========================================================= */

function healthStatus(
  health?: DataSourceHealthState,
): OperationalStatus {
  switch (health) {
    case "healthy":
      return "healthy";

    case "warning":
      return "warning";

    case "critical":
      return "critical";

    default:
      return "unknown";
  }
}


function healthLabel(
  health?: DataSourceHealthState,
): string {
  switch (health) {
    case "healthy":
      return "Healthy";

    case "warning":
      return "Warning";

    case "critical":
      return "Critical";

    default:
      return "Unknown";
  }
}


function collectionLabel(
  state?: DataSourceCollectionState,
): string {
  switch (state) {
    case "current":
      return "Current";

    case "stale":
      return "Stale";

    case "stalled":
      return "Stalled";

    case "never":
      return "Never Collected";

    default:
      return "Unknown";
  }
}


function collectionStatus(
  state?: DataSourceCollectionState,
): OperationalStatus {
  switch (state) {
    case "current":
      return "healthy";

    case "stale":
      return "warning";

    case "stalled":
      return "critical";

    default:
      return "unknown";
  }
}


/* =========================================================
   Loading
   ========================================================= */

function IssueSkeleton() {
  return (
    <div
      className="data-source-health-panel__issue data-source-health-panel__issue--loading"
      aria-hidden="true"
    >
      <div className="data-source-health-panel__skeleton-icon" />

      <div className="data-source-health-panel__skeleton-copy">
        <div className="data-source-health-panel__skeleton data-source-health-panel__skeleton--title" />

        <div className="data-source-health-panel__skeleton data-source-health-panel__skeleton--description" />

        <div className="data-source-health-panel__skeleton data-source-health-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   DataSourceHealthPanel
   ========================================================= */

export function DataSourceHealthPanel({
  health,
  loading = false,
  title = "Data Source Health",
  description = "Connectivity, collector freshness, ingestion volume, latency, failures, and data-source health.",
  onIssueSelect,
  className,
}: DataSourceHealthPanelProps) {
  const issues =
    health?.issues ??
    [];

  const classes = [
    "data-source-health-panel",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <Card className={classes.join(" ")}>
      <CardHeader
        title={title}
        description={description}
        icon={
          <RadioTower
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                health?.status ??
                healthStatus(
                  health?.health,
                )
              }
              label={
                health
                  ? healthLabel(
                      health.health,
                    )
                  : "No data"
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
      />

      <CardContent>
        <div
          className="data-source-health-panel__content"
          aria-busy={loading}
        >

          {loading && (
            <span
              className="data-source-health-panel__sr-only"
              role="status"
            >
              Loading data source health.
            </span>
          )}


          {/* =================================================
              Source Health
              ================================================= */}

          <div className="data-source-health-panel__metrics">
            <div>
              <Server
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Total Sources
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.totalSources,
                    )}
              </strong>
            </div>

            <div className="data-source-health-panel__metric--healthy">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Healthy
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.healthySources,
                    )}
              </strong>
            </div>

            <div className="data-source-health-panel__metric--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Warning
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.warningSources,
                    )}
              </strong>
            </div>

            <div className="data-source-health-panel__metric--critical">
              <XCircle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Critical
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.criticalSources,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Collection Status
              ================================================= */}

          <div className="data-source-health-panel__collection-status">
            <div>
              <span>
                Connected
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.connectedSources,
                    )}
              </strong>
            </div>

            <div>
              <span>
                Disabled
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.disabledSources,
                    )}
              </strong>
            </div>

            <div>
              <span>
                Stale
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.staleSources,
                    )}
              </strong>
            </div>

            <div>
              <span>
                Never Collected
              </span>

              <strong>
                {loading
                  ? "--"
                  : formatNumber(
                      health?.neverCollectedSources,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Ingestion
              ================================================= */}

          <div className="data-source-health-panel__section">
            <div className="data-source-health-panel__section-heading">
              <div>
                <h4>
                  Collection Throughput
                </h4>

                <span>
                  Latest known data volumes across connected collectors.
                </span>
              </div>
            </div>

            <div className="data-source-health-panel__ingestion">
              <div>
                <Gauge
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Metrics
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatNumber(
                        health?.metricsCollected,
                      )}
                </strong>
              </div>

              <div>
                <Database
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Logs
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatNumber(
                        health?.logsCollected,
                      )}
                </strong>
              </div>

              <div>
                <Activity
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Events
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatNumber(
                        health?.eventsCollected,
                      )}
                </strong>
              </div>

              <div>
                <RadioTower
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Traces
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatNumber(
                        health?.tracesCollected,
                      )}
                </strong>
              </div>

              <div>
                <Server
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Resources
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatNumber(
                        health?.resourcesDiscovered,
                      )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Collection Performance
              ================================================= */}

          <div className="data-source-health-panel__performance">
            <div>
              <Gauge
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Average Latency
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatLatency(
                        health?.averageLatencyMs,
                      )}
                </strong>
              </div>
            </div>

            <div>
              <TriangleAlert
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Error Rate
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatRate(
                        health?.errorRate,
                      )}
                </strong>
              </div>
            </div>

            <div>
              <Clock3
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Last Collection
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatTimestamp(
                        health?.lastCollectionAt,
                      )}
                </strong>
              </div>
            </div>

            <div>
              <CheckCircle2
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <span>
                  Last Success
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatTimestamp(
                        health?.lastSuccessfulCollectionAt,
                      )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Issues
              ================================================= */}

          <div className="data-source-health-panel__section">
            <div className="data-source-health-panel__section-heading">
              <div>
                <h4>
                  Collection Issues
                </h4>

                <span>
                  Sources requiring operator review because collection is stale, stalled, degraded, or failing.
                </span>
              </div>

              {!loading && (
                <strong
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  <span className="data-source-health-panel__sr-only">
                    Collection issues:{" "}
                  </span>

                  {issues.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="data-source-health-panel__issues">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <IssueSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : issues.length === 0 ? (
              health ? (
                <div className="data-source-health-panel__healthy">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No collection issues
                    </strong>

                    <span>
                      No stale, stalled, degraded, or failing data sources are currently reported.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Health data unavailable"
                  description="Data source health and collection issues will appear here when collector health data is connected."
                  icon={
                    <RadioTower
                      size={25}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )
            ) : (
              <div
                className="data-source-health-panel__issues"
                aria-label="Data source collection issues"
              >
                {issues.map((issue) => {
                  const issueHealth =
                    issue.health ??
                    "unknown";

                  const collectionState =
                    issue.collectionState ??
                    "unknown";

                  const lastTimestamp =
                    issue.lastSuccessfulCollectionAt ??
                    issue.lastAttemptAt;


                  return (
                    <button
                      key={issue.id}
                      type="button"
                      className={[
                        "data-source-health-panel__issue",
                        `data-source-health-panel__issue--${issueHealth}`,
                      ].join(" ")}
                      aria-label={[
                        issue.sourceName,
                        healthLabel(
                          issueHealth,
                        ),
                        collectionLabel(
                          collectionState,
                        ),
                        issue.message ??
                          issue.lastError,
                      ]
                        .filter(Boolean)
                        .join(", ")}
                      onClick={() =>
                        onIssueSelect?.(
                          issue,
                        )
                      }
                    >
                      <div className="data-source-health-panel__issue-icon">
                        {issueHealth ===
                        "critical" ? (
                          <XCircle
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : issueHealth ===
                          "warning" ? (
                          <TriangleAlert
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <RadioTower
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="data-source-health-panel__issue-copy">
                        <div className="data-source-health-panel__issue-heading">
                          <strong>
                            {issue.sourceName}
                          </strong>

                          <div className="data-source-health-panel__issue-status">
                            <StatusBadge
                              status={
                                issue.status ??
                                healthStatus(
                                  issueHealth,
                                )
                              }
                              label={
                                healthLabel(
                                  issueHealth,
                                )
                              }
                              size="sm"
                              showDot
                            />

                            <StatusBadge
                              status={
                                collectionStatus(
                                  collectionState,
                                )
                              }
                              label={
                                collectionLabel(
                                  collectionState,
                                )
                              }
                              size="sm"
                            />
                          </div>
                        </div>

                        <p>
                          {issue.message ??
                            issue.lastError ??
                            "Collection requires review."}
                        </p>

                        <div className="data-source-health-panel__issue-meta">
                          {issue.provider && (
                            <span>
                              Provider{" "}
                              <strong>
                                {issue.provider}
                              </strong>
                            </span>
                          )}

                          {issue.category && (
                            <span>
                              Category{" "}
                              <strong>
                                {issue.category}
                              </strong>
                            </span>
                          )}

                          <span>
                            Latency{" "}
                            <strong>
                              {formatLatency(
                                issue.collectionLatencyMs,
                              )}
                            </strong>
                          </span>

                          <span>
                            Error{" "}
                            <strong>
                              {formatRate(
                                issue.errorRate,
                              )}
                            </strong>
                          </span>

                          <span>
                            Last collection{" "}
                            <strong>
                              {formatTimestamp(
                                lastTimestamp,
                              )}
                            </strong>
                          </span>
                        </div>
                      </div>
                    </button>
                  );
                })}
              </div>
            )}
          </div>


          {/* =================================================
              Health Notice
              ================================================= */}

          {health && (
            <div className="data-source-health-panel__notice">
              <ShieldCheck
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Health reflects collector connectivity and freshness. A connected source can still be degraded if permissions, APIs, exporters, credentials, quotas, or collection pipelines prevent complete ingestion.
              </span>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default DataSourceHealthPanel;
