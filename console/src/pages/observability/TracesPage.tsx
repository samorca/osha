import {
  Activity,
  Network,
  RefreshCw,
  Route,
  Server,
  Timer,
} from "lucide-react";

import {
  useState,
} from "react";
import { useQuery } from "@tanstack/react-query";
import { getObservabilityFeed } from "@/services/api/endpoints";
import { filterScope, formatFeedTime, p95Duration, scopeOptions, uniqueCount } from "@/features/observability/feed";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import DetailDrawer from "@/components/layout/DetailDrawer";
import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import ObservabilityNavigation from "@/features/observability/components/ObservabilityNavigation";

import TraceExplorer from "@/features/observability/traces/components/TraceExplorer";

import type {
  ObservabilityTrace,
  TraceSpanSummary,
} from "@/features/observability/traces/components/TraceExplorer";

import "./TracesPage.css";


/* =========================================================
   OSHA Console
   Traces Workspace
   ========================================================= */

/* =========================================================
   Helpers
   ========================================================= */

function displayDuration(
  durationMs: number,
): string {
  if (
    !Number.isFinite(
      durationMs,
    )
  ) {
    return "--";
  }

  if (durationMs < 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 1,
      },
    ).format(durationMs)} ms`;
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 2,
    },
  ).format(
    durationMs / 1000,
  )} s`;
}


function statusForTrace(
  status?: ObservabilityTrace["status"],
) {
  switch (status) {
    case "ok":
      return "healthy" as const;

    case "error":
      return "critical" as const;

    case "unset":
    case "unknown":
    default:
      return "unknown" as const;
  }
}


function statusForSpan(
  status?: TraceSpanSummary["status"],
) {
  switch (status) {
    case "ok":
      return "healthy" as const;

    case "error":
      return "critical" as const;

    default:
      return "unknown" as const;
  }
}


/* =========================================================
   TracesPage
   ========================================================= */

export function TracesPage() {
  const feedQuery = useQuery({
    queryKey: ["observability", "traces"],
    queryFn: () => getObservabilityFeed("traces"),
    refetchInterval: 15_000,
    refetchIntervalInBackground: true,
  });
  const allTraces = (feedQuery.data?.items ?? []).filter((item) => item.kind === "trace");
  const [
    serviceFilter,
    setServiceFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    selectedTrace,
    setSelectedTrace,
  ] = useState<ObservabilityTrace | null>(
    null,
  );

  const traces = filterScope(allTraces, serviceFilter, resourceFilter, environmentFilter);
  const p95 = p95Duration(traces.map((trace) => trace.durationMs));

  return (
    <ContentArea
      size="wide"
      className="traces-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Observability"
        title="Traces"
        metadata="Actual OSHA API server request spans, measured latency, and errors. These are local execution traces, not cross-service distributed traces."
        status={
          <div className="traces-page__header-status">
            <StatusBadge
              status={feedQuery.isError ? "warning" : feedQuery.data ? "healthy" : "unknown"}
              label={feedQuery.isError ? "Refresh failed" : feedQuery.isFetching ? "Refreshing" : "Polling / 15s"}
              size="sm"
            />

            <span>
              Last trace {formatFeedTime(traces[0]?.timestamp)}
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={feedQuery.isFetching}
            onClick={() => void feedQuery.refetch()}
            leftIcon={
              <RefreshCw
                size={15}
                strokeWidth={1.8}
              />
            }
          >
            Refresh
          </Button>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <ObservabilityNavigation />

      {feedQuery.isError && (
        <p role="alert">
          Could not refresh traces. {feedQuery.data ? "Showing previously fetched records. " : ""}
          {feedQuery.error.message}
        </p>
      )}
      <p role="status">
        Last 24 hours; refreshes every 15 seconds. Scope and search apply to the loaded window.
        {feedQuery.data?.pagination.has_more ? " Showing the newest 500 records." : ` ${allTraces.length} records loaded.`}
      </p>

      {/* ===================================================
          Scope
          =================================================== */}

      <div className="traces-page__scope">
        <Select
          label="Service"
          value={serviceFilter}
          onChange={(event) =>
            setServiceFilter(
              event.target.value,
            )
          }
          options={scopeOptions(allTraces.map((trace) => trace.rootService), "All services")}
          selectSize="sm"
        />

        <Select
          label="Resource"
          value={resourceFilter}
          onChange={(event) =>
            setResourceFilter(
              event.target.value,
            )
          }
          options={scopeOptions(allTraces.map((trace) => trace.resource), "All resources")}
          selectSize="sm"
        />

        <Select
          label="Environment"
          value={
            environmentFilter
          }
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={
            scopeOptions(allTraces.map((trace) => trace.environment), "All environments")
          }
          selectSize="sm"
        />

        <div className="traces-page__scope-count">
          <Route
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Traces
          </span>

          <strong>
            {traces.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Trace Explorer
          =================================================== */}

      <ContentSection
        title="Trace Explorer"
        description="Search and inspect measured OSHA API server executions."
      >
        <TraceExplorer
          traces={traces}
          loading={feedQuery.isPending}
          onTraceSelect={
            setSelectedTrace
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage + Dependencies
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Trace Coverage"
              description="Coverage and latency of the scoped, loaded request traces only."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="traces-page__coverage">
                <div>
                  <span>
                    Traces
                  </span>

                  <strong>
                    {traces.length}
                  </strong>
                </div>

                <div>
                  <span>
                    Spans
                  </span>

                  <strong>
                    {traces.reduce((sum, trace) => sum + trace.spanCount, 0)}
                  </strong>
                </div>

                <div>
                  <span>
                    Services
                  </span>

                  <strong>
                    {uniqueCount(traces.map((trace) => trace.rootService))}
                  </strong>
                </div>

                <div>
                  <span>
                    Errors
                  </span>

                  <strong>
                    {traces.reduce((sum, trace) => sum + trace.errorCount, 0)}
                  </strong>
                </div>

                <div>
                  <span>
                    P95 Duration
                  </span>

                  <strong>
                    {p95 === undefined ? "--" : displayDuration(p95)}
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Trace
                  </span>

                  <strong>
                    {formatFeedTime(traces[0]?.timestamp)}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Service Dependencies"
              description="Dependencies inferred from distributed trace spans."
              icon={
                <Network
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="Trace dependency data not connected"
                description="Service and resource dependencies will appear here when distributed traces are available."
                icon={
                  <Network
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Trace Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedTrace !== null
        }
        title={
          selectedTrace?.operation ??
          "Distributed Trace"
        }
        description={
          selectedTrace?.rootService
        }
        eyebrow="Trace"
        status={
          selectedTrace ? (
            <StatusBadge
              status={
                statusForTrace(
                  selectedTrace.status,
                )
              }
              label={
                selectedTrace.status ??
                "unknown"
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedTrace(null)
        }
      >
        {selectedTrace && (
          <div className="traces-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="traces-page__detail-summary">
              <div>
                <span>
                  Duration
                </span>

                <strong>
                  {displayDuration(
                    selectedTrace.durationMs,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Spans
                </span>

                <strong>
                  {selectedTrace.spanCount ??
                    "--"}
                </strong>
              </div>

              <div>
                <span>
                  Errors
                </span>

                <strong>
                  {selectedTrace.errorCount ??
                    "--"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Context
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Trace Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Trace ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedTrace.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Timestamp
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedTrace.timestamp}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Root Service
                </span>

                <span className="detail-drawer__field-value">
                  {selectedTrace.rootService}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Operation
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedTrace.operation}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedTrace.resource ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedTrace.environment ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Span Timeline
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Spans
              </h3>

              {selectedTrace.spans &&
              selectedTrace.spans.length >
                0 ? (
                <div className="traces-page__spans">
                  {selectedTrace.spans.map(
                    (span) => (
                      <div
                        key={span.id}
                        className="traces-page__span"
                      >
                        <div className="traces-page__span-icon">
                          <Server
                            size={14}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        </div>

                        <div className="traces-page__span-content">
                          <div className="traces-page__span-heading">
                            <strong>
                              {span.service}
                            </strong>

                            <StatusBadge
                              status={
                                statusForSpan(
                                  span.status,
                                )
                              }
                              label={
                                span.status ??
                                "unknown"
                              }
                              size="sm"
                            />
                          </div>

                          <div className="traces-page__span-operation">
                            {span.operation}
                          </div>

                          <div className="traces-page__span-meta">
                            <span>
                              <Timer
                                size={11}
                                strokeWidth={1.8}
                                aria-hidden="true"
                              />

                              {displayDuration(
                                span.durationMs,
                              )}
                            </span>

                            <span className="monospace">
                              {span.id}
                            </span>
                          </div>
                        </div>
                      </div>
                    ),
                  )}
                </div>
              ) : (
                <EmptyState
                  title="No span data"
                  description="Trace spans will appear here when distributed tracing data is available."
                  icon={
                    <Route
                      size={22}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )}
            </div>


            {/* ---------------------------------------------
                Attributes
                --------------------------------------------- */}

            {selectedTrace.attributes &&
              Object.keys(
                selectedTrace.attributes,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Attributes
                </h3>

                {Object.entries(
                  selectedTrace.attributes,
                ).map(
                  ([
                    key,
                    value,
                  ]) => (
                    <div
                      key={key}
                      className="detail-drawer__field"
                    >
                      <span className="detail-drawer__field-label">
                        {key}
                      </span>

                      <span className="detail-drawer__field-value monospace">
                        {value === null
                          ? "null"
                          : String(
                              value,
                            )}
                      </span>
                    </div>
                  ),
                )}
              </div>
            )}

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default TracesPage;
