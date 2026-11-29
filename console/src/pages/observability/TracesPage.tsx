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

const TRACES: ObservabilityTrace[] = [];


const SERVICE_OPTIONS = [
  {
    value: "all",
    label: "All services",
  },
];


const RESOURCE_OPTIONS = [
  {
    value: "all",
    label: "All resources",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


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
        description="Inspect distributed request paths, service dependencies, span latency, errors, and end-to-end execution."
        status={
          <div className="traces-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last trace --
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled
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
          options={SERVICE_OPTIONS}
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
          options={RESOURCE_OPTIONS}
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
            ENVIRONMENT_OPTIONS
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
            {TRACES.length === 0
              ? "--"
              : TRACES.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Trace Explorer
          =================================================== */}

      <ContentSection
        title="Trace Explorer"
        description="Search and inspect distributed request execution."
      >
        <TraceExplorer
          traces={TRACES}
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
              description="Distributed tracing visibility across services and resources."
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
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Spans
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Services
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Errors
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    P95 Duration
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Trace
                  </span>

                  <strong>
                    --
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
