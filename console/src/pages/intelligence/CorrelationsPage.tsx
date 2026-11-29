import {
  Activity,
  BrainCircuit,
  CircleCheck,
  GitBranch,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  TriangleAlert,
} from "lucide-react";

import {
  useMemo,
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

import StatusCard from "@/features/dashboard/components/StatusCard";

import CorrelationExplorer from "@/features/intelligence/correlations/components/CorrelationExplorer";

import IntelligenceNavigation from "@/features/intelligence/components/IntelligenceNavigation";

import type {
  CorrelationFinding,
  CorrelationSeverity,
} from "@/features/intelligence/correlations/components/CorrelationExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./CorrelationsPage.css";


/* =========================================================
   OSHA Console
   Correlations Workspace
   ========================================================= */


/*
 * Correlation findings remain empty until OSHA's
 * intelligence and correlation services are connected.
 */
const CORRELATIONS: CorrelationFinding[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const MODEL_OPTIONS = [
  {
    value: "all",
    label: "All models",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function severityStatus(
  severity?: CorrelationSeverity,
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

    case "unknown":
    default:
      return "unknown";
  }
}


function severityLabel(
  severity?: CorrelationSeverity,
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

    case "unknown":
    default:
      return "Unknown";
  }
}


function formatValue(
  value?: number | null,
  maximumFractionDigits = 2,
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
    {
      maximumFractionDigits,
    },
  ).format(value);
}


function formatConfidence(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return `${formatValue(
    percentage,
    1,
  )}%`;
}


function displayCorrelationType(
  type?: CorrelationFinding["type"],
): string {
  switch (type) {
    case "temporal":
      return "Temporal";

    case "resource":
      return "Resource";

    case "metric":
      return "Metric";

    case "event":
      return "Event";

    case "incident":
      return "Incident";

    case "dependency":
      return "Dependency";

    case "behavioral":
      return "Behavioral";

    case "other":
    default:
      return "Other";
  }
}


/* =========================================================
   CorrelationsPage
   ========================================================= */

export function CorrelationsPage() {
  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    modelFilter,
    setModelFilter,
  ] = useState("all");

  const [
    selectedCorrelation,
    setSelectedCorrelation,
  ] = useState<CorrelationFinding | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return CORRELATIONS.reduce(
        (
          result,
          correlation,
        ) => {
          result.total += 1;

          if (
            correlation.state ===
            "active"
          ) {
            result.active += 1;
          }

          if (
            correlation.severity ===
              "critical" ||
            correlation.severity ===
              "high"
          ) {
            result.highPriority += 1;
          }

          if (
            correlation.state ===
            "confirmed"
          ) {
            result.confirmed += 1;
          }

          if (
            correlation.state ===
            "resolved"
          ) {
            result.resolved += 1;
          }

          return result;
        },
        {
          total: 0,
          active: 0,
          highPriority: 0,
          confirmed: 0,
          resolved: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="correlations-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Intelligence"
        title="Correlations"
        description="Review relationships between anomalies, events, incidents, metrics, resources, and infrastructure dependencies."
        status={
          <div className="correlations-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last finding --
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
          Intelligence Navigation
          =================================================== */}

      <IntelligenceNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="correlations-page__scope">
        <Select
          label="Source"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(
              event.target.value,
            )
          }
          options={SOURCE_OPTIONS}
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

        <Select
          label="Model"
          value={modelFilter}
          onChange={(event) =>
            setModelFilter(
              event.target.value,
            )
          }
          options={MODEL_OPTIONS}
          selectSize="sm"
        />

        <div className="correlations-page__scope-count">
          <GitBranch
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Findings
          </span>

          <strong>
            {CORRELATIONS.length === 0
              ? "--"
              : CORRELATIONS.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Finding Summary
          =================================================== */}

      <ContentSection
        title="Finding Summary"
        description="Current correlation workload and investigation state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              CORRELATIONS.length === 0
                ? "--"
                : summary.active
            }
            label="Active findings"
            icon={
              <Activity
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="High Priority"
            value={
              CORRELATIONS.length === 0
                ? "--"
                : summary.highPriority
            }
            label="Critical or high severity"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Confirmed"
            value={
              CORRELATIONS.length === 0
                ? "--"
                : summary.confirmed
            }
            label="Confirmed relationships"
            icon={
              <ShieldAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Resolved"
            value={
              CORRELATIONS.length === 0
                ? "--"
                : summary.resolved
            }
            label="Resolved findings"
            icon={
              <CircleCheck
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Correlation Explorer
          =================================================== */}

      <ContentSection
        title="Correlation Findings"
        description="Search, filter, and inspect related signals discovered by OSHA intelligence."
      >
        <CorrelationExplorer
          correlations={
            CORRELATIONS
          }
          onCorrelationSelect={
            setSelectedCorrelation
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage + Engine State
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Evidence Coverage"
              description="Signals and infrastructure entities included in correlation analysis."
              icon={
                <Network
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="correlations-page__coverage">
                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Anomalies
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Events
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Incidents
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Metric Series
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Topology Paths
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
              title="Correlation Engine"
              description="Correlation model and evaluation state."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="correlations-page__engine-state">
                <div>
                  <span>
                    Active Models
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Evaluations
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Last Evaluation
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Engine Status
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Investigation Activity
          =================================================== */}

      <ContentSection
        title="Investigation Activity"
        description="Recent confirmations, dismissals, resolutions, and correlation-review activity."
      >
        <EmptyState
          title="No correlation activity"
          description="Correlation investigation history will appear here when intelligence workflow data is connected."
          icon={
            <GitBranch
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedCorrelation !== null
        }
        title={
          selectedCorrelation?.title ??
          "Correlation Finding"
        }
        description={
          selectedCorrelation?.description
        }
        eyebrow="Correlation"
        status={
          selectedCorrelation ? (
            <StatusBadge
              status={
                selectedCorrelation.operationalStatus ??
                severityStatus(
                  selectedCorrelation.severity,
                )
              }
              label={
                severityLabel(
                  selectedCorrelation.severity,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedCorrelation(
            null,
          )
        }
      >
        {selectedCorrelation && (
          <div className="correlations-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="correlations-page__detail-summary">
              <div>
                <span>
                  Score
                </span>

                <strong>
                  {formatValue(
                    selectedCorrelation.score,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Confidence
                </span>

                <strong>
                  {formatConfidence(
                    selectedCorrelation.confidence,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  State
                </span>

                <strong>
                  {selectedCorrelation.state ??
                    "Unknown"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Finding
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Finding
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedCorrelation.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {displayCorrelationType(
                    selectedCorrelation.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detected
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedCorrelation.detectedAt}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedCorrelation.updatedAt ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Duration
                </span>

                <span className="detail-drawer__field-value">
                  {selectedCorrelation.duration ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedCorrelation.model ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Primary Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Primary Resource
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedCorrelation.primaryResourceName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedCorrelation.primaryResourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedCorrelation.primaryResourceType ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedCorrelation.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedCorrelation.environment ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Evidence
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              <div className="correlations-page__evidence-grid">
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
                    {selectedCorrelation.resourceCount ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <BrainCircuit
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Anomalies
                  </span>

                  <strong>
                    {selectedCorrelation.anomalyCount ??
                      "--"}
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
                    {selectedCorrelation.eventCount ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <ShieldAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Incidents
                  </span>

                  <strong>
                    {selectedCorrelation.incidentCount ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <GitBranch
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Evidence Items
                  </span>

                  <strong>
                    {selectedCorrelation.evidenceCount ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Interpretation Note
                --------------------------------------------- */}

            <div className="correlations-page__interpretation">
              <GitBranch
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Correlation is not causation
                </strong>

                <span>
                  This finding identifies related operational signals. Causal interpretation belongs in the Root Cause workspace and should be supported by stronger dependency, temporal, and evidence analysis.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedCorrelation.metadata &&
              Object.keys(
                selectedCorrelation.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedCorrelation.metadata,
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


export default CorrelationsPage;
