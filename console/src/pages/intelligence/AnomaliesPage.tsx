import {
  Activity,
  BrainCircuit,
  CircleCheck,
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

import AnomalyExplorer from "@/features/intelligence/anomalies/components/AnomalyExplorer";

import IntelligenceNavigation from "@/features/intelligence/components/IntelligenceNavigation";

import type {
  AnomalyDetection,
  AnomalySeverity,
} from "@/features/intelligence/anomalies/components/AnomalyExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./AnomaliesPage.css";


/* =========================================================
   OSHA Console
   Anomalies Workspace
   ========================================================= */


/*
 * Anomaly detections remain empty until OSHA's intelligence
 * and anomaly-detection services are connected.
 */
const ANOMALIES: AnomalyDetection[] = [];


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
  severity?: AnomalySeverity,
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
  severity?: AnomalySeverity,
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


/* =========================================================
   AnomaliesPage
   ========================================================= */

export function AnomaliesPage() {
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
    selectedAnomaly,
    setSelectedAnomaly,
  ] = useState<AnomalyDetection | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return ANOMALIES.reduce(
        (
          result,
          anomaly,
        ) => {
          result.total += 1;

          if (
            anomaly.state ===
            "active"
          ) {
            result.active += 1;
          }

          if (
            anomaly.severity ===
              "critical" ||
            anomaly.severity ===
              "high"
          ) {
            result.highPriority += 1;
          }

          if (
            anomaly.state ===
            "investigating"
          ) {
            result.investigating += 1;
          }

          if (
            anomaly.state ===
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
          investigating: 0,
          resolved: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="anomalies-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Intelligence"
        title="Anomalies"
        description="Review abnormal infrastructure behavior, model confidence, affected resources, correlated signals, and detection state."
        status={
          <div className="anomalies-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last detection --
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

      <div className="anomalies-page__scope">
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

        <div className="anomalies-page__scope-count">
          <BrainCircuit
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Detections
          </span>

          <strong>
            {ANOMALIES.length === 0
              ? "--"
              : ANOMALIES.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Operational Summary
          =================================================== */}

      <ContentSection
        title="Detection Summary"
        description="Current anomaly workload and investigation state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              ANOMALIES.length === 0
                ? "--"
                : summary.active
            }
            label="Active detections"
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
              ANOMALIES.length === 0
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
            title="Investigating"
            value={
              ANOMALIES.length === 0
                ? "--"
                : summary.investigating
            }
            label="Under operator review"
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
              ANOMALIES.length === 0
                ? "--"
                : summary.resolved
            }
            label="Resolved detections"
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
          Anomaly Explorer
          =================================================== */}

      <ContentSection
        title="Anomaly Detections"
        description="Search, filter, and inspect detections generated by OSHA intelligence models."
      >
        <AnomalyExplorer
          anomalies={ANOMALIES}
          onAnomalySelect={
            setSelectedAnomaly
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage + Model State
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Detection Coverage"
              description="Anomaly visibility across monitored resources, metrics, and models."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="anomalies-page__coverage">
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
                    Metrics
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Models
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Detections
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Correlated Events
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Detection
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
              title="Detection Models"
              description="Model availability and anomaly-detection execution state."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="anomalies-page__model-state">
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
                    Model Status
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
        description="Recent anomaly acknowledgements, investigation updates, resolutions, and suppressions."
      >
        <EmptyState
          title="No anomaly activity"
          description="Anomaly investigation history will appear here when intelligence workflow data is connected."
          icon={
            <Activity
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
          selectedAnomaly !== null
        }
        title={
          selectedAnomaly?.title ??
          "Anomaly Detection"
        }
        description={
          selectedAnomaly?.description
        }
        eyebrow="Anomaly"
        status={
          selectedAnomaly ? (
            <StatusBadge
              status={
                selectedAnomaly.operationalStatus ??
                severityStatus(
                  selectedAnomaly.severity,
                )
              }
              label={
                severityLabel(
                  selectedAnomaly.severity,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedAnomaly(
            null,
          )
        }
      >
        {selectedAnomaly && (
          <div className="anomalies-page__detail">

            {/* ---------------------------------------------
                Detection Summary
                --------------------------------------------- */}

            <div className="anomalies-page__detail-summary">
              <div>
                <span>
                  Score
                </span>

                <strong>
                  {formatValue(
                    selectedAnomaly.score,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Confidence
                </span>

                <strong>
                  {formatConfidence(
                    selectedAnomaly.confidence,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  State
                </span>

                <strong>
                  {selectedAnomaly.state ??
                    "Unknown"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Detection
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Detection
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAnomaly.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Metric
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAnomaly.metric ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Detected
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAnomaly.detectedAt}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAnomaly.updatedAt ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Duration
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.duration ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAnomaly.model ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Affected Resource
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.resourceName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedAnomaly.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.resourceType ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.environment ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Correlation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Correlation
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Related Events
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.correlatedEvents ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Related Resources
                </span>

                <span className="detail-drawer__field-value">
                  {selectedAnomaly.correlatedResources ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedAnomaly.metadata &&
              Object.keys(
                selectedAnomaly.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedAnomaly.metadata,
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


export default AnomaliesPage;
