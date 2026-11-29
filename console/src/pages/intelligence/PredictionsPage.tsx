import {
  Activity,
  BrainCircuit,
  CircleCheck,
  Clock3,
  RefreshCw,
  Server,
  Sparkles,
  Timer,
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

import IntelligenceNavigation from "@/features/intelligence/components/IntelligenceNavigation";

import PredictionExplorer from "@/features/intelligence/predictions/components/PredictionExplorer";

import type {
  OperationalPrediction,
  PredictionSeverity,
} from "@/features/intelligence/predictions/components/PredictionExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./PredictionsPage.css";


/* =========================================================
   OSHA Console
   Predictions Workspace
   ========================================================= */


/*
 * Prediction results remain empty until OSHA's prediction
 * and model-serving layer is connected.
 */
const PREDICTIONS: OperationalPrediction[] = [];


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
  severity?: PredictionSeverity,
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
  severity?: PredictionSeverity,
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


function predictionTypeLabel(
  type?: OperationalPrediction["type"],
): string {
  switch (type) {
    case "failure":
      return "Failure";

    case "degradation":
      return "Degradation";

    case "capacity":
      return "Capacity";

    case "availability":
      return "Availability";

    case "performance":
      return "Performance";

    case "resource-pressure":
      return "Resource Pressure";

    case "incident-risk":
      return "Incident Risk";

    case "behavior":
      return "Behavior";

    default:
      return "Other";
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


function formatPercent(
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
   PredictionsPage
   ========================================================= */

export function PredictionsPage() {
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
    selectedPrediction,
    setSelectedPrediction,
  ] = useState<OperationalPrediction | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return PREDICTIONS.reduce(
        (
          result,
          prediction,
        ) => {
          result.total += 1;

          if (
            prediction.state ===
            "active"
          ) {
            result.active += 1;
          }

          if (
            prediction.severity ===
              "critical" ||
            prediction.severity ===
              "high"
          ) {
            result.highPriority += 1;
          }

          if (
            prediction.state ===
            "monitoring"
          ) {
            result.monitoring += 1;
          }

          if (
            prediction.state ===
            "confirmed"
          ) {
            result.confirmed += 1;
          }

          return result;
        },
        {
          total: 0,
          active: 0,
          highPriority: 0,
          monitoring: 0,
          confirmed: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="predictions-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Intelligence"
        title="Predictions"
        description="Review model-generated operational risks, expected outcomes, affected resources, probability, confidence, and prediction horizons."
        status={
          <div className="predictions-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last prediction --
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

      <div className="predictions-page__scope">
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

        <div className="predictions-page__scope-count">
          <Sparkles
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Predictions
          </span>

          <strong>
            {PREDICTIONS.length === 0
              ? "--"
              : PREDICTIONS.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Prediction Summary
          =================================================== */}

      <ContentSection
        title="Prediction Summary"
        description="Current predictive workload and operational risk state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              PREDICTIONS.length === 0
                ? "--"
                : summary.active
            }
            label="Active predictions"
            icon={
              <Sparkles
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
              PREDICTIONS.length === 0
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
            title="Monitoring"
            value={
              PREDICTIONS.length === 0
                ? "--"
                : summary.monitoring
            }
            label="Awaiting outcome"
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
            title="Confirmed"
            value={
              PREDICTIONS.length === 0
                ? "--"
                : summary.confirmed
            }
            label="Observed outcomes"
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
          Prediction Explorer
          =================================================== */}

      <ContentSection
        title="Operational Predictions"
        description="Search and inspect predicted infrastructure outcomes and future operational risks."
      >
        <PredictionExplorer
          predictions={PREDICTIONS}
          onPredictionSelect={
            setSelectedPrediction
          }
        />
      </ContentSection>


      {/* ===================================================
          Model Coverage + Horizons
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Prediction Coverage"
              description="Resources, models, and outcomes represented in predictive analysis."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="predictions-page__coverage">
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
                    Models
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Predictions
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Evidence Items
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Correlated Anomalies
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Evaluation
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
              title="Prediction Horizons"
              description="Current predictions grouped by time horizon."
              icon={
                <Timer
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="predictions-page__horizons">
                <div>
                  <span>
                    Next hour
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Next 6 hours
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Next 24 hours
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Next 7 days
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Outcome Tracking
          =================================================== */}

      <ContentSection
        title="Outcome Tracking"
        description="Observed results used to evaluate operational prediction quality."
      >
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Prediction Outcomes"
              description="Confirmation, expiration, dismissal, and resolution state."
              icon={
                <CircleCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="predictions-page__outcomes">
                <div>
                  <span>
                    Confirmed
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Expired
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Dismissed
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Resolved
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
              title="Model Evaluation"
              description="Prediction-model evaluation state."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="predictions-page__model-state">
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
          Prediction Activity
          =================================================== */}

      <ContentSection
        title="Prediction Activity"
        description="Recent prediction creation, confirmation, expiration, dismissal, and outcome updates."
      >
        <EmptyState
          title="No prediction activity"
          description="Prediction workflow and outcome history will appear here when intelligence data is connected."
          icon={
            <Clock3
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
          selectedPrediction !== null
        }
        title={
          selectedPrediction?.title ??
          "Operational Prediction"
        }
        description={
          selectedPrediction?.description
        }
        eyebrow="Prediction"
        status={
          selectedPrediction ? (
            <StatusBadge
              status={
                selectedPrediction.operationalStatus ??
                severityStatus(
                  selectedPrediction.severity,
                )
              }
              label={
                severityLabel(
                  selectedPrediction.severity,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedPrediction(
            null,
          )
        }
      >
        {selectedPrediction && (
          <div className="predictions-page__detail">

            {/* ---------------------------------------------
                Prediction Summary
                --------------------------------------------- */}

            <div className="predictions-page__detail-summary">
              <div>
                <span>
                  Probability
                </span>

                <strong>
                  {formatPercent(
                    selectedPrediction.probability,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Confidence
                </span>

                <strong>
                  {formatPercent(
                    selectedPrediction.confidence,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Score
                </span>

                <strong>
                  {formatValue(
                    selectedPrediction.score,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Prediction
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Prediction
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPrediction.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {predictionTypeLabel(
                    selectedPrediction.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  State
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPrediction.state ??
                    "Unknown"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Horizon
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPrediction.horizon ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Predicted For
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPrediction.predictedFor ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Expires
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPrediction.expiresAt ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Created
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPrediction.createdAt}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPrediction.model ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Affected Resource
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
                  {selectedPrediction.resourceName ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedPrediction.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPrediction.resourceType ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPrediction.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedPrediction.environment ??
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

              <div className="predictions-page__evidence">
                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Evidence Items
                  </span>

                  <strong>
                    {selectedPrediction.evidenceCount ??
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
                    Correlated Anomalies
                  </span>

                  <strong>
                    {selectedPrediction.correlatedAnomalies ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Interpretation
                --------------------------------------------- */}

            <div className="predictions-page__interpretation">
              <Sparkles
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Prediction is not certainty
                </strong>

                <span>
                  Probability, confidence, prediction horizon, model evidence, and current operational context should be reviewed together before taking action.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedPrediction.metadata &&
              Object.keys(
                selectedPrediction.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedPrediction.metadata,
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


export default PredictionsPage;
