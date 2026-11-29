import {
  Activity,
  CheckCircle2,
  Clock3,
  Database,
  FileCheck2,
  FlaskConical,
  Gauge,
  GitCompareArrows,
  RefreshCw,
  ShieldCheck,
  TriangleAlert,
  XCircle,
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

import ModelNavigation from "@/features/models/components/ModelNavigation";

import ModelEvaluationPanel from "@/features/models/evaluation/components/ModelEvaluationPanel";

import type {
  ModelEvaluationGate,
  ModelEvaluationGateState,
  ModelEvaluationMetric,
  ModelEvaluationMetricState,
  ModelEvaluationRun,
  ModelEvaluationState,
  ModelEvaluationSummary,
  ModelEvaluationType,
  ModelMetricDirection,
} from "@/features/models/evaluation/components/ModelEvaluationPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelEvaluationPage.css";


/* =========================================================
   OSHA Console
   Model Evaluation Page
   ========================================================= */

/*
 * Evaluation data remains empty until model-evaluation,
 * dataset, metric, policy-gate, promotion, and audit APIs
 * are connected.
 *
 * Evaluation inputs must reference immutable model artifacts,
 * dataset versions, evaluator versions, metric definitions,
 * and policy versions.
 */
const MODEL_EVALUATION:
  ModelEvaluationSummary | undefined =
  undefined;


/* =========================================================
   Filters
   ========================================================= */

type EvaluationTypeFilter =
  | ModelEvaluationType
  | "all";


type EvaluationStateFilter =
  | ModelEvaluationState
  | "all";


const EVALUATION_TYPE_OPTIONS = [
  {
    value: "all",
    label: "All evaluation types",
  },
  {
    value: "offline",
    label: "Offline",
  },
  {
    value: "online",
    label: "Online",
  },
  {
    value: "shadow",
    label: "Shadow",
  },
  {
    value: "canary",
    label: "Canary",
  },
  {
    value: "regression",
    label: "Regression",
  },
  {
    value: "safety",
    label: "Safety",
  },
  {
    value: "governance",
    label: "Governance",
  },
  {
    value: "custom",
    label: "Custom",
  },
];


const EVALUATION_STATE_OPTIONS = [
  {
    value: "all",
    label: "All evaluation states",
  },
  {
    value: "queued",
    label: "Queued",
  },
  {
    value: "running",
    label: "Running",
  },
  {
    value: "passed",
    label: "Passed",
  },
  {
    value: "failed",
    label: "Failed",
  },
  {
    value: "blocked",
    label: "Blocked",
  },
  {
    value: "cancelled",
    label: "Cancelled",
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

function displayNumber(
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


function normalizeRatio(
  value?: number | null,
): number | null {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return null;
  }

  return Math.min(
    1,
    Math.max(0, value),
  );
}


function formatRate(
  value?: number | null,
): string {
  const ratio =
    normalizeRatio(value);

  if (ratio === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 2,
    },
  ).format(ratio);
}


function formatMetricValue(
  value?: number | null,
  unit?: string,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  if (
    unit === "%" ||
    unit === "percent"
  ) {
    return formatRate(value);
  }

  const formatted =
    new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 4,
      },
    ).format(value);

  return unit
    ? `${formatted} ${unit}`
    : formatted;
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


function evaluationTypeLabel(
  type: ModelEvaluationType,
): string {
  switch (type) {
    case "offline":
      return "Offline";

    case "online":
      return "Online";

    case "shadow":
      return "Shadow";

    case "canary":
      return "Canary";

    case "regression":
      return "Regression";

    case "safety":
      return "Safety";

    case "governance":
      return "Governance";

    default:
      return "Custom";
  }
}


function evaluationStateLabel(
  state?: ModelEvaluationState,
): string {
  switch (state) {
    case "queued":
      return "Queued";

    case "running":
      return "Running";

    case "passed":
      return "Passed";

    case "failed":
      return "Failed";

    case "blocked":
      return "Blocked";

    case "cancelled":
      return "Cancelled";

    default:
      return "Unknown";
  }
}


function evaluationStatus(
  state?: ModelEvaluationState,
): OperationalStatus {
  switch (state) {
    case "passed":
      return "healthy";

    case "queued":
    case "running":
      return "info";

    case "failed":
    case "blocked":
      return "critical";

    default:
      return "unknown";
  }
}


function metricStateLabel(
  state?: ModelEvaluationMetricState,
): string {
  switch (state) {
    case "passed":
      return "Passed";

    case "warning":
      return "Warning";

    case "failed":
      return "Failed";

    case "not-assessed":
      return "Not Assessed";

    default:
      return "Unknown";
  }
}


function metricStatus(
  state?: ModelEvaluationMetricState,
): OperationalStatus {
  switch (state) {
    case "passed":
      return "healthy";

    case "warning":
      return "warning";

    case "failed":
      return "critical";

    default:
      return "unknown";
  }
}


function gateStateLabel(
  state?: ModelEvaluationGateState,
): string {
  switch (state) {
    case "passed":
      return "Passed";

    case "warning":
      return "Warning";

    case "failed":
      return "Failed";

    case "blocked":
      return "Blocked";

    case "not-assessed":
      return "Not Assessed";

    default:
      return "Unknown";
  }
}


function gateStatus(
  state?: ModelEvaluationGateState,
): OperationalStatus {
  switch (state) {
    case "passed":
      return "healthy";

    case "warning":
      return "warning";

    case "failed":
    case "blocked":
      return "critical";

    default:
      return "unknown";
  }
}


function directionLabel(
  direction?: ModelMetricDirection,
): string {
  switch (direction) {
    case "higher-is-better":
      return "Higher is better";

    case "lower-is-better":
      return "Lower is better";

    case "range":
      return "Required range";

    default:
      return "Unknown";
  }
}


function thresholdLabel(
  metric: ModelEvaluationMetric,
): string {
  if (
    metric.direction ===
      "range" &&
    (
      metric.minimum !== undefined ||
      metric.maximum !== undefined
    )
  ) {
    return `${formatMetricValue(
      metric.minimum,
      metric.unit,
    )} to ${formatMetricValue(
      metric.maximum,
      metric.unit,
    )}`;
  }

  if (
    metric.threshold !== undefined &&
    metric.threshold !== null
  ) {
    const prefix =
      metric.direction ===
      "lower-is-better"
        ? "≤"
        : "≥";

    return `${prefix} ${formatMetricValue(
      metric.threshold,
      metric.unit,
    )}`;
  }

  return "--";
}


/* =========================================================
   ModelEvaluationPage
   ========================================================= */

export function ModelEvaluationPage() {
  const evaluations =
    MODEL_EVALUATION?.evaluations ??
    [];

  const [
    modelFilter,
    setModelFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState<EvaluationTypeFilter>(
    "all",
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<EvaluationStateFilter>(
    "all",
  );

  const [
    selectedEvaluation,
    setSelectedEvaluation,
  ] = useState<ModelEvaluationRun | null>(
    null,
  );


  const filteredEvaluations =
    useMemo(() => {
      return evaluations.filter(
        (evaluation) => {
          const state =
            evaluation.state ??
            "unknown";

          const matchesModel =
            modelFilter === "all" ||
            evaluation.modelId ===
              modelFilter;

          const matchesEnvironment =
            environmentFilter === "all" ||
            evaluation.environment ===
              environmentFilter;

          const matchesType =
            typeFilter === "all" ||
            evaluation.evaluationType ===
              typeFilter;

          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;

          return (
            matchesModel &&
            matchesEnvironment &&
            matchesType &&
            matchesState
          );
        },
      );
    }, [
      evaluations,
      modelFilter,
      environmentFilter,
      typeFilter,
      stateFilter,
    ]);


  const filteredSummary =
    useMemo<ModelEvaluationSummary | undefined>(
      () => {
        if (!MODEL_EVALUATION) {
          return undefined;
        }

        return {
          ...MODEL_EVALUATION,

          totalEvaluations:
            filteredEvaluations.length,

          passedEvaluations:
            filteredEvaluations.filter(
              (evaluation) =>
                evaluation.state ===
                "passed",
            ).length,

          failedEvaluations:
            filteredEvaluations.filter(
              (evaluation) =>
                evaluation.state ===
                "failed",
            ).length,

          runningEvaluations:
            filteredEvaluations.filter(
              (evaluation) =>
                evaluation.state ===
                "running",
            ).length,

          blockedEvaluations:
            filteredEvaluations.filter(
              (evaluation) =>
                evaluation.state ===
                "blocked",
            ).length,

          evaluations:
            filteredEvaluations,
        };
      },
      [filteredEvaluations],
    );


  const gateSummary =
    useMemo(() => {
      return filteredEvaluations.reduce(
        (
          result,
          evaluation,
        ) => {
          for (
            const gate of
            evaluation.gates ?? []
          ) {
            result.total += 1;

            if (gate.required) {
              result.required += 1;
            }

            if (
              gate.state ===
              "passed"
            ) {
              result.passed += 1;
            }

            if (
              gate.state ===
                "failed" ||
              gate.state ===
                "blocked"
            ) {
              result.failed += 1;
            }

            if (
              gate.state ===
              "warning"
            ) {
              result.warning += 1;
            }
          }

          return result;
        },
        {
          total: 0,
          required: 0,
          passed: 0,
          failed: 0,
          warning: 0,
        },
      );
    }, [filteredEvaluations]);


  const metricSummary =
    useMemo(() => {
      return filteredEvaluations.reduce(
        (
          result,
          evaluation,
        ) => {
          for (
            const metric of
            evaluation.metrics ?? []
          ) {
            result.total += 1;

            if (
              metric.state ===
              "passed"
            ) {
              result.passed += 1;
            }

            if (
              metric.state ===
              "warning"
            ) {
              result.warning += 1;
            }

            if (
              metric.state ===
              "failed"
            ) {
              result.failed += 1;
            }
          }

          return result;
        },
        {
          total: 0,
          passed: 0,
          warning: 0,
          failed: 0,
        },
      );
    }, [filteredEvaluations]);


  const selectedMetrics =
    selectedEvaluation?.metrics ??
    [];

  const selectedGates =
    selectedEvaluation?.gates ??
    [];


  return (
    <ContentArea
      size="wide"
      className="model-evaluation-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Models"
        title="Evaluation"
        description="Validate model quality, regression behavior, safety, operational performance, governance evidence, and promotion readiness against immutable datasets and policy gates."
        status={
          <div className="model-evaluation-page__header-status">
            <StatusBadge
              status={
                MODEL_EVALUATION?.status ??
                evaluationStatus(
                  MODEL_EVALUATION?.latestState,
                )
              }
              label={
                MODEL_EVALUATION
                  ? evaluationStateLabel(
                      MODEL_EVALUATION.latestState,
                    )
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last evaluation{" "}
              {formatTimestamp(
                MODEL_EVALUATION?.latestEvaluationAt,
              )}
            </span>
          </div>
        }
        actions={
          <>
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

            <Button
              variant="primary"
              size="sm"
              disabled
              leftIcon={
                <FlaskConical
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Run Evaluation
            </Button>
          </>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <ModelNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="model-evaluation-page__scope">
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

        <Select
          label="Environment"
          value={environmentFilter}
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={ENVIRONMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Evaluation Type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value as EvaluationTypeFilter,
            )
          }
          options={EVALUATION_TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="State"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as EvaluationStateFilter,
            )
          }
          options={EVALUATION_STATE_OPTIONS}
          selectSize="sm"
        />

        <div className="model-evaluation-page__scope-count">
          <FlaskConical
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Evaluations
          </span>

          <strong>
            {MODEL_EVALUATION
              ? filteredEvaluations.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Evaluation Summary"
        description="Current evaluation outcomes, active runs, failures, and required promotion gates."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Evaluations"
            value={
              MODEL_EVALUATION
                ? filteredEvaluations.length
                : "--"
            }
            label="Matching evaluation runs"
            icon={
              <FlaskConical
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Passed"
            value={
              filteredSummary
                ? displayNumber(
                    filteredSummary.passedEvaluations,
                  )
                : "--"
            }
            label="Successful evaluations"
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Running"
            value={
              filteredSummary
                ? displayNumber(
                    filteredSummary.runningEvaluations,
                  )
                : "--"
            }
            label="Active evaluation runs"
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
            title="Failed or Blocked"
            value={
              filteredSummary
                ? (
                    filteredSummary.failedEvaluations ??
                    0
                  ) +
                  (
                    filteredSummary.blockedEvaluations ??
                    0
                  )
                : "--"
            }
            label="Runs requiring review"
            icon={
              <TriangleAlert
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
          Evaluation Panel
          =================================================== */}

      <ContentSection
        title="Evaluation Evidence"
        description="Latest evaluation, candidate metrics, baseline comparison, promotion gates, and evaluation history."
      >
        <ModelEvaluationPanel
          evaluation={filteredSummary}
          onEvaluationSelect={
            setSelectedEvaluation
          }
        />
      </ContentSection>


      {/* ===================================================
          Evaluation Types
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Evaluation Types"
              description="Evaluation runs by validation method."
              icon={
                <FlaskConical
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-evaluation-page__types">
                <div>
                  <span>
                    Offline
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Online
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Regression
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Shadow / Canary
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Safety
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Governance
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Run State"
              description="Current evaluation execution state."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-evaluation-page__states">
                <div>
                  <span>
                    Queued
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Running
                  </span>

                  <strong>
                    {filteredSummary
                      ? displayNumber(
                          filteredSummary.runningEvaluations,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Passed
                  </span>

                  <strong>
                    {filteredSummary
                      ? displayNumber(
                          filteredSummary.passedEvaluations,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed / Blocked
                  </span>

                  <strong>
                    {filteredSummary
                      ? (
                          filteredSummary.failedEvaluations ??
                          0
                        ) +
                        (
                          filteredSummary.blockedEvaluations ??
                          0
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Metrics and Gates
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Metric Outcomes"
              description="Task, performance, safety, and quality metric results."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-evaluation-page__outcomes">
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
                    {MODEL_EVALUATION
                      ? displayNumber(
                          metricSummary.total,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Passed
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          metricSummary.passed,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Warnings
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          metricSummary.warning,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <XCircle
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Failed
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          metricSummary.failed,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Promotion Gates"
              description="Performance, regression, safety, and governance gates."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-evaluation-page__outcomes">
                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Required
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          gateSummary.required,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Passed
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          gateSummary.passed,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Warnings
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          gateSummary.warning,
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <XCircle
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Failed / Blocked
                  </span>

                  <strong>
                    {MODEL_EVALUATION
                      ? displayNumber(
                          gateSummary.failed,
                        )
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Dataset Evidence
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Evaluation Datasets"
              description="Immutable validation datasets used by evaluation runs."
              icon={
                <Database
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-evaluation-page__datasets">
                <div>
                  <span>
                    Datasets
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Dataset Versions
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Total Samples
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Lineage Complete
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Schema Validated
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Missing Evidence
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Version Comparison"
              description="Current promotion candidate and baseline."
              icon={
                <GitCompareArrows
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-evaluation-page__versions">
                <div>
                  <span>
                    Baseline
                  </span>

                  <strong>
                    {MODEL_EVALUATION?.baselineModelVersion
                      ? `v${MODEL_EVALUATION.baselineModelVersion}`
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Candidate
                  </span>

                  <strong>
                    {MODEL_EVALUATION?.candidateModelVersion
                      ? `v${MODEL_EVALUATION.candidateModelVersion}`
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Promotion State
                  </span>

                  <strong>
                    {MODEL_EVALUATION?.promotionState ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Evaluation
                  </span>

                  <strong>
                    {formatTimestamp(
                      MODEL_EVALUATION?.latestEvaluationAt,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Activity
          =================================================== */}

      <ContentSection
        title="Evaluation Activity"
        description="Recent evaluation runs, metric changes, regressions, gate failures, dataset updates, and promotion decisions."
      >
        <EmptyState
          title="No evaluation activity"
          description="Model evaluation and promotion activity will appear here when evaluation-event and audit data are connected."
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
          Evaluation Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedEvaluation !== null
        }
        title={
          selectedEvaluation
            ? `${selectedEvaluation.modelName} evaluation`
            : "Model Evaluation"
        }
        description={
          selectedEvaluation
            ? `${evaluationTypeLabel(
                selectedEvaluation.evaluationType,
              )} evaluation for version ${selectedEvaluation.modelVersion}.`
            : undefined
        }
        eyebrow={
          selectedEvaluation
            ? `${evaluationTypeLabel(
                selectedEvaluation.evaluationType,
              )} · ${selectedEvaluation.id}`
            : "Evaluation"
        }
        status={
          selectedEvaluation ? (
            <StatusBadge
              status={
                selectedEvaluation.status ??
                evaluationStatus(
                  selectedEvaluation.state,
                )
              }
              label={
                evaluationStateLabel(
                  selectedEvaluation.state,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedEvaluation(null)
        }
      >
        {selectedEvaluation && (
          <div className="model-evaluation-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="model-evaluation-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {evaluationStateLabel(
                    selectedEvaluation.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Samples
                </span>

                <strong>
                  {displayNumber(
                    selectedEvaluation.sampleCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Duration
                </span>

                <strong>
                  {selectedEvaluation.duration ??
                    "--"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Evaluation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evaluation
              </h3>

              <div className="model-evaluation-page__identity">
                <div className="model-evaluation-page__identity-icon">
                  <FlaskConical
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {evaluationTypeLabel(
                      selectedEvaluation.evaluationType,
                    )}
                  </span>

                  <strong>
                    {selectedEvaluation.modelName}
                  </strong>

                  <small>
                    {selectedEvaluation.id}
                    {" · "}
                    v{selectedEvaluation.modelVersion}
                  </small>
                </div>

                <StatusBadge
                  status={
                    selectedEvaluation.status ??
                    evaluationStatus(
                      selectedEvaluation.state,
                    )
                  }
                  label={
                    evaluationStateLabel(
                      selectedEvaluation.state,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Model and Runtime
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Model and Runtime
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvaluation.modelId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvaluation.modelVersion}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Evaluation Type
                </span>

                <span className="detail-drawer__field-value">
                  {evaluationTypeLabel(
                    selectedEvaluation.evaluationType,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvaluation.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Evaluator
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvaluation.evaluator ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Dataset
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evaluation Dataset
              </h3>

              <div className="model-evaluation-page__dataset-detail">
                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Dataset
                  </span>

                  <strong>
                    {selectedEvaluation.datasetName ??
                      selectedEvaluation.datasetId ??
                      "--"}
                  </strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Version
                  </span>

                  <strong>
                    {selectedEvaluation.datasetVersion ??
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
                    Samples
                  </span>

                  <strong>
                    {displayNumber(
                      selectedEvaluation.sampleCount,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Metrics
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Metrics
              </h3>

              {selectedMetrics.length ===
              0 ? (
                <span className="model-evaluation-page__unknown">
                  Evaluation metric data unavailable.
                </span>
              ) : (
                <div className="model-evaluation-page__metric-list">
                  {selectedMetrics.map(
                    (
                      metric:
                        ModelEvaluationMetric,
                    ) => (
                      <div
                        key={metric.id}
                        className={[
                          "model-evaluation-page__metric",
                          `model-evaluation-page__metric--${metric.state ?? "unknown"}`,
                        ].join(" ")}
                      >
                        <div className="model-evaluation-page__metric-heading">
                          <div>
                            <strong>
                              {metric.name}
                            </strong>

                            <span>
                              {directionLabel(
                                metric.direction,
                              )}
                            </span>
                          </div>

                          <StatusBadge
                            status={
                              metricStatus(
                                metric.state,
                              )
                            }
                            label={
                              metricStateLabel(
                                metric.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <div className="model-evaluation-page__metric-values">
                          <div>
                            <span>
                              Candidate
                            </span>

                            <strong>
                              {formatMetricValue(
                                metric.value,
                                metric.unit,
                              )}
                            </strong>
                          </div>

                          <div>
                            <span>
                              Baseline
                            </span>

                            <strong>
                              {formatMetricValue(
                                metric.baselineValue,
                                metric.unit,
                              )}
                            </strong>
                          </div>

                          <div>
                            <span>
                              Threshold
                            </span>

                            <strong>
                              {thresholdLabel(
                                metric,
                              )}
                            </strong>
                          </div>
                        </div>

                        {metric.description && (
                          <p>
                            {metric.description}
                          </p>
                        )}
                      </div>
                    ),
                  )}
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Promotion Gates
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Promotion Gates
              </h3>

              {selectedGates.length ===
              0 ? (
                <span className="model-evaluation-page__unknown">
                  Promotion gate data unavailable.
                </span>
              ) : (
                <div className="model-evaluation-page__gate-list">
                  {selectedGates.map(
                    (
                      gate:
                        ModelEvaluationGate,
                    ) => (
                      <div
                        key={gate.id}
                        className={[
                          "model-evaluation-page__gate",
                          `model-evaluation-page__gate--${gate.state ?? "unknown"}`,
                        ].join(" ")}
                      >
                        <div className="model-evaluation-page__gate-heading">
                          <div>
                            <strong>
                              {gate.name}
                            </strong>

                            <span>
                              {gate.required
                                ? "Required"
                                : "Optional"}
                            </span>
                          </div>

                          <StatusBadge
                            status={
                              gateStatus(
                                gate.state,
                              )
                            }
                            label={
                              gateStateLabel(
                                gate.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        {gate.description && (
                          <p>
                            {gate.description}
                          </p>
                        )}

                        {gate.evidence && (
                          <div className="model-evaluation-page__evidence">
                            <FileCheck2
                              size={13}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            <span>
                              {gate.evidence}
                            </span>
                          </div>
                        )}

                        <small>
                          Evaluated{" "}
                          {formatTimestamp(
                            gate.evaluatedAt,
                          )}
                        </small>
                      </div>
                    ),
                  )}
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Timing
              </h3>

              <div className="model-evaluation-page__timing">
                <div>
                  <span>
                    Started
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedEvaluation.startedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Completed
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedEvaluation.completedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Duration
                  </span>

                  <strong>
                    {selectedEvaluation.duration ??
                      "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedEvaluation.error && (
              <div className="model-evaluation-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Evaluation Error
                  </strong>

                  <span>
                    {selectedEvaluation.error}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Enforcement
                --------------------------------------------- */}

            <div className="model-evaluation-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Evaluation evidence must be immutable and reproducible
                </strong>

                <span>
                  Promotion must revalidate the exact model artifact, evaluator version, dataset identity and version, sample selection, metric definitions, thresholds, required gates, policy version, approval state, and recorded evidence. A displayed pass state alone must not authorize production deployment.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default ModelEvaluationPage;
