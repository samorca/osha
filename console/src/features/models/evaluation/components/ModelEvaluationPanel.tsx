import {
  CheckCircle2,
  Clock3,
  FlaskConical,
  Gauge,
  GitCompareArrows,
  PauseCircle,
  ShieldCheck,
  Sparkles,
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

import "./ModelEvaluationPanel.css";


/* =========================================================
   OSHA Console
   Model Evaluation Panel
   ========================================================= */

export type ModelEvaluationState =
  | "queued"
  | "running"
  | "passed"
  | "failed"
  | "cancelled"
  | "blocked"
  | "unknown";


export type ModelEvaluationType =
  | "offline"
  | "online"
  | "shadow"
  | "canary"
  | "regression"
  | "safety"
  | "governance"
  | "custom";


export type ModelEvaluationMetricState =
  | "passed"
  | "warning"
  | "failed"
  | "not-assessed"
  | "unknown";


export type ModelEvaluationGateState =
  | "passed"
  | "warning"
  | "failed"
  | "blocked"
  | "not-assessed"
  | "unknown";


export type ModelPromotionState =
  | "ready"
  | "review-required"
  | "blocked"
  | "not-evaluated"
  | "unknown";


export type ModelMetricDirection =
  | "higher-is-better"
  | "lower-is-better"
  | "range";


/* =========================================================
   Models
   ========================================================= */

export interface ModelEvaluationMetric {
  id: string;

  name: string;

  description?: string;

  value?: number | null;

  baselineValue?: number | null;

  threshold?: number | null;

  minimum?: number | null;

  maximum?: number | null;

  unit?: string;

  direction?: ModelMetricDirection;

  state?: ModelEvaluationMetricState;
}


export interface ModelEvaluationGate {
  id: string;

  name: string;

  description?: string;

  state?: ModelEvaluationGateState;

  required?: boolean;

  evidence?: string;

  evaluatedAt?: string;
}


export interface ModelEvaluationRun {
  id: string;

  modelId: string;

  modelName: string;

  modelVersion: string;

  evaluationType: ModelEvaluationType;

  state?: ModelEvaluationState;

  status?: OperationalStatus;

  datasetId?: string;

  datasetName?: string;

  datasetVersion?: string;

  environment?: string;

  evaluator?: string;

  sampleCount?: number | null;

  progress?: number | null;

  metrics?: ModelEvaluationMetric[];

  gates?: ModelEvaluationGate[];

  startedAt?: string;

  completedAt?: string;

  duration?: string;

  error?: string;
}


export interface ModelEvaluationSummary {
  status?: OperationalStatus;

  latestState?: ModelEvaluationState;

  promotionState?: ModelPromotionState;

  totalEvaluations?: number | null;

  passedEvaluations?: number | null;

  failedEvaluations?: number | null;

  runningEvaluations?: number | null;

  blockedEvaluations?: number | null;

  requiredGates?: number | null;

  passedGates?: number | null;

  failedGates?: number | null;

  latestEvaluationAt?: string;

  latestEvaluationId?: string;

  baselineModelVersion?: string;

  candidateModelVersion?: string;

  evaluations?: ModelEvaluationRun[];
}


export interface ModelEvaluationPanelProps {
  evaluation?: ModelEvaluationSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onEvaluationSelect?: (
    evaluation: ModelEvaluationRun,
  ) => void;

  className?: string;
}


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


function formatProgress(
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
      maximumFractionDigits: 0,
    },
  ).format(ratio);
}


function progressWidth(
  value?: number | null,
): string {
  const ratio =
    normalizeRatio(value);

  return ratio === null
    ? "0%"
    : `${ratio * 100}%`;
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
    return new Intl.NumberFormat(
      undefined,
      {
        style: "percent",
        maximumFractionDigits: 2,
      },
    ).format(
      Math.min(
        1,
        Math.max(0, value),
      ),
    );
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

    case "cancelled":
      return "Cancelled";

    case "blocked":
      return "Blocked";

    default:
      return "Unknown";
  }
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


function promotionLabel(
  state?: ModelPromotionState,
): string {
  switch (state) {
    case "ready":
      return "Ready";

    case "review-required":
      return "Review Required";

    case "blocked":
      return "Blocked";

    case "not-evaluated":
      return "Not Evaluated";

    default:
      return "Unknown";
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


function evaluationStatus(
  state?: ModelEvaluationState,
): OperationalStatus {
  switch (state) {
    case "passed":
      return "healthy";

    case "running":
    case "queued":
      return "info";

    case "failed":
    case "blocked":
      return "critical";

    default:
      return "unknown";
  }
}


function promotionStatus(
  state?: ModelPromotionState,
): OperationalStatus {
  switch (state) {
    case "ready":
      return "healthy";

    case "review-required":
      return "warning";

    case "blocked":
      return "critical";

    default:
      return "unknown";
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


/* =========================================================
   Metric Threshold
   ========================================================= */

function thresholdDescription(
  metric: ModelEvaluationMetric,
): string {
  const direction =
    metric.direction ??
    "higher-is-better";


  if (
    direction ===
      "higher-is-better" &&
    metric.threshold !== undefined &&
    metric.threshold !== null
  ) {
    return `Minimum ${formatMetricValue(
      metric.threshold,
      metric.unit,
    )}`;
  }


  if (
    direction ===
      "lower-is-better" &&
    metric.threshold !== undefined &&
    metric.threshold !== null
  ) {
    return `Maximum ${formatMetricValue(
      metric.threshold,
      metric.unit,
    )}`;
  }


  if (
    direction === "range" &&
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


  return "No threshold";
}


/* =========================================================
   Loading
   ========================================================= */

function EvaluationSkeleton() {
  return (
    <div
      className="model-evaluation-panel__evaluation model-evaluation-panel__evaluation--loading"
      aria-hidden="true"
    >
      <div className="model-evaluation-panel__skeleton-icon" />

      <div className="model-evaluation-panel__skeleton-copy">
        <div className="model-evaluation-panel__skeleton model-evaluation-panel__skeleton--title" />

        <div className="model-evaluation-panel__skeleton model-evaluation-panel__skeleton--description" />

        <div className="model-evaluation-panel__skeleton model-evaluation-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   ModelEvaluationPanel
   ========================================================= */

export function ModelEvaluationPanel({
  evaluation,
  loading = false,
  title = "Model Evaluation",
  description = "Validation results, evaluation metrics, regression checks, safety gates, governance evidence, and promotion readiness.",
  onEvaluationSelect,
  className,
}: ModelEvaluationPanelProps) {
  const evaluations =
    evaluation?.evaluations ??
    [];

  const latestEvaluation =
    evaluations[0];

  const metrics =
    latestEvaluation?.metrics ??
    [];

  const gates =
    latestEvaluation?.gates ??
    [];


  const classes = [
    "model-evaluation-panel",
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
          <FlaskConical
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                evaluation?.status ??
                evaluationStatus(
                  evaluation?.latestState,
                )
              }
              label={
                evaluation
                  ? evaluationStateLabel(
                      evaluation.latestState,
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
          className="model-evaluation-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="model-evaluation-panel__sr-only"
              role="status"
            >
              Loading model evaluation data.
            </span>
          )}


          {/* =================================================
              Promotion
              ================================================= */}

          <div
            className={[
              "model-evaluation-panel__promotion",
              `model-evaluation-panel__promotion--${evaluation?.promotionState ?? "unknown"}`,
            ].join(" ")}
          >
            <div className="model-evaluation-panel__promotion-icon">
              {evaluation?.promotionState ===
              "ready" ? (
                <CheckCircle2
                  size={23}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              ) : evaluation?.promotionState ===
                "blocked" ? (
                <XCircle
                  size={23}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              ) : (
                <TriangleAlert
                  size={23}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              )}
            </div>

            <div className="model-evaluation-panel__promotion-copy">
              <span>
                Promotion Readiness
              </span>

              <strong>
                {promotionLabel(
                  evaluation?.promotionState,
                )}
              </strong>

            </div>

            <StatusBadge
              status={
                promotionStatus(
                  evaluation?.promotionState,
                )
              }
              label={
                promotionLabel(
                  evaluation?.promotionState,
                )
              }
              size="sm"
            />
          </div>


          {/* =================================================
              Summary
              ================================================= */}

          <div className="model-evaluation-panel__metrics-summary">
            <div>
              <FlaskConical
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Evaluations
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      evaluation?.totalEvaluations,
                    )}
              </strong>
            </div>

            <div className="model-evaluation-panel__summary--passed">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Passed
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      evaluation?.passedEvaluations,
                    )}
              </strong>
            </div>

            <div className="model-evaluation-panel__summary--failed">
              <XCircle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Failed
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      evaluation?.failedEvaluations,
                    )}
              </strong>
            </div>

            <div>
              <Clock3
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Running
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      evaluation?.runningEvaluations,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Version Comparison
              ================================================= */}

          <div className="model-evaluation-panel__versions">
            <div>
              <span>
                Baseline
              </span>

              <strong>
                {evaluation?.baselineModelVersion
                  ? `v${evaluation.baselineModelVersion}`
                  : "--"}
              </strong>
            </div>

            <GitCompareArrows
              size={18}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <div>
              <span>
                Candidate
              </span>

              <strong>
                {evaluation?.candidateModelVersion
                  ? `v${evaluation.candidateModelVersion}`
                  : "--"}
              </strong>
            </div>

            <div className="model-evaluation-panel__version-meta">
              <span>
                Latest Evaluation
              </span>

              <strong>
                {formatTimestamp(
                  evaluation?.latestEvaluationAt,
                )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Latest Evaluation
              ================================================= */}

          <div className="model-evaluation-panel__section">
            <div className="model-evaluation-panel__section-heading">
              <div>
                <h4>
                  Latest Evaluation
                </h4>

                <span>
                  Most recent evaluation run for the candidate model.
                </span>
              </div>
            </div>


            {loading ? (
              <EvaluationSkeleton />
            ) : !latestEvaluation ? (
              <EmptyState
                title="No model evaluations"
                description="Evaluation runs will appear here when the model evaluation service is connected."
                icon={
                  <FlaskConical
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <button
                type="button"
                className={[
                  "model-evaluation-panel__evaluation",
                  `model-evaluation-panel__evaluation--${latestEvaluation.state ?? "unknown"}`,
                ].join(" ")}
                aria-label={[
                  latestEvaluation.modelName,
                  `version ${latestEvaluation.modelVersion}`,
                  evaluationTypeLabel(
                    latestEvaluation.evaluationType,
                  ),
                  evaluationStateLabel(
                    latestEvaluation.state,
                  ),
                ].join(", ")}
                onClick={() =>
                  onEvaluationSelect?.(
                    latestEvaluation,
                  )
                }
              >
                <div className="model-evaluation-panel__evaluation-icon">
                  {latestEvaluation.state ===
                  "passed" ? (
                    <CheckCircle2
                      size={17}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : latestEvaluation.state ===
                      "failed" ||
                    latestEvaluation.state ===
                      "blocked" ? (
                    <XCircle
                      size={17}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : latestEvaluation.state ===
                    "cancelled" ? (
                    <PauseCircle
                      size={17}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  ) : (
                    <FlaskConical
                      size={17}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />
                  )}
                </div>

                <div className="model-evaluation-panel__evaluation-copy">
                  <div className="model-evaluation-panel__evaluation-heading">
                    <div>
                      <span>
                        {evaluationTypeLabel(
                          latestEvaluation.evaluationType,
                        )}
                      </span>

                      <strong>
                        {latestEvaluation.modelName}
                        {" · "}
                        v{latestEvaluation.modelVersion}
                      </strong>
                    </div>

                    <StatusBadge
                      status={
                        latestEvaluation.status ??
                        evaluationStatus(
                          latestEvaluation.state,
                        )
                      }
                      label={
                        evaluationStateLabel(
                          latestEvaluation.state,
                        )
                      }
                      size="sm"
                      showDot
                    />
                  </div>

                  <div className="model-evaluation-panel__evaluation-meta">
                    <span>
                      Evaluation{" "}
                      <strong>
                        {latestEvaluation.id}
                      </strong>
                    </span>

                    {latestEvaluation.datasetName ||
                    latestEvaluation.datasetId ? (
                      <span>
                        Dataset{" "}
                        <strong>
                          {latestEvaluation.datasetName ??
                            latestEvaluation.datasetId}
                        </strong>
                      </span>
                    ) : null}

                    <span>
                      Samples{" "}
                      <strong>
                        {displayNumber(
                          latestEvaluation.sampleCount,
                        )}
                      </strong>
                    </span>

                    {latestEvaluation.duration && (
                      <span>
                        Duration{" "}
                        <strong>
                          {latestEvaluation.duration}
                        </strong>
                      </span>
                    )}
                  </div>

                  <div className="model-evaluation-panel__progress">
                    <div className="model-evaluation-panel__progress-heading">
                      <span>
                        Progress
                      </span>

                      <strong>
                        {formatProgress(
                          latestEvaluation.progress,
                        )}
                      </strong>
                    </div>

                    <div
                      className="model-evaluation-panel__progress-track"
                      role="progressbar"
                      aria-label="Evaluation progress"
                      aria-valuemin={0}
                      aria-valuemax={100}
                      aria-valuenow={
                        normalizeRatio(
                          latestEvaluation.progress,
                        ) !== null
                          ? Math.round(
                              (
                                normalizeRatio(
                                  latestEvaluation.progress,
                                ) ??
                                0
                              ) * 100,
                            )
                          : undefined
                      }
                    >
                      <div
                        className="model-evaluation-panel__progress-value"
                        style={{
                          width:
                            progressWidth(
                              latestEvaluation.progress,
                            ),
                        }}
                      />
                    </div>
                  </div>
                </div>
              </button>
            )}
          </div>


          {/* =================================================
              Evaluation Metrics
              ================================================= */}

          <div className="model-evaluation-panel__section">
            <div className="model-evaluation-panel__section-heading">
              <div>
                <h4>
                  Evaluation Metrics
                </h4>

                <span>
                  Candidate performance compared with configured thresholds and baseline values.
                </span>
              </div>

              {!loading && (
                <strong>
                  {metrics.length}
                </strong>
              )}
            </div>


            {!loading &&
            metrics.length === 0 ? (
              <EmptyState
                title="No evaluation metrics"
                description="Accuracy, precision, recall, F1, error, latency, safety, quality, or task-specific metrics will appear here when evaluation evidence is available."
                icon={
                  <Gauge
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="model-evaluation-panel__metric-grid">
                {metrics.map(
                  (metric) => (
                    <div
                      key={metric.id}
                      className={[
                        "model-evaluation-panel__metric",
                        `model-evaluation-panel__metric--${metric.state ?? "unknown"}`,
                      ].join(" ")}
                    >
                      <div className="model-evaluation-panel__metric-heading">
                        <div>
                          <strong>
                            {metric.name}
                          </strong>

                          {metric.description && (
                            <span>
                              {metric.description}
                            </span>
                          )}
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

                      <div className="model-evaluation-panel__metric-values">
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
                      </div>

                      <div className="model-evaluation-panel__threshold">
                        <span>
                          Threshold
                        </span>

                        <strong>
                          {thresholdDescription(
                            metric,
                          )}
                        </strong>
                      </div>
                    </div>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Gates
              ================================================= */}

          <div className="model-evaluation-panel__section">
            <div className="model-evaluation-panel__section-heading">
              <div>
                <h4>
                  Promotion Gates
                </h4>

                <span>
                  Required performance, regression, safety, and governance checks.
                </span>
              </div>

              {!loading && (
                <strong>
                  {displayNumber(
                    evaluation?.passedGates,
                  )}
                  {" / "}
                  {displayNumber(
                    evaluation?.requiredGates,
                  )}
                </strong>
              )}
            </div>


            {!loading &&
            gates.length === 0 ? (
              <EmptyState
                title="No promotion gates"
                description="Performance, regression, safety, bias, explainability, and governance gates will appear here when policy evaluation is connected."
                icon={
                  <ShieldCheck
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : !loading ? (
              <div className="model-evaluation-panel__gates">
                {gates.map(
                  (gate) => (
                    <div
                      key={gate.id}
                      className={[
                        "model-evaluation-panel__gate",
                        `model-evaluation-panel__gate--${gate.state ?? "unknown"}`,
                      ].join(" ")}
                    >
                      <div className="model-evaluation-panel__gate-icon">
                        {gate.state ===
                        "passed" ? (
                          <CheckCircle2
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : gate.state ===
                            "failed" ||
                          gate.state ===
                            "blocked" ? (
                          <XCircle
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <TriangleAlert
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="model-evaluation-panel__gate-copy">
                        <div className="model-evaluation-panel__gate-heading">
                          <div>
                            <strong>
                              {gate.name}
                            </strong>

                            {gate.required && (
                              <span>
                                Required
                              </span>
                            )}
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
                          <div className="model-evaluation-panel__evidence">
                            <Sparkles
                              size={12}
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
                    </div>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Evaluation History
              ================================================= */}

          <div className="model-evaluation-panel__section">
            <div className="model-evaluation-panel__section-heading">
              <div>
                <h4>
                  Evaluation History
                </h4>

                <span>
                  Recent validation, regression, online, shadow, canary, safety, and governance evaluations.
                </span>
              </div>

              {!loading && (
                <strong>
                  {evaluations.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="model-evaluation-panel__history">
                {Array.from({
                  length: 3,
                }).map(
                  (_, index) => (
                    <EvaluationSkeleton
                      key={index}
                    />
                  ),
                )}
              </div>
            ) : evaluations.length ===
              0 ? null : (
              <div className="model-evaluation-panel__history">
                {evaluations.map(
                  (run) => (
                    <button
                      key={run.id}
                      type="button"
                      className={[
                        "model-evaluation-panel__history-item",
                        `model-evaluation-panel__history-item--${run.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onEvaluationSelect?.(
                          run,
                        )
                      }
                      aria-label={[
                        evaluationTypeLabel(
                          run.evaluationType,
                        ),
                        run.modelName,
                        `version ${run.modelVersion}`,
                        evaluationStateLabel(
                          run.state,
                        ),
                      ].join(", ")}
                    >
                      <div>
                        <span>
                          {evaluationTypeLabel(
                            run.evaluationType,
                          )}
                        </span>

                        <strong>
                          {run.modelName}
                          {" · "}
                          v{run.modelVersion}
                        </strong>
                      </div>

                      <div>
                        <span>
                          Dataset
                        </span>

                        <strong>
                          {run.datasetName ??
                            run.datasetId ??
                            "--"}
                        </strong>
                      </div>

                      <div>
                        <span>
                          Samples
                        </span>

                        <strong>
                          {displayNumber(
                            run.sampleCount,
                          )}
                        </strong>
                      </div>

                      <StatusBadge
                        status={
                          run.status ??
                          evaluationStatus(
                            run.state,
                          )
                        }
                        label={
                          evaluationStateLabel(
                            run.state,
                          )
                        }
                        size="sm"
                      />

                      <span className="model-evaluation-panel__history-time">
                        {formatTimestamp(
                          run.completedAt ??
                            run.startedAt,
                        )}
                      </span>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Error
              ================================================= */}

          {latestEvaluation?.error && (
            <div className="model-evaluation-panel__error">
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
                  {latestEvaluation.error}
                </span>
              </div>
            </div>
          )}


          {/* =================================================
              Notice
              ================================================= */}

          {evaluation && (
            <div className="model-evaluation-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Promotion gates must be server-enforced
                </strong>

                <span>
                  Production promotion should revalidate the exact model artifact, version, evaluation dataset, required metric thresholds, regression results, safety checks, governance evidence, and approval state. UI status alone must not authorize deployment.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default ModelEvaluationPanel;
