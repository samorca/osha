import {
  Activity,
  BrainCircuit,
  CheckCircle2,
  ChevronRight,
  CircleOff,
  Clock3,
  GitBranch,
  Languages,
  PauseCircle,
  Rocket,
  Search as SearchIcon,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import type {
  LucideIcon,
} from "lucide-react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelRegistryExplorer.css";


/* =========================================================
   OSHA Console
   Model Registry Explorer
   ========================================================= */

export type RegisteredModelType =
  | "anomaly-detection"
  | "forecasting"
  | "classification"
  | "correlation"
  | "root-cause"
  | "embedding"
  | "large-language-model"
  | "ranking"
  | "regression"
  | "clustering"
  | "custom";


export type RegisteredModelState =
  | "draft"
  | "validated"
  | "approved"
  | "deployed"
  | "paused"
  | "deprecated"
  | "archived"
  | "blocked"
  | "unknown";


export type RegisteredModelRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type ModelFramework =
  | "pytorch"
  | "tensorflow"
  | "scikit-learn"
  | "xgboost"
  | "lightgbm"
  | "onnx"
  | "hugging-face"
  | "openai"
  | "azure-openai"
  | "custom"
  | "unknown";


export type ModelTask =
  | "detect"
  | "predict"
  | "classify"
  | "correlate"
  | "diagnose"
  | "embed"
  | "generate"
  | "rank"
  | "cluster"
  | "other";


export type ModelGovernanceState =
  | "compliant"
  | "review-required"
  | "non-compliant"
  | "not-assessed"
  | "unknown";


export interface RegisteredModelMetric {
  name: string;

  value: number;

  unit?: string;
}


export interface RegisteredModel {
  id: string;

  name: string;

  description?: string;

  version: string;

  type: RegisteredModelType;

  task?: ModelTask;

  state?: RegisteredModelState;

  risk?: RegisteredModelRisk;

  status?: OperationalStatus;

  framework?: ModelFramework;

  provider?: string;

  ownerTeam?: string;

  environment?: string;

  artifactUri?: string;

  sourceRepository?: string;

  sourceRevision?: string;

  datasetId?: string;

  datasetVersion?: string;

  featureSet?: string;

  parameterCount?: number | null;

  artifactSizeBytes?: number | null;

  deploymentCount?: number | null;

  activeDeploymentCount?: number | null;

  evaluationCount?: number | null;

  latestEvaluationScore?: number | null;

  latestEvaluationAt?: string;

  inferenceCount?: number | null;

  governanceState?: ModelGovernanceState;

  approvalRequired?: boolean;

  explainabilityAvailable?: boolean;

  biasAssessmentCompleted?: boolean;

  humanReviewRequired?: boolean;

  metrics?: RegisteredModelMetric[];

  createdAt?: string;

  updatedAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


type ModelTypeFilter =
  | RegisteredModelType
  | "all";


type ModelStateFilter =
  | RegisteredModelState
  | "all";


type ModelRiskFilter =
  | RegisteredModelRisk
  | "all";


type ModelGovernanceFilter =
  | ModelGovernanceState
  | "all";


type ModelRegistryOrder =
  | "updated"
  | "name"
  | "risk"
  | "evaluation"
  | "deployments";


export interface ModelRegistryExplorerProps {
  models?: RegisteredModel[];

  loading?: boolean;

  initialType?: ModelTypeFilter;

  initialState?: ModelStateFilter;

  onModelSelect?: (
    model: RegisteredModel,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All model types",
  },
  {
    value: "anomaly-detection",
    label: "Anomaly Detection",
  },
  {
    value: "forecasting",
    label: "Forecasting",
  },
  {
    value: "classification",
    label: "Classification",
  },
  {
    value: "correlation",
    label: "Correlation",
  },
  {
    value: "root-cause",
    label: "Root Cause",
  },
  {
    value: "embedding",
    label: "Embedding",
  },
  {
    value: "large-language-model",
    label: "Large Language Model",
  },
  {
    value: "ranking",
    label: "Ranking",
  },
  {
    value: "regression",
    label: "Regression",
  },
  {
    value: "clustering",
    label: "Clustering",
  },
  {
    value: "custom",
    label: "Custom",
  },
];


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All lifecycle states",
  },
  {
    value: "draft",
    label: "Draft",
  },
  {
    value: "validated",
    label: "Validated",
  },
  {
    value: "approved",
    label: "Approved",
  },
  {
    value: "deployed",
    label: "Deployed",
  },
  {
    value: "paused",
    label: "Paused",
  },
  {
    value: "deprecated",
    label: "Deprecated",
  },
  {
    value: "archived",
    label: "Archived",
  },
  {
    value: "blocked",
    label: "Blocked",
  },
];


const RISK_OPTIONS = [
  {
    value: "all",
    label: "All risk levels",
  },
  {
    value: "critical",
    label: "Critical",
  },
  {
    value: "high",
    label: "High",
  },
  {
    value: "medium",
    label: "Medium",
  },
  {
    value: "low",
    label: "Low",
  },
  {
    value: "minimal",
    label: "Minimal",
  },
];


const GOVERNANCE_OPTIONS = [
  {
    value: "all",
    label: "All governance states",
  },
  {
    value: "compliant",
    label: "Compliant",
  },
  {
    value: "review-required",
    label: "Review Required",
  },
  {
    value: "non-compliant",
    label: "Non-Compliant",
  },
  {
    value: "not-assessed",
    label: "Not Assessed",
  },
];


const ORDER_OPTIONS = [
  {
    value: "updated",
    label: "Recently updated",
  },
  {
    value: "name",
    label: "Model name",
  },
  {
    value: "risk",
    label: "Highest risk",
  },
  {
    value: "evaluation",
    label: "Highest evaluation score",
  },
  {
    value: "deployments",
    label: "Most deployments",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

const RISK_PRIORITY:
  Record<
    RegisteredModelRisk,
    number
  > = {
    critical: 5,
    high: 4,
    medium: 3,
    low: 2,
    minimal: 1,
    unknown: 0,
  };


function typeLabel(
  type: RegisteredModelType,
): string {
  switch (type) {
    case "anomaly-detection":
      return "Anomaly Detection";

    case "forecasting":
      return "Forecasting";

    case "classification":
      return "Classification";

    case "correlation":
      return "Correlation";

    case "root-cause":
      return "Root Cause";

    case "embedding":
      return "Embedding";

    case "large-language-model":
      return "Large Language Model";

    case "ranking":
      return "Ranking";

    case "regression":
      return "Regression";

    case "clustering":
      return "Clustering";

    default:
      return "Custom";
  }
}


function stateLabel(
  state?: RegisteredModelState,
): string {
  switch (state) {
    case "draft":
      return "Draft";

    case "validated":
      return "Validated";

    case "approved":
      return "Approved";

    case "deployed":
      return "Deployed";

    case "paused":
      return "Paused";

    case "deprecated":
      return "Deprecated";

    case "archived":
      return "Archived";

    case "blocked":
      return "Blocked";

    default:
      return "Unknown";
  }
}


function riskLabel(
  risk?: RegisteredModelRisk,
): string {
  switch (risk) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "minimal":
      return "Minimal";

    default:
      return "Unknown";
  }
}


function governanceLabel(
  state?: ModelGovernanceState,
): string {
  switch (state) {
    case "compliant":
      return "Compliant";

    case "review-required":
      return "Review Required";

    case "non-compliant":
      return "Non-Compliant";

    case "not-assessed":
      return "Not Assessed";

    default:
      return "Unknown";
  }
}


function frameworkLabel(
  framework?: ModelFramework,
): string {
  switch (framework) {
    case "pytorch":
      return "PyTorch";

    case "tensorflow":
      return "TensorFlow";

    case "scikit-learn":
      return "scikit-learn";

    case "xgboost":
      return "XGBoost";

    case "lightgbm":
      return "LightGBM";

    case "onnx":
      return "ONNX";

    case "hugging-face":
      return "Hugging Face";

    case "openai":
      return "OpenAI";

    case "azure-openai":
      return "Azure OpenAI";

    case "custom":
      return "Custom";

    default:
      return "Unknown";
  }
}


function riskStatus(
  risk?: RegisteredModelRisk,
): OperationalStatus {
  switch (risk) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "minimal":
      return "info";

    default:
      return "unknown";
  }
}


function governanceStatus(
  state?: ModelGovernanceState,
): OperationalStatus {
  switch (state) {
    case "compliant":
      return "healthy";

    case "review-required":
      return "warning";

    case "non-compliant":
      return "critical";

    default:
      return "unknown";
  }
}


function iconForType(
  type: RegisteredModelType,
): LucideIcon {
  switch (type) {
    case "anomaly-detection":
      return Activity;

    case "forecasting":
      return Clock3;

    case "classification":
      return GitBranch;

    case "correlation":
      return Sparkles;

    case "root-cause":
      return BrainCircuit;

    case "embedding":
      return Languages;

    case "large-language-model":
      return BrainCircuit;

    case "ranking":
      return GitBranch;

    case "regression":
      return Activity;

    case "clustering":
      return Sparkles;

    default:
      return BrainCircuit;
  }
}


function stateIcon(
  state?: RegisteredModelState,
): LucideIcon {
  switch (state) {
    case "validated":
    case "approved":
      return CheckCircle2;

    case "deployed":
      return Rocket;

    case "paused":
      return PauseCircle;

    case "blocked":
      return TriangleAlert;

    case "deprecated":
    case "archived":
      return CircleOff;

    default:
      return BrainCircuit;
  }
}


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


/*
 * Evaluation scores use a 0..1 API contract.
 */
function formatScore(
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


function scoreWidth(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "0%";
  }

  return `${Math.min(
    1,
    Math.max(0, value),
  ) * 100}%`;
}


function formatBytes(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const units = [
    "B",
    "KB",
    "MB",
    "GB",
    "TB",
  ];

  let size =
    Math.max(0, value);

  let index = 0;


  while (
    size >= 1024 &&
    index < units.length - 1
  ) {
    size /= 1024;
    index += 1;
  }


  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits:
        index === 0
          ? 0
          : 2,
    },
  ).format(size)} ${units[index]}`;
}


function timestampValue(
  value?: string,
): number {
  if (!value) {
    return 0;
  }

  const timestamp =
    new Date(value).getTime();

  return Number.isFinite(
    timestamp,
  )
    ? timestamp
    : 0;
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
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function sortableNumber(
  value?: number | null,
  fallback = -1,
): number {
  return (
    value !== undefined &&
    value !== null &&
    Number.isFinite(value)
  )
    ? value
    : fallback;
}


/* =========================================================
   Loading
   ========================================================= */

function ModelSkeleton() {
  return (
    <div
      className="model-registry-explorer__item model-registry-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="model-registry-explorer__skeleton-icon" />

      <div className="model-registry-explorer__skeleton-copy">
        <div className="model-registry-explorer__skeleton model-registry-explorer__skeleton--title" />

        <div className="model-registry-explorer__skeleton model-registry-explorer__skeleton--description" />

        <div className="model-registry-explorer__skeleton model-registry-explorer__skeleton--metadata" />
      </div>

      <div className="model-registry-explorer__skeleton model-registry-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   ModelRegistryExplorer
   ========================================================= */

export function ModelRegistryExplorer({
  models = [],
  loading = false,
  initialType = "all",
  initialState = "all",
  onModelSelect,
  className,
}: ModelRegistryExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState<ModelTypeFilter>(
    initialType,
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState<ModelStateFilter>(
    initialState,
  );

  const [
    riskFilter,
    setRiskFilter,
  ] = useState<ModelRiskFilter>(
    "all",
  );

  const [
    governanceFilter,
    setGovernanceFilter,
  ] = useState<ModelGovernanceFilter>(
    "all",
  );

  const [
    order,
    setOrder,
  ] = useState<ModelRegistryOrder>(
    "updated",
  );


  const filteredModels =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...models]
        .filter((model) => {
          const state =
            model.state ??
            "unknown";

          const risk =
            model.risk ??
            "unknown";

          const governance =
            model.governanceState ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            model.type ===
              typeFilter;


          const matchesState =
            stateFilter === "all" ||
            state ===
              stateFilter;


          const matchesRisk =
            riskFilter === "all" ||
            risk ===
              riskFilter;


          const matchesGovernance =
            governanceFilter === "all" ||
            governance ===
              governanceFilter;


          const matchesSearch =
            search.length === 0 ||
            model.id
              .toLowerCase()
              .includes(search) ||
            model.name
              .toLowerCase()
              .includes(search) ||
            model.version
              .toLowerCase()
              .includes(search) ||
            model.description
              ?.toLowerCase()
              .includes(search) ||
            model.provider
              ?.toLowerCase()
              .includes(search) ||
            model.ownerTeam
              ?.toLowerCase()
              .includes(search) ||
            model.environment
              ?.toLowerCase()
              .includes(search) ||
            model.datasetId
              ?.toLowerCase()
              .includes(search) ||
            model.featureSet
              ?.toLowerCase()
              .includes(search) ||
            model.sourceRepository
              ?.toLowerCase()
              .includes(search);


          return (
            matchesType &&
            matchesState &&
            matchesRisk &&
            matchesGovernance &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "name") {
            return left.name.localeCompare(
              right.name,
            );
          }


          if (order === "risk") {
            return (
              RISK_PRIORITY[
                right.risk ??
                  "unknown"
              ] -
              RISK_PRIORITY[
                left.risk ??
                  "unknown"
              ]
            );
          }


          if (order === "evaluation") {
            return (
              sortableNumber(
                right.latestEvaluationScore,
              ) -
              sortableNumber(
                left.latestEvaluationScore,
              )
            );
          }


          if (order === "deployments") {
            return (
              sortableNumber(
                right.activeDeploymentCount,
              ) -
              sortableNumber(
                left.activeDeploymentCount,
              )
            );
          }


          return (
            timestampValue(
              right.updatedAt,
            ) -
            timestampValue(
              left.updatedAt,
            )
          );
        });
    }, [
      models,
      query,
      typeFilter,
      stateFilter,
      riskFilter,
      governanceFilter,
      order,
    ]);


  const classes = [
    "model-registry-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div
      className={classes.join(" ")}
      aria-busy={loading}
    >
      {loading && (
        <span
          className="model-registry-explorer__sr-only"
          role="status"
        >
          Loading registered models.
        </span>
      )}


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="model-registry-explorer__controls">
        <div className="model-registry-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search models, versions, providers, teams, datasets, feature sets, or repositories..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Model type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value as ModelTypeFilter,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Model lifecycle state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as ModelStateFilter,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Model risk"
          value={riskFilter}
          onChange={(event) =>
            setRiskFilter(
              event.target.value as ModelRiskFilter,
            )
          }
          options={RISK_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Model governance state"
          value={governanceFilter}
          onChange={(event) =>
            setGovernanceFilter(
              event.target.value as ModelGovernanceFilter,
            )
          }
          options={GOVERNANCE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Model ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value as ModelRegistryOrder,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div
          className="model-registry-explorer__context"
          role="status"
          aria-live="polite"
          aria-atomic="true"
        >
          <SearchIcon
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <strong>
            <span className="model-registry-explorer__sr-only">
              Matching models:{" "}
            </span>

            {loading
              ? "Loading"
              : filteredModels.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Visual Header
          =================================================== */}

      <div
        className="model-registry-explorer__header"
        aria-hidden="true"
      >
        <span>Model</span>
        <span>Framework</span>
        <span>State</span>
        <span>Risk</span>
        <span>Governance</span>
        <span>Deployments</span>
        <span>Evaluation</span>
        <span>Updated</span>
        <span />
      </div>


      {/* ===================================================
          Registry
          =================================================== */}

      <div
        className="model-registry-explorer__list"
        aria-label="Registered models"
      >
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <ModelSkeleton
              key={index}
            />
          ))
        ) : filteredModels.length ===
          0 ? (
          <div className="model-registry-explorer__empty">
            <EmptyState
              title={
                models.length === 0
                  ? "No registered models"
                  : "No matching models"
              }
              description={
                models.length === 0
                  ? "Anomaly detection, forecasting, classification, correlation, root-cause, embedding, ranking, and language models will appear here when the registry is connected."
                  : "No registered models match the current search and filter selection."
              }
              icon={
                <BrainCircuit
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredModels.map(
            (model) => {
              const ModelIcon =
                iconForType(
                  model.type,
                );

              const StateIcon =
                stateIcon(
                  model.state,
                );

              const state =
                model.state ??
                "unknown";

              const risk =
                model.risk ??
                "unknown";

              const governance =
                model.governanceState ??
                "unknown";


              return (
                <button
                  key={`${model.id}:${model.version}`}
                  type="button"
                  className="model-registry-explorer__item"
                  aria-label={[
                    model.name,
                    `version ${model.version}`,
                    typeLabel(
                      model.type,
                    ),
                    stateLabel(state),
                    `${riskLabel(
                      risk,
                    )} risk`,
                    governanceLabel(
                      governance,
                    ),
                  ].join(", ")}
                  onClick={() =>
                    onModelSelect?.(
                      model,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Identity
                      ---------------------------------------- */}

                  <div className="model-registry-explorer__identity">
                    <div
                      className={[
                        "model-registry-explorer__icon",
                        `model-registry-explorer__icon--${model.type}`,
                      ].join(" ")}
                    >
                      <ModelIcon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="model-registry-explorer__identity-copy">
                      <div className="model-registry-explorer__title-row">
                        <span className="model-registry-explorer__version">
                          v{model.version}
                        </span>

                        <strong>
                          {model.name}
                        </strong>
                      </div>

                      <span className="model-registry-explorer__description">
                        {model.description ??
                          typeLabel(
                            model.type,
                          )}
                      </span>

                      <div className="model-registry-explorer__identity-meta">
                        <span>
                          ID{" "}
                          <strong>
                            {model.id}
                          </strong>
                        </span>

                        {model.ownerTeam && (
                          <span>
                            Owner{" "}
                            <strong>
                              {model.ownerTeam}
                            </strong>
                          </span>
                        )}

                        {model.environment && (
                          <span>
                            Environment{" "}
                            <strong>
                              {model.environment}
                            </strong>
                          </span>
                        )}

                        {model.artifactSizeBytes !==
                          undefined &&
                          model.artifactSizeBytes !==
                            null && (
                          <span>
                            Artifact{" "}
                            <strong>
                              {formatBytes(
                                model.artifactSizeBytes,
                              )}
                            </strong>
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Framework
                      ---------------------------------------- */}

                  <div className="model-registry-explorer__framework">
                    <BrainCircuit
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {frameworkLabel(
                          model.framework,
                        )}
                      </span>

                      <small>
                        {model.provider ??
                          typeLabel(
                            model.type,
                          )}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "model-registry-explorer__state",
                      `model-registry-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    <StateIcon
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Risk
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      model.status ??
                      riskStatus(risk)
                    }
                    label={
                      riskLabel(risk)
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Governance
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      governanceStatus(
                        governance,
                      )
                    }
                    label={
                      governanceLabel(
                        governance,
                      )
                    }
                    size="sm"
                  />


                  {/* ----------------------------------------
                      Deployments
                      ---------------------------------------- */}

                  <div className="model-registry-explorer__deployments">
                    <strong>
                      <span className="model-registry-explorer__sr-only">
                        Active deployments:{" "}
                      </span>

                      {displayNumber(
                        model.activeDeploymentCount,
                      )}
                    </strong>

                    <span>
                      {displayNumber(
                        model.deploymentCount,
                      )}{" "}
                      total
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Evaluation
                      ---------------------------------------- */}

                  <div className="model-registry-explorer__evaluation">
                    <div className="model-registry-explorer__evaluation-heading">
                      <span>
                        {formatScore(
                          model.latestEvaluationScore,
                        )}
                      </span>

                      <small>
                        {displayNumber(
                          model.evaluationCount,
                        )}{" "}
                        runs
                      </small>
                    </div>

                    <div className="model-registry-explorer__evaluation-track">
                      <div
                        className="model-registry-explorer__evaluation-value"
                        style={{
                          width:
                            scoreWidth(
                              model.latestEvaluationScore,
                            ),
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Updated
                      ---------------------------------------- */}

                  <span className="model-registry-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span className="model-registry-explorer__sr-only">
                      Last updated:{" "}
                    </span>

                    {formatTimestamp(
                      model.updatedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="model-registry-explorer__chevron"
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </button>
              );
            },
          )
        )}
      </div>


      {/* ===================================================
          Governance Notice
          =================================================== */}

      {models.length > 0 && (
        <div className="model-registry-explorer__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            A registered model is not automatically authorized for production inference. Deployment must validate the approved version, evaluation evidence, governance state, risk level, target environment, artifact integrity, and required human-review controls.
          </span>
        </div>
      )}
    </div>
  );
}


export default ModelRegistryExplorer;
