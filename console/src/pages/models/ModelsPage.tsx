import {
  Activity,
  BrainCircuit,
  Clock3,
  FlaskConical,
  Gauge,
  RefreshCw,
  Rocket,
  ShieldCheck,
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

import ModelNavigation from "@/features/models/components/ModelNavigation";

import ModelRegistryExplorer from "@/features/models/registry/components/ModelRegistryExplorer";

import type {
  ModelGovernanceState,
  ModelFramework,
  RegisteredModel,
  RegisteredModelRisk,
  RegisteredModelState,
  RegisteredModelType,
} from "@/features/models/registry/components/ModelRegistryExplorer";

import ModelEvaluationPanel from "@/features/models/evaluation/components/ModelEvaluationPanel";

import type {
  ModelEvaluationRun,
  ModelEvaluationSummary,
} from "@/features/models/evaluation/components/ModelEvaluationPanel";

import InferenceHealthPanel from "@/features/models/inference/components/InferenceHealthPanel";

import type {
  InferenceEndpointHealth,
  InferenceHealthSummary,
} from "@/features/models/inference/components/InferenceHealthPanel";

import ModelGovernancePanel from "@/features/models/governance/components/ModelGovernancePanel";

import type {
  ModelGovernanceFinding,
  ModelGovernanceReview,
  ModelGovernanceSummary,
} from "@/features/models/governance/components/ModelGovernancePanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelsPage.css";


/* =========================================================
   OSHA Console
   Models Overview
   ========================================================= */

/*
 * Model data remains empty until model registry, evaluation,
 * inference, deployment, and governance APIs are connected.
 *
 * Model artifacts, provider credentials, signing keys,
 * endpoint secrets, and private dataset locations must not
 * be returned directly to this page.
 */
const MODELS:
  RegisteredModel[] = [];


const MODEL_EVALUATION:
  ModelEvaluationSummary | undefined =
  undefined;


const INFERENCE_HEALTH:
  InferenceHealthSummary | undefined =
  undefined;


const MODEL_GOVERNANCE:
  ModelGovernanceSummary | undefined =
  undefined;


/* =========================================================
   Scope
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const MODEL_TYPE_OPTIONS = [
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
];


const FRAMEWORK_OPTIONS = [
  {
    value: "all",
    label: "All frameworks",
  },
  {
    value: "pytorch",
    label: "PyTorch",
  },
  {
    value: "tensorflow",
    label: "TensorFlow",
  },
  {
    value: "scikit-learn",
    label: "scikit-learn",
  },
  {
    value: "xgboost",
    label: "XGBoost",
  },
  {
    value: "lightgbm",
    label: "LightGBM",
  },
  {
    value: "onnx",
    label: "ONNX",
  },
  {
    value: "hugging-face",
    label: "Hugging Face",
  },
  {
    value: "azure-openai",
    label: "Azure OpenAI",
  },
];


const OWNER_OPTIONS = [
  {
    value: "all",
    label: "All owner teams",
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


function typeLabel(
  type?: RegisteredModelType,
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

    case "custom":
      return "Custom";

    default:
      return "Unknown";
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


function booleanLabel(
  value?: boolean,
): string {
  if (value === true) {
    return "Yes";
  }

  if (value === false) {
    return "No";
  }

  return "Unknown";
}


/* =========================================================
   ModelsPage
   ========================================================= */

export function ModelsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    frameworkFilter,
    setFrameworkFilter,
  ] = useState("all");

  const [
    ownerFilter,
    setOwnerFilter,
  ] = useState("all");

  const [
    selectedModel,
    setSelectedModel,
  ] = useState<RegisteredModel | null>(
    null,
  );


  const filteredModels =
    useMemo(() => {
      return MODELS.filter(
        (model) => {
          const matchesEnvironment =
            environmentFilter === "all" ||
            model.environment ===
              environmentFilter;

          const matchesType =
            typeFilter === "all" ||
            model.type ===
              typeFilter;

          const matchesFramework =
            frameworkFilter === "all" ||
            model.framework ===
              frameworkFilter;

          const matchesOwner =
            ownerFilter === "all" ||
            model.ownerTeam ===
              ownerFilter;

          return (
            matchesEnvironment &&
            matchesType &&
            matchesFramework &&
            matchesOwner
          );
        },
      );
    }, [
      environmentFilter,
      typeFilter,
      frameworkFilter,
      ownerFilter,
    ]);


  const summary =
    useMemo(() => {
      return filteredModels.reduce(
        (
          result,
          model,
        ) => {
          result.total += 1;

          if (
            model.state ===
            "deployed"
          ) {
            result.deployed += 1;
          }

          if (
            model.state ===
              "approved" ||
            model.state ===
              "validated"
          ) {
            result.approved += 1;
          }

          if (
            model.governanceState ===
            "compliant"
          ) {
            result.compliant += 1;
          }

          if (
            model.state ===
              "blocked" ||
            model.risk ===
              "critical" ||
            model.risk ===
              "high" ||
            model.governanceState ===
              "non-compliant"
          ) {
            result.attention += 1;
          }

          result.activeDeployments +=
            model.activeDeploymentCount ??
            0;

          result.inferences +=
            model.inferenceCount ??
            0;

          return result;
        },
        {
          total: 0,
          deployed: 0,
          approved: 0,
          compliant: 0,
          attention: 0,
          activeDeployments: 0,
          inferences: 0,
        },
      );
    }, [filteredModels]);


  function handleEvaluationSelect(
    evaluation: ModelEvaluationRun,
  ) {
    const model =
      MODELS.find(
        (candidate) =>
          candidate.id ===
            evaluation.modelId &&
          candidate.version ===
            evaluation.modelVersion,
      ) ?? null;

    setSelectedModel(model);
  }


  function handleEndpointSelect(
    endpoint: InferenceEndpointHealth,
  ) {
    const model =
      MODELS.find(
        (candidate) =>
          candidate.id ===
            endpoint.modelId &&
          candidate.version ===
            endpoint.modelVersion,
      ) ?? null;

    setSelectedModel(model);
  }


  function handleFindingSelect(
    _finding: ModelGovernanceFinding,
  ) {
    /*
     * Replace with governance-detail navigation or a finding
     * drawer when the governance API is connected.
     */
  }


  function handleReviewSelect(
    _review: ModelGovernanceReview,
  ) {
    /*
     * Replace with review-detail navigation or approval
     * workflow when governance mutations are implemented.
     */
  }


  return (
    <ContentArea
      size="wide"
      className="models-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Models"
        title="Models"
        description="Monitor registered models, evaluation evidence, active deployments, production inference, drift, risk, approvals, and governance posture across OSHA."
        status={
          <div className="models-page__header-status">
            <StatusBadge
              status={
                MODEL_GOVERNANCE?.status ??
                INFERENCE_HEALTH?.status ??
                "unknown"
              }
              label={
                MODELS.length === 0
                  ? "Awaiting data"
                  : "Model posture"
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
                <BrainCircuit
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Register Model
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

      <div className="models-page__scope">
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
          label="Model Type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value,
            )
          }
          options={MODEL_TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Framework"
          value={frameworkFilter}
          onChange={(event) =>
            setFrameworkFilter(
              event.target.value,
            )
          }
          options={FRAMEWORK_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Owner Team"
          value={ownerFilter}
          onChange={(event) =>
            setOwnerFilter(
              event.target.value,
            )
          }
          options={OWNER_OPTIONS}
          selectSize="sm"
        />

        <div className="models-page__scope-count">
          <BrainCircuit
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Models
          </span>

          <strong>
            {MODELS.length === 0
              ? "--"
              : filteredModels.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Model Summary"
        description="Current registry, deployment, inference, and governance posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Registered"
            value={
              MODELS.length === 0
                ? "--"
                : summary.total
            }
            label="Registered model versions"
            icon={
              <BrainCircuit
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Deployed"
            value={
              MODELS.length === 0
                ? "--"
                : summary.deployed
            }
            label="Models with active deployments"
            icon={
              <Rocket
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Evaluation Passed"
            value={
              MODEL_EVALUATION
                ? displayNumber(
                    MODEL_EVALUATION.passedEvaluations,
                  )
                : "--"
            }
            label="Successful evaluation runs"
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
            title="Needs Attention"
            value={
              MODELS.length === 0
                ? "--"
                : summary.attention
            }
            label="High risk, blocked, or non-compliant"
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
          Registry
          =================================================== */}

      <ContentSection
        title="Model Registry"
        description="Search and inspect registered model identities, versions, lifecycle state, evaluation, deployment, risk, and governance posture."
      >
        <ModelRegistryExplorer
          models={filteredModels}
          onModelSelect={
            setSelectedModel
          }
        />
      </ContentSection>


      {/* ===================================================
          Operational Summary
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Model Lifecycle"
              description="Registered model versions by lifecycle state."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="models-page__lifecycle">
                <div>
                  <span>
                    Draft
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Validated
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Approved
                  </span>

                  <strong>
                    {MODELS.length === 0
                      ? "--"
                      : summary.approved}
                  </strong>
                </div>

                <div>
                  <span>
                    Deployed
                  </span>

                  <strong>
                    {MODELS.length === 0
                      ? "--"
                      : summary.deployed}
                  </strong>
                </div>

                <div>
                  <span>
                    Blocked
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Deprecated / Archived
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Model Runtime"
              description="Deployment and inference workload."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="models-page__runtime">
                <div>
                  <span>
                    Active Deployments
                  </span>

                  <strong>
                    {MODELS.length === 0
                      ? "--"
                      : displayNumber(
                          summary.activeDeployments,
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Healthy Endpoints
                  </span>

                  <strong>
                    {displayNumber(
                      INFERENCE_HEALTH?.healthyEndpoints,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Requests / Minute
                  </span>

                  <strong>
                    {displayNumber(
                      INFERENCE_HEALTH?.requestsPerMinute,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Queue Depth
                  </span>

                  <strong>
                    {displayNumber(
                      INFERENCE_HEALTH?.queueDepth,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Evaluation
          =================================================== */}

      <ContentSection
        title="Evaluation"
        description="Current model validation evidence, promotion gates, and evaluation history."
      >
        <ModelEvaluationPanel
          evaluation={MODEL_EVALUATION}
          onEvaluationSelect={
            handleEvaluationSelect
          }
        />
      </ContentSection>


      {/* ===================================================
          Inference
          =================================================== */}

      <ContentSection
        title="Inference"
        description="Endpoint health, request volume, latency, failures, queues, utilization, and token runtime."
      >
        <InferenceHealthPanel
          inference={INFERENCE_HEALTH}
          onEndpointSelect={
            handleEndpointSelect
          }
        />
      </ContentSection>


      {/* ===================================================
          Governance
          =================================================== */}

      <ContentSection
        title="Governance"
        description="Risk classification, policy controls, reviews, evidence, human oversight, and blocking findings."
      >
        <ModelGovernancePanel
          governance={MODEL_GOVERNANCE}
          onFindingSelect={
            handleFindingSelect
          }
          onReviewSelect={
            handleReviewSelect
          }
        />
      </ContentSection>


      {/* ===================================================
          Model Type Distribution
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Model Types"
              description="Registered models by operational purpose."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="models-page__types">
                <div>
                  <span>
                    Anomaly Detection
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Forecasting
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Classification
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Correlation
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Root Cause
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Embedding / Language
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Governance Posture"
              description="Model compliance and review state."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="models-page__governance">
                <div>
                  <span>
                    Compliant
                  </span>

                  <strong>
                    {MODELS.length === 0
                      ? "--"
                      : summary.compliant}
                  </strong>
                </div>

                <div>
                  <span>
                    Review Required
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Non-Compliant
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Not Assessed
                  </span>

                  <strong>--</strong>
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
        title="Model Activity"
        description="Recent registrations, evaluations, approvals, deployments, inference incidents, drift signals, and governance changes."
      >
        <EmptyState
          title="No model activity"
          description="Model lifecycle and runtime activity will appear here when registry, deployment, evaluation, inference, and audit events are connected."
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
          Model Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedModel !== null
        }
        title={
          selectedModel?.name ??
          "Registered Model"
        }
        description={
          selectedModel?.description
        }
        eyebrow={
          selectedModel
            ? `${typeLabel(
                selectedModel.type,
              )} · v${selectedModel.version}`
            : "Model"
        }
        status={
          selectedModel ? (
            <StatusBadge
              status={
                selectedModel.status ??
                riskStatus(
                  selectedModel.risk,
                )
              }
              label={`${riskLabel(
                selectedModel.risk,
              )} risk`}
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedModel(null)
        }
      >
        {selectedModel && (
          <div className="models-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="models-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedModel.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Active Deployments
                </span>

                <strong>
                  {displayNumber(
                    selectedModel.activeDeploymentCount,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Evaluation
                </span>

                <strong>
                  {formatRate(
                    selectedModel.latestEvaluationScore,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Model Identity
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.version}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {typeLabel(
                    selectedModel.type,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Framework
                </span>

                <span className="detail-drawer__field-value">
                  {frameworkLabel(
                    selectedModel.framework,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedModel.provider ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner Team
                </span>

                <span className="detail-drawer__field-value">
                  {selectedModel.ownerTeam ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Artifact
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Artifact
              </h3>

              <div className="models-page__artifact">
                <div>
                  <BrainCircuit
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Parameters
                  </span>

                  <strong>
                    {displayNumber(
                      selectedModel.parameterCount,
                    )}
                  </strong>
                </div>

                <div>
                  <Gauge
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Artifact Size
                  </span>

                  <strong>
                    {formatBytes(
                      selectedModel.artifactSizeBytes,
                    )}
                  </strong>
                </div>

                <div>
                  <Rocket
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Deployments
                  </span>

                  <strong>
                    {displayNumber(
                      selectedModel.deploymentCount,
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
                    Inferences
                  </span>

                  <strong>
                    {displayNumber(
                      selectedModel.inferenceCount,
                    )}
                  </strong>
                </div>
              </div>

              {selectedModel.artifactUri && (
                <div className="models-page__uri">
                  <span>
                    Artifact URI
                  </span>

                  <strong>
                    {selectedModel.artifactUri}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Source
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Source and Data
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Repository
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.sourceRepository ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Revision
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.sourceRevision ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Dataset
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.datasetId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Dataset Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.datasetVersion ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Feature Set
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedModel.featureSet ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Evaluation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evaluation
              </h3>

              <div className="models-page__evaluation">
                <div>
                  <span>
                    Evaluations
                  </span>

                  <strong>
                    {displayNumber(
                      selectedModel.evaluationCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Score
                  </span>

                  <strong>
                    {formatRate(
                      selectedModel.latestEvaluationScore,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Evaluation
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedModel.latestEvaluationAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Governance
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Governance
              </h3>

              <div className="models-page__governance-detail">
                <div>
                  <span>
                    Posture
                  </span>

                  <StatusBadge
                    status={
                      governanceStatus(
                        selectedModel.governanceState,
                      )
                    }
                    label={
                      governanceLabel(
                        selectedModel.governanceState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Approval Required
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedModel.approvalRequired,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Explainability
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedModel.explainabilityAvailable,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Bias Assessment
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedModel.biasAssessmentCompleted,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Human Review
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedModel.humanReviewRequired,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Lifecycle Timing
              </h3>

              <div className="models-page__timing">
                <div>
                  <span>
                    Created
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedModel.createdAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Updated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedModel.updatedAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Safety Notice
                --------------------------------------------- */}

            <div className="models-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Registry presence does not authorize deployment
                </strong>

                <span>
                  Production deployment must revalidate the exact artifact and version, integrity signature, evaluation evidence, governance posture, risk classification, target authorization, approval state, capacity, and rollback readiness.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedModel.metadata &&
              Object.keys(
                selectedModel.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedModel.metadata,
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
                          : String(value)}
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


export default ModelsPage;
