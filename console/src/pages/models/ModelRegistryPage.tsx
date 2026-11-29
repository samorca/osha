import {
  Activity,
  Archive,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  Database,
  FileCheck2,
  GitBranch,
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
  ModelFramework,
  ModelGovernanceState,
  RegisteredModel,
  RegisteredModelRisk,
  RegisteredModelState,
  RegisteredModelType,
} from "@/features/models/registry/components/ModelRegistryExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelRegistryPage.css";


/* =========================================================
   OSHA Console
   Model Registry
   ========================================================= */

/*
 * Registry data remains empty until model registry,
 * artifact, dataset-lineage, evaluation, deployment, and
 * governance APIs are connected.
 *
 * Artifact storage credentials, signing keys, provider
 * secrets, private dataset locations, and endpoint tokens
 * must never be returned to this page.
 */
const REGISTERED_MODELS:
  RegisteredModel[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const OWNER_OPTIONS = [
  {
    value: "all",
    label: "All owner teams",
  },
];


const PROVIDER_OPTIONS = [
  {
    value: "all",
    label: "All providers",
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
    value: "openai",
    label: "OpenAI",
  },
  {
    value: "azure-openai",
    label: "Azure OpenAI",
  },
  {
    value: "custom",
    label: "Custom",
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

  let unitIndex = 0;


  while (
    size >= 1024 &&
    unitIndex <
      units.length - 1
  ) {
    size /= 1024;
    unitIndex += 1;
  }


  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits:
        unitIndex === 0
          ? 0
          : 2,
    },
  ).format(size)} ${units[unitIndex]}`;
}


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
   ModelRegistryPage
   ========================================================= */

export function ModelRegistryPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    frameworkFilter,
    setFrameworkFilter,
  ] = useState("all");

  const [
    providerFilter,
    setProviderFilter,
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
      return REGISTERED_MODELS.filter(
        (model) => {
          const matchesEnvironment =
            environmentFilter === "all" ||
            model.environment ===
              environmentFilter;

          const matchesFramework =
            frameworkFilter === "all" ||
            model.framework ===
              frameworkFilter;

          const matchesProvider =
            providerFilter === "all" ||
            model.provider ===
              providerFilter;

          const matchesOwner =
            ownerFilter === "all" ||
            model.ownerTeam ===
              ownerFilter;

          return (
            matchesEnvironment &&
            matchesFramework &&
            matchesProvider &&
            matchesOwner
          );
        },
      );
    }, [
      environmentFilter,
      frameworkFilter,
      providerFilter,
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
            "approved"
          ) {
            result.approved += 1;
          }

          if (
            model.state ===
            "deployed"
          ) {
            result.deployed += 1;
          }

          if (
            model.state ===
              "deprecated" ||
            model.state ===
              "archived"
          ) {
            result.retired += 1;
          }

          if (
            model.state ===
              "blocked" ||
            model.governanceState ===
              "non-compliant"
          ) {
            result.blocked += 1;
          }

          result.versions += 1;

          result.artifactBytes +=
            model.artifactSizeBytes ??
            0;

          return result;
        },
        {
          total: 0,
          versions: 0,
          approved: 0,
          deployed: 0,
          retired: 0,
          blocked: 0,
          artifactBytes: 0,
        },
      );
    }, [filteredModels]);


  return (
    <ContentArea
      size="wide"
      className="model-registry-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Models"
        title="Registry"
        description="Manage canonical model identities, versions, artifacts, source revisions, datasets, lifecycle state, evaluation evidence, ownership, risk, and governance posture."
        status={
          <div className="model-registry-page__header-status">
            <StatusBadge
              status="unknown"
              label={
                REGISTERED_MODELS.length ===
                0
                  ? "Awaiting data"
                  : "Registry available"
              }
              size="sm"
              showDot
            />

            <span>
              Last registry update --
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

      <div className="model-registry-page__scope">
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
          label="Provider"
          value={providerFilter}
          onChange={(event) =>
            setProviderFilter(
              event.target.value,
            )
          }
          options={PROVIDER_OPTIONS}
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

        <div className="model-registry-page__scope-count">
          <BrainCircuit
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Versions
          </span>

          <strong>
            {REGISTERED_MODELS.length ===
            0
              ? "--"
              : filteredModels.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Registry Summary"
        description="Registered versions, production readiness, lifecycle state, and governance blocks."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Registered Versions"
            value={
              REGISTERED_MODELS.length ===
              0
                ? "--"
                : summary.versions
            }
            label="Canonical model versions"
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
            title="Approved"
            value={
              REGISTERED_MODELS.length ===
              0
                ? "--"
                : summary.approved
            }
            label="Approved for deployment"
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
            title="Deployed"
            value={
              REGISTERED_MODELS.length ===
              0
                ? "--"
                : summary.deployed
            }
            label="Versions with deployments"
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
            title="Blocked"
            value={
              REGISTERED_MODELS.length ===
              0
                ? "--"
                : summary.blocked
            }
            label="Blocked or non-compliant"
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
          Registry Explorer
          =================================================== */}

      <ContentSection
        title="Registered Models"
        description="Search and inspect model versions, artifacts, frameworks, lifecycle, risk, deployment, evaluation, and governance posture."
      >
        <ModelRegistryExplorer
          models={filteredModels}
          onModelSelect={
            setSelectedModel
          }
        />
      </ContentSection>


      {/* ===================================================
          Registry Composition
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Lifecycle Distribution"
              description="Registered versions by lifecycle state."
              icon={
                <GitBranch
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-registry-page__lifecycle">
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
                    {REGISTERED_MODELS.length ===
                    0
                      ? "--"
                      : summary.approved}
                  </strong>
                </div>

                <div>
                  <span>
                    Deployed
                  </span>

                  <strong>
                    {REGISTERED_MODELS.length ===
                    0
                      ? "--"
                      : summary.deployed}
                  </strong>
                </div>

                <div>
                  <span>
                    Blocked
                  </span>

                  <strong>
                    {REGISTERED_MODELS.length ===
                    0
                      ? "--"
                      : summary.blocked}
                  </strong>
                </div>

                <div>
                  <span>
                    Deprecated / Archived
                  </span>

                  <strong>
                    {REGISTERED_MODELS.length ===
                    0
                      ? "--"
                      : summary.retired}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Artifact Storage"
              description="Registered artifact inventory and integrity posture."
              icon={
                <Archive
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-registry-page__artifacts">
                <div>
                  <span>
                    Artifacts
                  </span>

                  <strong>
                    {REGISTERED_MODELS.length ===
                    0
                      ? "--"
                      : summary.total}
                  </strong>
                </div>

                <div>
                  <span>
                    Total Size
                  </span>

                  <strong>
                    {REGISTERED_MODELS.length ===
                    0
                      ? "--"
                      : formatBytes(
                          summary.artifactBytes,
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Integrity Verified
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Missing Signatures
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Frameworks and Lineage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Frameworks"
              description="Registered models by framework."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-registry-page__frameworks">
                <div>
                  <span>
                    PyTorch
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    TensorFlow
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    scikit-learn
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    XGBoost / LightGBM
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    ONNX
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    LLM Providers
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Registry Lineage"
              description="Source, dataset, feature, and evaluation evidence."
              icon={
                <Database
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-registry-page__lineage">
                <div>
                  <GitBranch
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Source Revisions
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Database
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Datasets
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Feature Sets
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <FileCheck2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Evaluated Versions
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Complete Lineage
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Missing Evidence
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Registry Activity
          =================================================== */}

      <ContentSection
        title="Registry Activity"
        description="Recent registrations, new versions, lifecycle changes, artifact updates, approvals, deprecations, and archives."
      >
        <EmptyState
          title="No registry activity"
          description="Model registry and lifecycle activity will appear here when registry events and audit data are connected."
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
            : "Registry Model"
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
          <div className="model-registry-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="model-registry-page__detail-summary">
              <div>
                <span>
                  Lifecycle
                </span>

                <strong>
                  {stateLabel(
                    selectedModel.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Evaluation
                </span>

                <strong>
                  {formatScore(
                    selectedModel.latestEvaluationScore,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Deployments
                </span>

                <strong>
                  {displayNumber(
                    selectedModel.activeDeploymentCount,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Registry Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Registry Identity
              </h3>

              <div className="model-registry-page__identity">
                <div className="model-registry-page__identity-icon">
                  <BrainCircuit
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {typeLabel(
                      selectedModel.type,
                    )}
                  </span>

                  <strong>
                    {selectedModel.name}
                  </strong>

                  <small>
                    {selectedModel.id}
                    {" · "}
                    v{selectedModel.version}
                  </small>
                </div>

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
            </div>


            {/* ---------------------------------------------
                Properties
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Properties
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
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedModel.environment ??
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

              <div className="model-registry-page__artifact-detail">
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
                  <Archive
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
                <div className="model-registry-page__uri">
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
                Source Lineage
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Source Lineage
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
                  Dataset ID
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
                Evaluation Evidence
              </h3>

              <div className="model-registry-page__evaluation">
                <div>
                  <span>
                    Evaluation Runs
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
                    {formatScore(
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

              <div className="model-registry-page__governance">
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
                    Risk
                  </span>

                  <StatusBadge
                    status={
                      riskStatus(
                        selectedModel.risk,
                      )
                    }
                    label={
                      riskLabel(
                        selectedModel.risk,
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
                Registry Timing
              </h3>

              <div className="model-registry-page__timing">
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
                Safety
                --------------------------------------------- */}

            <div className="model-registry-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Registry state must be server-authoritative
                </strong>

                <span>
                  Version promotion, deployment, deprecation, and archival must validate the exact model identity, immutable artifact digest, source revision, dataset lineage, evaluation evidence, approvals, risk, governance posture, active deployments, and rollback dependencies.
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


export default ModelRegistryPage;
