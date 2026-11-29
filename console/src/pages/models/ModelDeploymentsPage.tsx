import {
  Activity,
  CheckCircle2,
  Clock3,
  Cloud,
  Cpu,
  Gauge,
  Layers3,
  RefreshCw,
  Rocket,
  RotateCcw,
  Server,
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

import ModelDeploymentExplorer from "@/features/models/deployments/components/ModelDeploymentExplorer";

import type {
  ModelDeployment,
  ModelDeploymentEnvironment,
  ModelDeploymentHealth,
  ModelDeploymentMode,
  ModelDeploymentRisk,
  ModelDeploymentState,
  ModelDeploymentTarget,
  ModelDriftState,
} from "@/features/models/deployments/components/ModelDeploymentExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelDeploymentsPage.css";


/* =========================================================
   OSHA Console
   Model Deployments
   ========================================================= */

/*
 * Deployment data remains empty until model-serving,
 * deployment-controller, traffic-routing, autoscaling,
 * inference, drift, and audit APIs are connected.
 *
 * Endpoint credentials, provider secrets, registry tokens,
 * private keys, and deployment signing material must never
 * be returned to this page.
 */
const MODEL_DEPLOYMENTS:
  ModelDeployment[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
  {
    value: "production",
    label: "Production",
  },
  {
    value: "staging",
    label: "Staging",
  },
  {
    value: "development",
    label: "Development",
  },
  {
    value: "test",
    label: "Test",
  },
  {
    value: "sandbox",
    label: "Sandbox",
  },
];


const TARGET_OPTIONS = [
  {
    value: "all",
    label: "All deployment targets",
  },
  {
    value: "kubernetes",
    label: "Kubernetes",
  },
  {
    value: "azure-ml",
    label: "Azure Machine Learning",
  },
  {
    value: "aws-sagemaker",
    label: "Amazon SageMaker",
  },
  {
    value: "google-vertex-ai",
    label: "Google Vertex AI",
  },
  {
    value: "container",
    label: "Container",
  },
  {
    value: "serverless",
    label: "Serverless",
  },
  {
    value: "edge",
    label: "Edge",
  },
  {
    value: "custom",
    label: "Custom",
  },
];


const MODE_OPTIONS = [
  {
    value: "all",
    label: "All deployment modes",
  },
  {
    value: "online",
    label: "Online",
  },
  {
    value: "batch",
    label: "Batch",
  },
  {
    value: "streaming",
    label: "Streaming",
  },
  {
    value: "canary",
    label: "Canary",
  },
  {
    value: "shadow",
    label: "Shadow",
  },
  {
    value: "offline",
    label: "Offline",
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


function formatTraffic(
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
      maximumFractionDigits: 1,
    },
  ).format(
    Math.min(
      100,
      Math.max(0, value),
    ) / 100,
  );
}


function formatLatency(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  if (value >= 1000) {
    return `${new Intl.NumberFormat(
      undefined,
      {
        maximumFractionDigits: 2,
      },
    ).format(
      value / 1000,
    )}s`;
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 0,
    },
  ).format(value)}ms`;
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


function stateLabel(
  state?: ModelDeploymentState,
): string {
  switch (state) {
    case "pending":
      return "Pending";

    case "deploying":
      return "Deploying";

    case "running":
      return "Running";

    case "degraded":
      return "Degraded";

    case "failed":
      return "Failed";

    case "paused":
      return "Paused";

    case "stopped":
      return "Stopped";

    case "rolling-back":
      return "Rolling Back";

    default:
      return "Unknown";
  }
}


function modeLabel(
  mode?: ModelDeploymentMode,
): string {
  switch (mode) {
    case "online":
      return "Online";

    case "batch":
      return "Batch";

    case "streaming":
      return "Streaming";

    case "canary":
      return "Canary";

    case "shadow":
      return "Shadow";

    case "offline":
      return "Offline";

    default:
      return "Unknown";
  }
}


function targetLabel(
  target?: ModelDeploymentTarget,
): string {
  switch (target) {
    case "kubernetes":
      return "Kubernetes";

    case "azure-ml":
      return "Azure Machine Learning";

    case "aws-sagemaker":
      return "Amazon SageMaker";

    case "google-vertex-ai":
      return "Google Vertex AI";

    case "container":
      return "Container";

    case "serverless":
      return "Serverless";

    case "edge":
      return "Edge";

    case "custom":
      return "Custom";

    default:
      return "Unknown";
  }
}


function environmentLabel(
  environment?: ModelDeploymentEnvironment,
): string {
  switch (environment) {
    case "production":
      return "Production";

    case "staging":
      return "Staging";

    case "development":
      return "Development";

    case "test":
      return "Test";

    case "sandbox":
      return "Sandbox";

    default:
      return "Unknown";
  }
}


function healthLabel(
  health?: ModelDeploymentHealth,
): string {
  switch (health) {
    case "healthy":
      return "Healthy";

    case "warning":
      return "Warning";

    case "critical":
      return "Critical";

    default:
      return "Unknown";
  }
}


function riskLabel(
  risk?: ModelDeploymentRisk,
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


function driftLabel(
  drift?: ModelDriftState,
): string {
  switch (drift) {
    case "none":
      return "No Drift";

    case "warning":
      return "Drift Warning";

    case "detected":
      return "Drift Detected";

    default:
      return "Unknown";
  }
}


function healthStatus(
  health?: ModelDeploymentHealth,
): OperationalStatus {
  switch (health) {
    case "healthy":
      return "healthy";

    case "warning":
      return "warning";

    case "critical":
      return "critical";

    default:
      return "unknown";
  }
}


function riskStatus(
  risk?: ModelDeploymentRisk,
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


function driftStatus(
  drift?: ModelDriftState,
): OperationalStatus {
  switch (drift) {
    case "none":
      return "healthy";

    case "warning":
      return "warning";

    case "detected":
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
   ModelDeploymentsPage
   ========================================================= */

export function ModelDeploymentsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    targetFilter,
    setTargetFilter,
  ] = useState("all");

  const [
    modeFilter,
    setModeFilter,
  ] = useState("all");

  const [
    ownerFilter,
    setOwnerFilter,
  ] = useState("all");

  const [
    selectedDeployment,
    setSelectedDeployment,
  ] = useState<ModelDeployment | null>(
    null,
  );


  const filteredDeployments =
    useMemo(() => {
      return MODEL_DEPLOYMENTS.filter(
        (deployment) => {
          const matchesEnvironment =
            environmentFilter === "all" ||
            deployment.environment ===
              environmentFilter;

          const matchesTarget =
            targetFilter === "all" ||
            deployment.target ===
              targetFilter;

          const matchesMode =
            modeFilter === "all" ||
            deployment.mode ===
              modeFilter;

          const matchesOwner =
            ownerFilter === "all" ||
            deployment.ownerTeam ===
              ownerFilter;

          return (
            matchesEnvironment &&
            matchesTarget &&
            matchesMode &&
            matchesOwner
          );
        },
      );
    }, [
      environmentFilter,
      targetFilter,
      modeFilter,
      ownerFilter,
    ]);


  const summary =
    useMemo(() => {
      return filteredDeployments.reduce(
        (
          result,
          deployment,
        ) => {
          result.total += 1;

          if (
            deployment.state ===
            "running"
          ) {
            result.running += 1;
          }

          if (
            deployment.state ===
              "degraded" ||
            deployment.health ===
              "warning"
          ) {
            result.degraded += 1;
          }

          if (
            deployment.state ===
              "failed" ||
            deployment.health ===
              "critical"
          ) {
            result.failed += 1;
          }

          if (
            deployment.environment ===
            "production"
          ) {
            result.production += 1;
          }

          if (
            deployment.driftState ===
              "warning" ||
            deployment.driftState ===
              "detected"
          ) {
            result.drift += 1;
          }

          if (
            deployment.rollbackAvailable ===
            true
          ) {
            result.rollbackReady += 1;
          }

          result.readyReplicas +=
            deployment.readyReplicas ??
            0;

          result.requestedReplicas +=
            deployment.requestedReplicas ??
            0;

          result.requestsPerMinute +=
            deployment.requestsPerMinute ??
            0;

          return result;
        },
        {
          total: 0,
          running: 0,
          degraded: 0,
          failed: 0,
          production: 0,
          drift: 0,
          rollbackReady: 0,
          readyReplicas: 0,
          requestedReplicas: 0,
          requestsPerMinute: 0,
        },
      );
    }, [filteredDeployments]);


  return (
    <ContentArea
      size="wide"
      className="model-deployments-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Models"
        title="Deployments"
        description="Monitor model rollout state, production targets, replicas, traffic allocation, inference performance, drift, capacity, and rollback readiness."
        status={
          <div className="model-deployments-page__header-status">
            <StatusBadge
              status="unknown"
              label={
                MODEL_DEPLOYMENTS.length ===
                0
                  ? "Awaiting data"
                  : "Deployment posture"
              }
              size="sm"
              showDot
            />

            <span>
              Last deployment update --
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
                <Rocket
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Create Deployment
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

      <div className="model-deployments-page__scope">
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
          label="Target"
          value={targetFilter}
          onChange={(event) =>
            setTargetFilter(
              event.target.value,
            )
          }
          options={TARGET_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Mode"
          value={modeFilter}
          onChange={(event) =>
            setModeFilter(
              event.target.value,
            )
          }
          options={MODE_OPTIONS}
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

        <div className="model-deployments-page__scope-count">
          <Rocket
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Deployments
          </span>

          <strong>
            {MODEL_DEPLOYMENTS.length === 0
              ? "--"
              : filteredDeployments.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Deployment Summary"
        description="Current active, degraded, failed, and production deployment posture."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Running"
            value={
              MODEL_DEPLOYMENTS.length === 0
                ? "--"
                : summary.running
            }
            label="Running deployments"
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
            title="Production"
            value={
              MODEL_DEPLOYMENTS.length === 0
                ? "--"
                : summary.production
            }
            label="Production deployments"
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
            title="Needs Attention"
            value={
              MODEL_DEPLOYMENTS.length === 0
                ? "--"
                : summary.degraded +
                  summary.failed
            }
            label="Degraded or failed"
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
            title="Requests / Minute"
            value={
              MODEL_DEPLOYMENTS.length === 0
                ? "--"
                : displayNumber(
                    summary.requestsPerMinute,
                  )
            }
            label="Current inference throughput"
            icon={
              <Activity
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
          Explorer
          =================================================== */}

      <ContentSection
        title="Deployment Inventory"
        description="Search and inspect deployment targets, rollout state, replicas, traffic, latency, errors, drift, and rollback readiness."
      >
        <ModelDeploymentExplorer
          deployments={
            filteredDeployments
          }
          initialState="all"
          onDeploymentSelect={
            setSelectedDeployment
          }
        />
      </ContentSection>


      {/* ===================================================
          Runtime Distribution
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Deployment State"
              description="Deployments by current rollout and runtime state."
              icon={
                <Rocket
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-deployments-page__states">
                <div>
                  <span>
                    Pending / Deploying
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Running
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : summary.running}
                  </strong>
                </div>

                <div>
                  <span>
                    Degraded
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : summary.degraded}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : summary.failed}
                  </strong>
                </div>

                <div>
                  <span>
                    Paused / Stopped
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Rolling Back
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Replica Capacity"
              description="Requested and ready model-serving replicas."
              icon={
                <Layers3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-deployments-page__capacity">
                <div>
                  <span>
                    Ready Replicas
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.readyReplicas,
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Requested Replicas
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : displayNumber(
                          summary.requestedReplicas,
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Replica Deficit
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : displayNumber(
                          Math.max(
                            0,
                            summary.requestedReplicas -
                              summary.readyReplicas,
                          ),
                        )}
                  </strong>
                </div>

                <div>
                  <span>
                    Rollback Ready
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : summary.rollbackReady}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Targets and Rollout Modes
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Deployment Targets"
              description="Model-serving deployments by platform."
              icon={
                <Cloud
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-deployments-page__targets">
                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Kubernetes
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Cloud
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Azure Machine Learning
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Cloud
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Amazon SageMaker
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Cloud
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Google Vertex AI
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Cpu
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Serverless / Edge
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Container / Custom
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Rollout Modes"
              description="Deployment traffic and validation strategies."
              icon={
                <Gauge
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-deployments-page__modes">
                <div>
                  <span>
                    Online
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Batch / Streaming
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Canary
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Shadow
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Performance and Drift
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Serving Performance"
              description="Aggregate deployment latency, errors, and traffic."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-deployments-page__performance">
                <div>
                  <span>
                    Average Latency
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    P95 Latency
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Error Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Success Rate
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Inference Count
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Traffic Allocated
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Drift and Rollback"
              description="Deployment drift signals and recovery posture."
              icon={
                <RotateCcw
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-deployments-page__recovery">
                <div>
                  <span>
                    No Drift
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Drift Warning
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : summary.drift}
                  </strong>
                </div>

                <div>
                  <span>
                    Rollback Available
                  </span>

                  <strong>
                    {MODEL_DEPLOYMENTS.length ===
                    0
                      ? "--"
                      : summary.rollbackReady}
                  </strong>
                </div>

                <div>
                  <span>
                    Rollbacks Active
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
        title="Deployment Activity"
        description="Recent deployments, rollouts, traffic shifts, scaling events, pauses, failures, drift signals, and rollbacks."
      >
        <EmptyState
          title="No deployment activity"
          description="Model deployment and rollout activity will appear here when deployment-controller and audit events are connected."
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
          selectedDeployment !== null
        }
        title={
          selectedDeployment?.name ??
          "Model Deployment"
        }
        description={
          selectedDeployment?.description
        }
        eyebrow={
          selectedDeployment
            ? `${environmentLabel(
                selectedDeployment.environment,
              )} · ${modeLabel(
                selectedDeployment.mode,
              )}`
            : "Model Deployment"
        }
        status={
          selectedDeployment ? (
            <StatusBadge
              status={
                selectedDeployment.status ??
                healthStatus(
                  selectedDeployment.health,
                )
              }
              label={
                healthLabel(
                  selectedDeployment.health,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedDeployment(null)
        }
      >
        {selectedDeployment && (
          <div className="model-deployments-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="model-deployments-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedDeployment.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Ready Replicas
                </span>

                <strong>
                  {displayNumber(
                    selectedDeployment.readyReplicas,
                  )}
                  /
                  {displayNumber(
                    selectedDeployment.requestedReplicas,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Traffic
                </span>

                <strong>
                  {formatTraffic(
                    selectedDeployment.trafficPercent,
                  )}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Deployment Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Deployment
              </h3>

              <div className="model-deployments-page__identity">
                <div className="model-deployments-page__identity-icon">
                  <Rocket
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {targetLabel(
                      selectedDeployment.target,
                    )}
                  </span>

                  <strong>
                    {selectedDeployment.name}
                  </strong>

                  <small>
                    {selectedDeployment.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    healthStatus(
                      selectedDeployment.health,
                    )
                  }
                  label={
                    healthLabel(
                      selectedDeployment.health,
                    )
                  }
                  size="sm"
                />
              </div>
            </div>


            {/* ---------------------------------------------
                Model
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Model
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDeployment.modelId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDeployment.modelName}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDeployment.modelVersion}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Previous Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDeployment.previousModelVersion ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Target
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Platform
                </span>

                <span className="detail-drawer__field-value">
                  {targetLabel(
                    selectedDeployment.target,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Provider
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDeployment.provider ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {environmentLabel(
                    selectedDeployment.environment,
                  )}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDeployment.region ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Namespace
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedDeployment.namespace ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Owner Team
                </span>

                <span className="detail-drawer__field-value">
                  {selectedDeployment.ownerTeam ??
                    "--"}
                </span>
              </div>

              {selectedDeployment.endpoint && (
                <div className="model-deployments-page__endpoint">
                  <span>
                    Endpoint
                  </span>

                  <strong>
                    {selectedDeployment.endpoint}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Capacity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Capacity
              </h3>

              <div className="model-deployments-page__capacity-detail">
                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Ready
                  </span>

                  <strong>
                    {displayNumber(
                      selectedDeployment.readyReplicas,
                    )}
                  </strong>
                </div>

                <div>
                  <Layers3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Requested
                  </span>

                  <strong>
                    {displayNumber(
                      selectedDeployment.requestedReplicas,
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
                    Minimum
                  </span>

                  <strong>
                    {displayNumber(
                      selectedDeployment.minimumReplicas,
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
                    Maximum
                  </span>

                  <strong>
                    {displayNumber(
                      selectedDeployment.maximumReplicas,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Traffic
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Traffic
              </h3>

              <div className="model-deployments-page__traffic-detail">
                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Traffic Allocation
                  </span>

                  <strong>
                    {formatTraffic(
                      selectedDeployment.trafficPercent,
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
                    Requests / Minute
                  </span>

                  <strong>
                    {displayNumber(
                      selectedDeployment.requestsPerMinute,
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
                    Total Inferences
                  </span>

                  <strong>
                    {displayNumber(
                      selectedDeployment.inferenceCount,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Performance
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Serving Performance
              </h3>

              <div className="model-deployments-page__performance-detail">
                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Average Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedDeployment.averageLatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    P95 Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedDeployment.p95LatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <TriangleAlert
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Error Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedDeployment.errorRate,
                    )}
                  </strong>
                </div>

                <div>
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Success Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedDeployment.successRate,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Risk and Drift
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Risk and Drift
              </h3>

              <div className="model-deployments-page__risk">
                <div>
                  <span>
                    Risk
                  </span>

                  <StatusBadge
                    status={
                      riskStatus(
                        selectedDeployment.risk,
                      )
                    }
                    label={
                      riskLabel(
                        selectedDeployment.risk,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Drift
                  </span>

                  <StatusBadge
                    status={
                      driftStatus(
                        selectedDeployment.driftState,
                      )
                    }
                    label={
                      driftLabel(
                        selectedDeployment.driftState,
                      )
                    }
                    size="sm"
                  />
                </div>

                <div>
                  <span>
                    Drift Score
                  </span>

                  <strong>
                    {formatRate(
                      selectedDeployment.driftScore,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Rollback Available
                  </span>

                  <strong>
                    {booleanLabel(
                      selectedDeployment.rollbackAvailable,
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
                Deployment Timing
              </h3>

              <div className="model-deployments-page__timing">
                <div>
                  <span>
                    Deployed
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeployment.deployedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Updated
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeployment.updatedAt,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Inference
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedDeployment.lastInferenceAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Enforcement Notice
                --------------------------------------------- */}

            <div className="model-deployments-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Deployment mutations require server validation
                </strong>

                <span>
                  Deploy, pause, scale, shift traffic, and rollback operations must validate model approval, artifact integrity, target authorization, evaluation gates, governance posture, capacity, rollout policy, current version, and audit requirements.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedDeployment.metadata &&
              Object.keys(
                selectedDeployment.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedDeployment.metadata,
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


export default ModelDeploymentsPage;
