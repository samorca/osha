import {
  Activity,
  CheckCircle2,
  ChevronRight,
  Clock3,
  Cloud,
  Cpu,
  PauseCircle,
  RefreshCw,
  Rocket,
  Search as SearchIcon,
  Server,
  ShieldCheck,
  TriangleAlert,
  XCircle,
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

import "./ModelDeploymentExplorer.css";


/* =========================================================
   OSHA Console
   Model Deployment Explorer
   ========================================================= */

export type ModelDeploymentState =
  | "pending"
  | "deploying"
  | "running"
  | "degraded"
  | "failed"
  | "paused"
  | "stopped"
  | "rolling-back"
  | "unknown";


export type ModelDeploymentMode =
  | "online"
  | "batch"
  | "streaming"
  | "canary"
  | "shadow"
  | "offline";


export type ModelDeploymentHealth =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type ModelDeploymentRisk =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "minimal"
  | "unknown";


export type ModelDeploymentEnvironment =
  | "production"
  | "staging"
  | "development"
  | "test"
  | "sandbox"
  | "unknown";


export type ModelDeploymentTarget =
  | "kubernetes"
  | "azure-ml"
  | "aws-sagemaker"
  | "google-vertex-ai"
  | "container"
  | "serverless"
  | "edge"
  | "custom";


export type ModelDriftState =
  | "none"
  | "warning"
  | "detected"
  | "unknown";


export interface ModelDeployment {
  id: string;

  name: string;

  description?: string;

  modelId: string;

  modelName: string;

  modelVersion: string;

  state?: ModelDeploymentState;

  mode?: ModelDeploymentMode;

  health?: ModelDeploymentHealth;

  risk?: ModelDeploymentRisk;

  status?: OperationalStatus;

  environment?: ModelDeploymentEnvironment;

  target?: ModelDeploymentTarget;

  provider?: string;

  endpoint?: string;

  region?: string;

  namespace?: string;

  ownerTeam?: string;

  requestedReplicas?: number | null;

  readyReplicas?: number | null;

  minimumReplicas?: number | null;

  maximumReplicas?: number | null;

  trafficPercent?: number | null;

  requestsPerMinute?: number | null;

  averageLatencyMs?: number | null;

  p95LatencyMs?: number | null;

  errorRate?: number | null;

  successRate?: number | null;

  inferenceCount?: number | null;

  driftState?: ModelDriftState;

  driftScore?: number | null;

  rollbackAvailable?: boolean;

  previousModelVersion?: string;

  deployedAt?: string;

  updatedAt?: string;

  lastInferenceAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


type DeploymentStateFilter =
  | ModelDeploymentState
  | "active"
  | "all";


type DeploymentModeFilter =
  | ModelDeploymentMode
  | "all";


type DeploymentEnvironmentFilter =
  | ModelDeploymentEnvironment
  | "all";


type DeploymentHealthFilter =
  | ModelDeploymentHealth
  | "all";


type DeploymentOrder =
  | "updated"
  | "name"
  | "health"
  | "traffic"
  | "latency"
  | "errors";


export interface ModelDeploymentExplorerProps {
  deployments?: ModelDeployment[];

  loading?: boolean;

  initialState?: DeploymentStateFilter;

  initialEnvironment?: DeploymentEnvironmentFilter;

  onDeploymentSelect?: (
    deployment: ModelDeployment,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const STATE_OPTIONS = [
  {
    value: "all",
    label: "All deployment states",
  },
  {
    value: "active",
    label: "All active",
  },
  {
    value: "pending",
    label: "Pending",
  },
  {
    value: "deploying",
    label: "Deploying",
  },
  {
    value: "running",
    label: "Running",
  },
  {
    value: "degraded",
    label: "Degraded",
  },
  {
    value: "failed",
    label: "Failed",
  },
  {
    value: "paused",
    label: "Paused",
  },
  {
    value: "stopped",
    label: "Stopped",
  },
  {
    value: "rolling-back",
    label: "Rolling Back",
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
  {
    value: "unknown",
    label: "Unknown",
  },
];


const HEALTH_OPTIONS = [
  {
    value: "all",
    label: "All health states",
  },
  {
    value: "healthy",
    label: "Healthy",
  },
  {
    value: "warning",
    label: "Warning",
  },
  {
    value: "critical",
    label: "Critical",
  },
  {
    value: "unknown",
    label: "Unknown",
  },
];


const ORDER_OPTIONS = [
  {
    value: "updated",
    label: "Recently updated",
  },
  {
    value: "name",
    label: "Deployment name",
  },
  {
    value: "health",
    label: "Health priority",
  },
  {
    value: "traffic",
    label: "Highest traffic",
  },
  {
    value: "latency",
    label: "Highest latency",
  },
  {
    value: "errors",
    label: "Highest error rate",
  },
];


const ACTIVE_STATES:
  ModelDeploymentState[] = [
    "pending",
    "deploying",
    "running",
    "degraded",
    "rolling-back",
  ];


const HEALTH_PRIORITY:
  Record<
    ModelDeploymentHealth,
    number
  > = {
    critical: 4,
    warning: 3,
    unknown: 2,
    healthy: 1,
  };


/* =========================================================
   Helpers
   ========================================================= */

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


function stateIcon(
  state?: ModelDeploymentState,
): LucideIcon {
  switch (state) {
    case "running":
      return CheckCircle2;

    case "pending":
    case "deploying":
      return RefreshCw;

    case "degraded":
    case "rolling-back":
      return TriangleAlert;

    case "failed":
      return XCircle;

    case "paused":
      return PauseCircle;

    case "stopped":
      return Server;

    default:
      return Rocket;
  }
}


function targetIcon(
  target?: ModelDeploymentTarget,
): LucideIcon {
  switch (target) {
    case "kubernetes":
    case "container":
      return Server;

    case "azure-ml":
    case "aws-sagemaker":
    case "google-vertex-ai":
      return Cloud;

    case "serverless":
      return Activity;

    case "edge":
      return Cpu;

    default:
      return Rocket;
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


function trafficWidth(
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
    100,
    Math.max(0, value),
  )}%`;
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
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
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


function matchesState(
  state: ModelDeploymentState,
  filter: DeploymentStateFilter,
): boolean {
  if (filter === "all") {
    return true;
  }

  if (filter === "active") {
    return ACTIVE_STATES.includes(
      state,
    );
  }

  return state === filter;
}


/* =========================================================
   Loading
   ========================================================= */

function DeploymentSkeleton() {
  return (
    <div
      className="model-deployment-explorer__item model-deployment-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="model-deployment-explorer__skeleton-icon" />

      <div className="model-deployment-explorer__skeleton-copy">
        <div className="model-deployment-explorer__skeleton model-deployment-explorer__skeleton--title" />

        <div className="model-deployment-explorer__skeleton model-deployment-explorer__skeleton--description" />

        <div className="model-deployment-explorer__skeleton model-deployment-explorer__skeleton--metadata" />
      </div>

      <div className="model-deployment-explorer__skeleton model-deployment-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   ModelDeploymentExplorer
   ========================================================= */

export function ModelDeploymentExplorer({
  deployments = [],
  loading = false,
  initialState = "active",
  initialEnvironment = "all",
  onDeploymentSelect,
  className,
}: ModelDeploymentExplorerProps) {
  const [
    query,
    setQuery,
  ] = useState("");

  const [
    stateFilter,
    setStateFilter,
  ] = useState<DeploymentStateFilter>(
    initialState,
  );

  const [
    modeFilter,
    setModeFilter,
  ] = useState<DeploymentModeFilter>(
    "all",
  );

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState<DeploymentEnvironmentFilter>(
    initialEnvironment,
  );

  const [
    healthFilter,
    setHealthFilter,
  ] = useState<DeploymentHealthFilter>(
    "all",
  );

  const [
    order,
    setOrder,
  ] = useState<DeploymentOrder>(
    "updated",
  );


  const filteredDeployments =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return [...deployments]
        .filter((deployment) => {
          const state =
            deployment.state ??
            "unknown";

          const health =
            deployment.health ??
            "unknown";

          const environment =
            deployment.environment ??
            "unknown";


          const matchesMode =
            modeFilter === "all" ||
            deployment.mode ===
              modeFilter;


          const matchesEnvironment =
            environmentFilter === "all" ||
            environment ===
              environmentFilter;


          const matchesHealth =
            healthFilter === "all" ||
            health ===
              healthFilter;


          const matchesSearch =
            search.length === 0 ||
            deployment.id
              .toLowerCase()
              .includes(search) ||
            deployment.name
              .toLowerCase()
              .includes(search) ||
            deployment.modelId
              .toLowerCase()
              .includes(search) ||
            deployment.modelName
              .toLowerCase()
              .includes(search) ||
            deployment.modelVersion
              .toLowerCase()
              .includes(search) ||
            deployment.description
              ?.toLowerCase()
              .includes(search) ||
            deployment.provider
              ?.toLowerCase()
              .includes(search) ||
            deployment.region
              ?.toLowerCase()
              .includes(search) ||
            deployment.namespace
              ?.toLowerCase()
              .includes(search) ||
            deployment.ownerTeam
              ?.toLowerCase()
              .includes(search) ||
            deployment.endpoint
              ?.toLowerCase()
              .includes(search);


          return (
            matchesState(
              state,
              stateFilter,
            ) &&
            matchesMode &&
            matchesEnvironment &&
            matchesHealth &&
            matchesSearch
          );
        })
        .sort((left, right) => {
          if (order === "name") {
            return left.name.localeCompare(
              right.name,
            );
          }


          if (order === "health") {
            return (
              HEALTH_PRIORITY[
                right.health ??
                  "unknown"
              ] -
              HEALTH_PRIORITY[
                left.health ??
                  "unknown"
              ]
            );
          }


          if (order === "traffic") {
            return (
              sortableNumber(
                right.trafficPercent,
              ) -
              sortableNumber(
                left.trafficPercent,
              )
            );
          }


          if (order === "latency") {
            return (
              sortableNumber(
                right.p95LatencyMs,
              ) -
              sortableNumber(
                left.p95LatencyMs,
              )
            );
          }


          if (order === "errors") {
            return (
              sortableNumber(
                right.errorRate,
              ) -
              sortableNumber(
                left.errorRate,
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
      deployments,
      query,
      stateFilter,
      modeFilter,
      environmentFilter,
      healthFilter,
      order,
    ]);


  const classes = [
    "model-deployment-explorer",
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
          className="model-deployment-explorer__sr-only"
          role="status"
        >
          Loading model deployments.
        </span>
      )}


      {/* ===================================================
          Controls
          =================================================== */}

      <div className="model-deployment-explorer__controls">
        <div className="model-deployment-explorer__search">
          <Search
            value={query}
            onValueChange={setQuery}
            placeholder="Search deployments, models, versions, providers, regions, namespaces, or endpoints..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Deployment state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value as DeploymentStateFilter,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Deployment mode"
          value={modeFilter}
          onChange={(event) =>
            setModeFilter(
              event.target.value as DeploymentModeFilter,
            )
          }
          options={MODE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Deployment environment"
          value={environmentFilter}
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value as DeploymentEnvironmentFilter,
            )
          }
          options={ENVIRONMENT_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Deployment health"
          value={healthFilter}
          onChange={(event) =>
            setHealthFilter(
              event.target.value as DeploymentHealthFilter,
            )
          }
          options={HEALTH_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Deployment ordering"
          value={order}
          onChange={(event) =>
            setOrder(
              event.target.value as DeploymentOrder,
            )
          }
          options={ORDER_OPTIONS}
          selectSize="sm"
        />

        <div
          className="model-deployment-explorer__context"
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
            <span className="model-deployment-explorer__sr-only">
              Matching deployments:{" "}
            </span>

            {loading
              ? "Loading"
              : filteredDeployments.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Visual Header
          =================================================== */}

      <div
        className="model-deployment-explorer__header"
        aria-hidden="true"
      >
        <span>Deployment</span>
        <span>Target</span>
        <span>State</span>
        <span>Health</span>
        <span>Replicas</span>
        <span>Traffic</span>
        <span>Performance</span>
        <span>Drift</span>
        <span>Updated</span>
        <span />
      </div>


      {/* ===================================================
          Deployment List
          =================================================== */}

      <div
        className="model-deployment-explorer__list"
        aria-label="Model deployments"
      >
        {loading ? (
          Array.from({
            length: 8,
          }).map((_, index) => (
            <DeploymentSkeleton
              key={index}
            />
          ))
        ) : filteredDeployments.length ===
          0 ? (
          <div className="model-deployment-explorer__empty">
            <EmptyState
              title={
                deployments.length === 0
                  ? "No model deployments"
                  : "No matching deployments"
              }
              description={
                deployments.length === 0
                  ? "Online, batch, streaming, canary, shadow, and offline model deployments will appear here when the deployment service is connected."
                  : "No model deployments match the current search and filter selection."
              }
              icon={
                <Rocket
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </div>
        ) : (
          filteredDeployments.map(
            (deployment) => {
              const state =
                deployment.state ??
                "unknown";

              const health =
                deployment.health ??
                "unknown";

              const drift =
                deployment.driftState ??
                "unknown";

              const StateIcon =
                stateIcon(state);

              const TargetIcon =
                targetIcon(
                  deployment.target,
                );


              return (
                <button
                  key={deployment.id}
                  type="button"
                  className="model-deployment-explorer__item"
                  aria-label={[
                    deployment.name,
                    deployment.modelName,
                    `version ${deployment.modelVersion}`,
                    stateLabel(state),
                    `${healthLabel(
                      health,
                    )} health`,
                    modeLabel(
                      deployment.mode,
                    ),
                    driftLabel(drift),
                  ].join(", ")}
                  onClick={() =>
                    onDeploymentSelect?.(
                      deployment,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Identity
                      ---------------------------------------- */}

                  <div className="model-deployment-explorer__identity">
                    <div
                      className={[
                        "model-deployment-explorer__icon",
                        `model-deployment-explorer__icon--${state}`,
                      ].join(" ")}
                    >
                      <StateIcon
                        size={17}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </div>

                    <div className="model-deployment-explorer__identity-copy">
                      <div className="model-deployment-explorer__title-row">
                        <span className="model-deployment-explorer__environment">
                          {deployment.environment ??
                            "unknown"}
                        </span>

                        <strong>
                          {deployment.name}
                        </strong>
                      </div>

                      <span className="model-deployment-explorer__description">
                        {deployment.modelName}
                        {" · "}
                        v{deployment.modelVersion}
                      </span>

                      <div className="model-deployment-explorer__identity-meta">
                        <span>
                          ID{" "}
                          <strong>
                            {deployment.id}
                          </strong>
                        </span>

                        <span>
                          Mode{" "}
                          <strong>
                            {modeLabel(
                              deployment.mode,
                            )}
                          </strong>
                        </span>

                        {deployment.ownerTeam && (
                          <span>
                            Owner{" "}
                            <strong>
                              {deployment.ownerTeam}
                            </strong>
                          </span>
                        )}

                        {deployment.rollbackAvailable && (
                          <span className="model-deployment-explorer__rollback">
                            Rollback available
                          </span>
                        )}
                      </div>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Target
                      ---------------------------------------- */}

                  <div className="model-deployment-explorer__target">
                    <TargetIcon
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {targetLabel(
                          deployment.target,
                        )}
                      </span>

                      <small>
                        {deployment.region ??
                          deployment.namespace ??
                          deployment.provider ??
                          "--"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "model-deployment-explorer__state",
                      `model-deployment-explorer__state--${state}`,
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
                      Health
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      deployment.status ??
                      healthStatus(health)
                    }
                    label={
                      healthLabel(health)
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      Replicas
                      ---------------------------------------- */}

                  <div className="model-deployment-explorer__replicas">
                    <strong>
                      <span className="model-deployment-explorer__sr-only">
                        Ready replicas:{" "}
                      </span>

                      {displayNumber(
                        deployment.readyReplicas,
                      )}
                      /
                      {displayNumber(
                        deployment.requestedReplicas,
                      )}
                    </strong>

                    <span>
                      {displayNumber(
                        deployment.minimumReplicas,
                      )}
                      {"–"}
                      {displayNumber(
                        deployment.maximumReplicas,
                      )}
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Traffic
                      ---------------------------------------- */}

                  <div className="model-deployment-explorer__traffic">
                    <div className="model-deployment-explorer__traffic-heading">
                      <span>
                        {formatTraffic(
                          deployment.trafficPercent,
                        )}
                      </span>

                      <small>
                        {displayNumber(
                          deployment.requestsPerMinute,
                        )}{" "}
                        rpm
                      </small>
                    </div>

                    <div className="model-deployment-explorer__traffic-track">
                      <div
                        className="model-deployment-explorer__traffic-value"
                        style={{
                          width:
                            trafficWidth(
                              deployment.trafficPercent,
                            ),
                        }}
                      />
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Performance
                      ---------------------------------------- */}

                  <div className="model-deployment-explorer__performance">
                    <strong>
                      <span className="model-deployment-explorer__sr-only">
                        P95 latency:{" "}
                      </span>

                      {formatLatency(
                        deployment.p95LatencyMs,
                      )}
                    </strong>

                    <span>
                      Error{" "}
                      {formatRate(
                        deployment.errorRate,
                      )}
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Drift
                      ---------------------------------------- */}

                  <div className="model-deployment-explorer__drift">
                    <StatusBadge
                      status={
                        driftStatus(drift)
                      }
                      label={
                        driftLabel(drift)
                      }
                      size="sm"
                    />

                    <span>
                      Score{" "}
                      {formatRate(
                        deployment.driftScore,
                      )}
                    </span>
                  </div>


                  {/* ----------------------------------------
                      Updated
                      ---------------------------------------- */}

                  <span className="model-deployment-explorer__timestamp">
                    <Clock3
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span className="model-deployment-explorer__sr-only">
                      Last updated:{" "}
                    </span>

                    {formatTimestamp(
                      deployment.updatedAt,
                    )}
                  </span>


                  <ChevronRight
                    className="model-deployment-explorer__chevron"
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
          Safety Notice
          =================================================== */}

      {deployments.length > 0 && (
        <div className="model-deployment-explorer__notice">
          <ShieldCheck
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Deployment actions must validate model approval, artifact integrity, target authorization, evaluation gates, traffic policy, capacity, rollback readiness, and governance state on the server before changing production inference.
          </span>
        </div>
      )}
    </div>
  );
}


export default ModelDeploymentExplorer;
