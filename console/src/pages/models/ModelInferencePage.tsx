import {
  Activity,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  Cpu,
  Gauge,
  Layers3,
  MemoryStick,
  RefreshCw,
  Server,
  ShieldCheck,
  TriangleAlert,
  XCircle,
  Zap,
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

import InferenceHealthPanel from "@/features/models/inference/components/InferenceHealthPanel";

import type {
  InferenceAccelerator,
  InferenceEndpointHealth,
  InferenceEndpointState,
  InferenceHealthState,
  InferenceHealthSummary,
} from "@/features/models/inference/components/InferenceHealthPanel";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./ModelInferencePage.css";


/* =========================================================
   OSHA Console
   Model Inference
   ========================================================= */

/*
 * Inference data remains empty until model-serving,
 * telemetry, request-accounting, queue, accelerator,
 * autoscaling, token-usage, and audit APIs are connected.
 *
 * Prompt content, response content, endpoint credentials,
 * provider secrets, and sensitive inference inputs must not
 * be returned to this page unless explicitly authorized and
 * appropriately redacted.
 */
const INFERENCE_HEALTH:
  InferenceHealthSummary | undefined =
  undefined;


/* =========================================================
   Scope
   ========================================================= */

const MODEL_OPTIONS = [
  {
    value: "all",
    label: "All models",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const REGION_OPTIONS = [
  {
    value: "all",
    label: "All regions",
  },
];


const ACCELERATOR_OPTIONS = [
  {
    value: "all",
    label: "All accelerators",
  },
  {
    value: "cpu",
    label: "CPU",
  },
  {
    value: "gpu",
    label: "GPU",
  },
  {
    value: "tpu",
    label: "TPU",
  },
  {
    value: "npu",
    label: "NPU",
  },
  {
    value: "mixed",
    label: "Mixed",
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


function normalizeRate(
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
  const normalized =
    normalizeRate(value);

  if (normalized === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 2,
    },
  ).format(normalized);
}


function rateWidth(
  value?: number | null,
): string {
  const normalized =
    normalizeRate(value);

  return normalized === null
    ? "0%"
    : `${normalized * 100}%`;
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
      second: "2-digit",
    },
  ).format(date);
}


function healthLabel(
  health?: InferenceHealthState,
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


function healthStatus(
  health?: InferenceHealthState,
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


function endpointStateLabel(
  state?: InferenceEndpointState,
): string {
  switch (state) {
    case "ready":
      return "Ready";

    case "warming":
      return "Warming";

    case "degraded":
      return "Degraded";

    case "unavailable":
      return "Unavailable";

    case "paused":
      return "Paused";

    default:
      return "Unknown";
  }
}


function endpointStateStatus(
  state?: InferenceEndpointState,
): OperationalStatus {
  switch (state) {
    case "ready":
      return "healthy";

    case "warming":
      return "info";

    case "degraded":
      return "warning";

    case "unavailable":
      return "critical";

    default:
      return "unknown";
  }
}


function acceleratorLabel(
  accelerator?: InferenceAccelerator,
): string {
  switch (accelerator) {
    case "cpu":
      return "CPU";

    case "gpu":
      return "GPU";

    case "tpu":
      return "TPU";

    case "npu":
      return "NPU";

    case "mixed":
      return "Mixed";

    default:
      return "Unknown";
  }
}


/* =========================================================
   ModelInferencePage
   ========================================================= */

export function ModelInferencePage() {
  const endpoints =
    INFERENCE_HEALTH?.endpoints ??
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
    regionFilter,
    setRegionFilter,
  ] = useState("all");

  const [
    acceleratorFilter,
    setAcceleratorFilter,
  ] = useState("all");

  const [
    selectedEndpoint,
    setSelectedEndpoint,
  ] = useState<InferenceEndpointHealth | null>(
    null,
  );


  const filteredEndpoints =
    useMemo(() => {
      return endpoints.filter(
        (endpoint) => {
          const matchesModel =
            modelFilter === "all" ||
            endpoint.modelId ===
              modelFilter;

          const matchesEnvironment =
            environmentFilter === "all" ||
            endpoint.environment ===
              environmentFilter;

          const matchesRegion =
            regionFilter === "all" ||
            endpoint.region ===
              regionFilter;

          const matchesAccelerator =
            acceleratorFilter === "all" ||
            endpoint.accelerator ===
              acceleratorFilter;

          return (
            matchesModel &&
            matchesEnvironment &&
            matchesRegion &&
            matchesAccelerator
          );
        },
      );
    }, [
      endpoints,
      modelFilter,
      environmentFilter,
      regionFilter,
      acceleratorFilter,
    ]);


  const filteredSummary =
    useMemo<InferenceHealthSummary | undefined>(
      () => {
        if (!INFERENCE_HEALTH) {
          return undefined;
        }

        return {
          ...INFERENCE_HEALTH,

          totalEndpoints:
            filteredEndpoints.length,

          healthyEndpoints:
            filteredEndpoints.filter(
              (endpoint) =>
                endpoint.health ===
                "healthy",
            ).length,

          warningEndpoints:
            filteredEndpoints.filter(
              (endpoint) =>
                endpoint.health ===
                "warning",
            ).length,

          criticalEndpoints:
            filteredEndpoints.filter(
              (endpoint) =>
                endpoint.health ===
                "critical",
            ).length,

          requestsPerMinute:
            filteredEndpoints.reduce(
              (total, endpoint) =>
                total +
                (
                  endpoint.requestsPerMinute ??
                  0
                ),
              0,
            ),

          queueDepth:
            filteredEndpoints.reduce(
              (total, endpoint) =>
                total +
                (
                  endpoint.queueDepth ??
                  0
                ),
              0,
            ),

          activeReplicas:
            filteredEndpoints.reduce(
              (total, endpoint) =>
                total +
                (
                  endpoint.readyReplicas ??
                  0
                ),
              0,
            ),

          desiredReplicas:
            filteredEndpoints.reduce(
              (total, endpoint) =>
                total +
                (
                  endpoint.replicas ??
                  0
                ),
              0,
            ),

          endpoints:
            filteredEndpoints,
        };
      },
      [filteredEndpoints],
    );


  const acceleratorSummary =
    useMemo(() => {
      return filteredEndpoints.reduce(
        (
          result,
          endpoint,
        ) => {
          const accelerator =
            endpoint.accelerator ??
            "unknown";

          result[accelerator] += 1;

          return result;
        },
        {
          cpu: 0,
          gpu: 0,
          tpu: 0,
          npu: 0,
          mixed: 0,
          unknown: 0,
        } satisfies Record<
          InferenceAccelerator,
          number
        >,
      );
    }, [filteredEndpoints]);


  return (
    <ContentArea
      size="wide"
      className="model-inference-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Models"
        title="Inference"
        description="Monitor production inference endpoints, request throughput, latency percentiles, errors, timeouts, queues, replicas, accelerator utilization, and language-model token runtime."
        status={
          <div className="model-inference-page__header-status">
            <StatusBadge
              status={
                INFERENCE_HEALTH?.status ??
                healthStatus(
                  INFERENCE_HEALTH?.health,
                )
              }
              label={
                INFERENCE_HEALTH
                  ? healthLabel(
                      INFERENCE_HEALTH.health,
                    )
                  : "Awaiting data"
              }
              size="sm"
              showDot
            />

            <span>
              Last inference{" "}
              {formatTimestamp(
                INFERENCE_HEALTH?.lastInferenceAt,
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
              Test Inference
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

      <div className="model-inference-page__scope">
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
          label="Region"
          value={regionFilter}
          onChange={(event) =>
            setRegionFilter(
              event.target.value,
            )
          }
          options={REGION_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Accelerator"
          value={acceleratorFilter}
          onChange={(event) =>
            setAcceleratorFilter(
              event.target.value,
            )
          }
          options={ACCELERATOR_OPTIONS}
          selectSize="sm"
        />

        <div className="model-inference-page__scope-count">
          <Server
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Endpoints
          </span>

          <strong>
            {INFERENCE_HEALTH
              ? filteredEndpoints.length
              : "--"}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Summary
          =================================================== */}

      <ContentSection
        title="Inference Summary"
        description="Current endpoint availability, throughput, queue pressure, and reliability."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Healthy Endpoints"
            value={
              filteredSummary
                ? displayNumber(
                    filteredSummary.healthyEndpoints,
                  )
                : "--"
            }
            label="Endpoints operating normally"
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
            title="Requests / Minute"
            value={
              filteredSummary
                ? displayNumber(
                    filteredSummary.requestsPerMinute,
                  )
                : "--"
            }
            label="Current request throughput"
            icon={
              <Zap
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Queue Depth"
            value={
              filteredSummary
                ? displayNumber(
                    filteredSummary.queueDepth,
                  )
                : "--"
            }
            label="Requests awaiting execution"
            icon={
              <Layers3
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
              filteredSummary
                ? (
                    filteredSummary.warningEndpoints ??
                    0
                  ) +
                  (
                    filteredSummary.criticalEndpoints ??
                    0
                  )
                : "--"
            }
            label="Warning or critical endpoints"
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
          Shared Inference Panel
          =================================================== */}

      <ContentSection
        title="Inference Runtime"
        description="Endpoint health, traffic, latency, failures, queues, compute utilization, and token telemetry."
      >
        <InferenceHealthPanel
          inference={filteredSummary}
          onEndpointSelect={
            setSelectedEndpoint
          }
        />
      </ContentSection>


      {/* ===================================================
          Endpoint State / Replicas
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-7">
            <CardHeader
              title="Endpoint State"
              description="Inference endpoints by serving state."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-inference-page__states">
                <div>
                  <span>
                    Ready
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Warming
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Degraded
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Unavailable
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Paused
                  </span>

                  <strong>--</strong>
                </div>

                <div>
                  <span>
                    Unknown
                  </span>

                  <strong>--</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Serving Capacity"
              description="Ready and desired model-serving replicas."
              icon={
                <Layers3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-inference-page__capacity">
                <div>
                  <span>
                    Ready Replicas
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.activeReplicas,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Desired Replicas
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.desiredReplicas,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Replica Deficit
                  </span>

                  <strong>
                    {filteredSummary
                      ? displayNumber(
                          Math.max(
                            0,
                            (
                              filteredSummary.desiredReplicas ??
                              0
                            ) -
                              (
                                filteredSummary.activeReplicas ??
                                0
                              ),
                          ),
                        )
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Queue Depth
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.queueDepth,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Latency / Reliability
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-6">
            <CardHeader
              title="Latency Percentiles"
              description="Aggregate endpoint response latency."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-inference-page__latency">
                <div>
                  <span>
                    P50
                  </span>

                  <strong>
                    {formatLatency(
                      filteredSummary?.p50LatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    P95
                  </span>

                  <strong>
                    {formatLatency(
                      filteredSummary?.p95LatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    P99
                  </span>

                  <strong>
                    {formatLatency(
                      filteredSummary?.p99LatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Inference
                  </span>

                  <strong>
                    {formatTimestamp(
                      filteredSummary?.lastInferenceAt,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-6">
            <CardHeader
              title="Request Reliability"
              description="Success, failure, and timeout posture."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-inference-page__reliability">
                <div>
                  <span>
                    Successful
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.successfulRequests,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Failed
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.failedRequests,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Error Rate
                  </span>

                  <strong>
                    {formatRate(
                      filteredSummary?.errorRate,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Timeout Rate
                  </span>

                  <strong>
                    {formatRate(
                      filteredSummary?.timeoutRate,
                    )}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Accelerators / Tokens
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>
          <Card className="content-span-5">
            <CardHeader
              title="Accelerators"
              description="Inference endpoints by compute accelerator."
              icon={
                <Cpu
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-inference-page__accelerators">
                <div>
                  <span>
                    CPU
                  </span>

                  <strong>
                    {INFERENCE_HEALTH
                      ? acceleratorSummary.cpu
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    GPU
                  </span>

                  <strong>
                    {INFERENCE_HEALTH
                      ? acceleratorSummary.gpu
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    TPU / NPU
                  </span>

                  <strong>
                    {INFERENCE_HEALTH
                      ? acceleratorSummary.tpu +
                        acceleratorSummary.npu
                      : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Mixed
                  </span>

                  <strong>
                    {INFERENCE_HEALTH
                      ? acceleratorSummary.mixed
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Token Runtime"
              description="Language-model token throughput and cache behavior."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="model-inference-page__tokens">
                <div>
                  <span>
                    Prompt Tokens
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.promptTokens,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Completion Tokens
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.completionTokens,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Cached Tokens
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.cachedTokens,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Cache Hit Rate
                  </span>

                  <strong>
                    {formatRate(
                      filteredSummary?.cacheHitRate,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Average Tokens / Request
                  </span>

                  <strong>
                    {displayNumber(
                      filteredSummary?.averageTokensPerRequest,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Total Tokens
                  </span>

                  <strong>
                    {filteredSummary
                      ? displayNumber(
                          (
                            filteredSummary.promptTokens ??
                            0
                          ) +
                            (
                              filteredSummary.completionTokens ??
                              0
                            ),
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
          Activity
          =================================================== */}

      <ContentSection
        title="Inference Activity"
        description="Recent endpoint changes, scaling events, traffic anomalies, queue pressure, failures, timeouts, and serving incidents."
      >
        <EmptyState
          title="No inference activity"
          description="Inference runtime and endpoint activity will appear here when serving-event and audit data are connected."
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
          Endpoint Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedEndpoint !== null
        }
        title={
          selectedEndpoint?.name ??
          "Inference Endpoint"
        }
        description={
          selectedEndpoint
            ? `${selectedEndpoint.modelName} version ${selectedEndpoint.modelVersion}`
            : undefined
        }
        eyebrow={
          selectedEndpoint
            ? `${selectedEndpoint.environment ?? "Unknown environment"} · ${selectedEndpoint.region ?? "Unknown region"}`
            : "Inference Endpoint"
        }
        status={
          selectedEndpoint ? (
            <StatusBadge
              status={
                selectedEndpoint.status ??
                healthStatus(
                  selectedEndpoint.health,
                )
              }
              label={
                healthLabel(
                  selectedEndpoint.health,
                )
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedEndpoint(null)
        }
      >
        {selectedEndpoint && (
          <div className="model-inference-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="model-inference-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {endpointStateLabel(
                    selectedEndpoint.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Ready Replicas
                </span>

                <strong>
                  {displayNumber(
                    selectedEndpoint.readyReplicas,
                  )}
                  /
                  {displayNumber(
                    selectedEndpoint.replicas,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Throughput
                </span>

                <strong>
                  {displayNumber(
                    selectedEndpoint.requestsPerMinute,
                  )}{" "}
                  rpm
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Endpoint Identity
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Endpoint
              </h3>

              <div className="model-inference-page__identity">
                <div className="model-inference-page__identity-icon">
                  <Server
                    size={19}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <span>
                    {selectedEndpoint.environment ??
                      "Unknown environment"}
                  </span>

                  <strong>
                    {selectedEndpoint.name}
                  </strong>

                  <small>
                    {selectedEndpoint.id}
                  </small>
                </div>

                <StatusBadge
                  status={
                    endpointStateStatus(
                      selectedEndpoint.state,
                    )
                  }
                  label={
                    endpointStateLabel(
                      selectedEndpoint.state,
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
                  {selectedEndpoint.modelId}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model Name
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEndpoint.modelName}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model Version
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEndpoint.modelVersion}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Deployment ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEndpoint.deploymentId ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Location
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Location
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEndpoint.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Region
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEndpoint.region ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Accelerator
                </span>

                <span className="detail-drawer__field-value">
                  {acceleratorLabel(
                    selectedEndpoint.accelerator,
                  )}
                </span>
              </div>

              {selectedEndpoint.endpoint && (
                <div className="model-inference-page__endpoint">
                  <span>
                    Endpoint Address
                  </span>

                  <strong>
                    {selectedEndpoint.endpoint}
                  </strong>
                </div>
              )}
            </div>


            {/* ---------------------------------------------
                Performance
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Performance
              </h3>

              <div className="model-inference-page__performance-detail">
                <div>
                  <Clock3
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    P50 Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedEndpoint.p50LatencyMs,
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
                      selectedEndpoint.p95LatencyMs,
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
                    P99 Latency
                  </span>

                  <strong>
                    {formatLatency(
                      selectedEndpoint.p99LatencyMs,
                    )}
                  </strong>
                </div>

                <div>
                  <Zap
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Requests / Minute
                  </span>

                  <strong>
                    {displayNumber(
                      selectedEndpoint.requestsPerMinute,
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
                      selectedEndpoint.errorRate,
                    )}
                  </strong>
                </div>

                <div>
                  <XCircle
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Timeout Rate
                  </span>

                  <strong>
                    {formatRate(
                      selectedEndpoint.timeoutRate,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Runtime Utilization
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Runtime Utilization
              </h3>

              <div className="model-inference-page__utilization-detail">
                <div>
                  <div>
                    <Cpu
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      CPU
                    </span>

                    <strong>
                      {formatRate(
                        selectedEndpoint.cpuUtilization,
                      )}
                    </strong>
                  </div>

                  <div className="model-inference-page__utilization-track">
                    <div
                      className="model-inference-page__utilization-value"
                      style={{
                        width:
                          rateWidth(
                            selectedEndpoint.cpuUtilization,
                          ),
                      }}
                    />
                  </div>
                </div>

                <div>
                  <div>
                    <MemoryStick
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Memory
                    </span>

                    <strong>
                      {formatRate(
                        selectedEndpoint.memoryUtilization,
                      )}
                    </strong>
                  </div>

                  <div className="model-inference-page__utilization-track">
                    <div
                      className="model-inference-page__utilization-value"
                      style={{
                        width:
                          rateWidth(
                            selectedEndpoint.memoryUtilization,
                          ),
                      }}
                    />
                  </div>
                </div>

                <div>
                  <div>
                    <Gauge
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      GPU
                    </span>

                    <strong>
                      {formatRate(
                        selectedEndpoint.gpuUtilization,
                      )}
                    </strong>
                  </div>

                  <div className="model-inference-page__utilization-track">
                    <div
                      className="model-inference-page__utilization-value"
                      style={{
                        width:
                          rateWidth(
                            selectedEndpoint.gpuUtilization,
                          ),
                      }}
                    />
                  </div>
                </div>

                <div>
                  <div>
                    <MemoryStick
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      GPU Memory
                    </span>

                    <strong>
                      {formatRate(
                        selectedEndpoint.gpuMemoryUtilization,
                      )}
                    </strong>
                  </div>

                  <div className="model-inference-page__utilization-track">
                    <div
                      className="model-inference-page__utilization-value"
                      style={{
                        width:
                          rateWidth(
                            selectedEndpoint.gpuMemoryUtilization,
                          ),
                      }}
                    />
                  </div>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Queue and Timing
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Queue and Timing
              </h3>

              <div className="model-inference-page__timing">
                <div>
                  <span>
                    Queue Depth
                  </span>

                  <strong>
                    {displayNumber(
                      selectedEndpoint.queueDepth,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Inference
                  </span>

                  <strong>
                    {formatTimestamp(
                      selectedEndpoint.lastInferenceAt,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Error
                --------------------------------------------- */}

            {selectedEndpoint.lastError && (
              <div className="model-inference-page__error">
                <TriangleAlert
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Last Inference Error
                  </strong>

                  <span>
                    {selectedEndpoint.lastError}
                  </span>
                </div>
              </div>
            )}


            {/* ---------------------------------------------
                Enforcement
                --------------------------------------------- */}

            <div className="model-inference-page__notice">
              <ShieldCheck
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Serving controls must remain server-authoritative
                </strong>

                <span>
                  Request routing, throttling, autoscaling, failover, model-version selection, content filtering, authorization, privacy controls, and rollback must use current serving-layer state. Never expose raw secrets, unredacted sensitive prompts, or unrestricted model responses through operational telemetry.
                </span>
              </div>
            </div>

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default ModelInferencePage;
