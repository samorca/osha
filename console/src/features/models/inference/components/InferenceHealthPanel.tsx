import {
  Activity,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  Cpu,
  Gauge,
  Layers3,
  MemoryStick,
  Server,
  ShieldCheck,
  Timer,
  TriangleAlert,
  XCircle,
  Zap,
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

import "./InferenceHealthPanel.css";


/* =========================================================
   OSHA Console
   Inference Health Panel
   ========================================================= */

export type InferenceHealthState =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown";


export type InferenceEndpointState =
  | "ready"
  | "warming"
  | "degraded"
  | "unavailable"
  | "paused"
  | "unknown";


export type InferenceAccelerator =
  | "cpu"
  | "gpu"
  | "tpu"
  | "npu"
  | "mixed"
  | "unknown";


export interface InferenceEndpointHealth {
  id: string;

  name: string;

  modelId: string;

  modelName: string;

  modelVersion: string;

  deploymentId?: string;

  environment?: string;

  region?: string;

  endpoint?: string;

  state?: InferenceEndpointState;

  health?: InferenceHealthState;

  status?: OperationalStatus;

  replicas?: number | null;

  readyReplicas?: number | null;

  queueDepth?: number | null;

  requestsPerMinute?: number | null;

  p50LatencyMs?: number | null;

  p95LatencyMs?: number | null;

  p99LatencyMs?: number | null;

  errorRate?: number | null;

  timeoutRate?: number | null;

  accelerator?: InferenceAccelerator;

  cpuUtilization?: number | null;

  memoryUtilization?: number | null;

  gpuUtilization?: number | null;

  gpuMemoryUtilization?: number | null;

  lastInferenceAt?: string;

  lastError?: string;
}


export interface InferenceHealthSummary {
  status?: OperationalStatus;

  health?: InferenceHealthState;

  totalEndpoints?: number | null;

  healthyEndpoints?: number | null;

  warningEndpoints?: number | null;

  criticalEndpoints?: number | null;

  totalRequests?: number | null;

  requestsPerMinute?: number | null;

  successfulRequests?: number | null;

  failedRequests?: number | null;

  timedOutRequests?: number | null;

  errorRate?: number | null;

  timeoutRate?: number | null;

  p50LatencyMs?: number | null;

  p95LatencyMs?: number | null;

  p99LatencyMs?: number | null;

  queueDepth?: number | null;

  activeReplicas?: number | null;

  desiredReplicas?: number | null;

  cpuUtilization?: number | null;

  memoryUtilization?: number | null;

  gpuUtilization?: number | null;

  gpuMemoryUtilization?: number | null;

  promptTokens?: number | null;

  completionTokens?: number | null;

  cachedTokens?: number | null;

  cacheHitRate?: number | null;

  averageTokensPerRequest?: number | null;

  lastInferenceAt?: string;

  endpoints?: InferenceEndpointHealth[];
}


export interface InferenceHealthPanelProps {
  inference?: InferenceHealthSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onEndpointSelect?: (
    endpoint: InferenceEndpointHealth,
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


/*
 * Utilization and rate fields use a 0..1 API contract.
 */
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
      maximumFractionDigits: 1,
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


function endpointStatus(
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
   Loading
   ========================================================= */

function EndpointSkeleton() {
  return (
    <div
      className="inference-health-panel__endpoint inference-health-panel__endpoint--loading"
      aria-hidden="true"
    >
      <div className="inference-health-panel__skeleton-icon" />

      <div className="inference-health-panel__skeleton-copy">
        <div className="inference-health-panel__skeleton inference-health-panel__skeleton--title" />

        <div className="inference-health-panel__skeleton inference-health-panel__skeleton--description" />

        <div className="inference-health-panel__skeleton inference-health-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   InferenceHealthPanel
   ========================================================= */

export function InferenceHealthPanel({
  inference,
  loading = false,
  title = "Inference Health",
  description = "Endpoint availability, request throughput, latency, failures, queue pressure, compute utilization, and inference runtime health.",
  onEndpointSelect,
  className,
}: InferenceHealthPanelProps) {
  const endpoints =
    inference?.endpoints ??
    [];

  const classes = [
    "inference-health-panel",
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
          <BrainCircuit
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                inference?.status ??
                healthStatus(
                  inference?.health,
                )
              }
              label={
                inference
                  ? healthLabel(
                      inference.health,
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
          className="inference-health-panel__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="inference-health-panel__sr-only"
              role="status"
            >
              Loading inference health.
            </span>
          )}


          {/* =================================================
              Endpoint Health
              ================================================= */}

          <div className="inference-health-panel__summary">
            <div>
              <Server
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Endpoints
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      inference?.totalEndpoints,
                    )}
              </strong>
            </div>

            <div className="inference-health-panel__summary--healthy">
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Healthy
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      inference?.healthyEndpoints,
                    )}
              </strong>
            </div>

            <div className="inference-health-panel__summary--warning">
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Warning
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      inference?.warningEndpoints,
                    )}
              </strong>
            </div>

            <div className="inference-health-panel__summary--critical">
              <XCircle
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Critical
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      inference?.criticalEndpoints,
                    )}
              </strong>
            </div>
          </div>


          {/* =================================================
              Request Runtime
              ================================================= */}

          <div className="inference-health-panel__runtime">
            <div>
              <Activity
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Total Requests
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      inference?.totalRequests,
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
                Throughput
              </span>

              <strong>
                {loading
                  ? "--"
                  : `${displayNumber(
                      inference?.requestsPerMinute,
                    )} rpm`}
              </strong>
            </div>

            <div>
              <Layers3
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Queue Depth
              </span>

              <strong>
                {loading
                  ? "--"
                  : displayNumber(
                      inference?.queueDepth,
                    )}
              </strong>
            </div>

            <div>
              <Server
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Replicas
              </span>

              <strong>
                {loading
                  ? "--"
                  : `${displayNumber(
                      inference?.activeReplicas,
                    )} / ${displayNumber(
                      inference?.desiredReplicas,
                    )}`}
              </strong>
            </div>
          </div>


          {/* =================================================
              Latency
              ================================================= */}

          <div className="inference-health-panel__section">
            <div className="inference-health-panel__section-heading">
              <div>
                <h4>
                  Inference Latency
                </h4>

                <span>
                  End-to-end response latency across inference endpoints.
                </span>
              </div>
            </div>

            <div className="inference-health-panel__latency">
              <div>
                <Timer
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  P50
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatLatency(
                        inference?.p50LatencyMs,
                      )}
                </strong>
              </div>

              <div>
                <Timer
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  P95
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatLatency(
                        inference?.p95LatencyMs,
                      )}
                </strong>
              </div>

              <div>
                <Timer
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  P99
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatLatency(
                        inference?.p99LatencyMs,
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
                  Last Inference
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatTimestamp(
                        inference?.lastInferenceAt,
                      )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Reliability
              ================================================= */}

          <div className="inference-health-panel__section">
            <div className="inference-health-panel__section-heading">
              <div>
                <h4>
                  Reliability
                </h4>

                <span>
                  Successful requests, failures, timeouts, and rate posture.
                </span>
              </div>
            </div>

            <div className="inference-health-panel__reliability">
              <div>
                <CheckCircle2
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Successful
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.successfulRequests,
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
                  Failed
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.failedRequests,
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
                  Timed Out
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.timedOutRequests,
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
                  {loading
                    ? "--"
                    : formatRate(
                        inference?.errorRate,
                      )}
                </strong>
              </div>

              <div>
                <Timer
                  size={15}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Timeout Rate
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatRate(
                        inference?.timeoutRate,
                      )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Compute
              ================================================= */}

          <div className="inference-health-panel__section">
            <div className="inference-health-panel__section-heading">
              <div>
                <h4>
                  Runtime Utilization
                </h4>

                <span>
                  CPU, memory, GPU, and accelerator memory pressure.
                </span>
              </div>
            </div>

            <div className="inference-health-panel__utilization">
              <div>
                <div className="inference-health-panel__utilization-heading">
                  <span>
                    <Cpu
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    CPU
                  </span>

                  <strong>
                    {formatRate(
                      inference?.cpuUtilization,
                    )}
                  </strong>
                </div>

                <div className="inference-health-panel__utilization-track">
                  <div
                    className="inference-health-panel__utilization-value"
                    style={{
                      width:
                        rateWidth(
                          inference?.cpuUtilization,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="inference-health-panel__utilization-heading">
                  <span>
                    <MemoryStick
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    Memory
                  </span>

                  <strong>
                    {formatRate(
                      inference?.memoryUtilization,
                    )}
                  </strong>
                </div>

                <div className="inference-health-panel__utilization-track">
                  <div
                    className="inference-health-panel__utilization-value"
                    style={{
                      width:
                        rateWidth(
                          inference?.memoryUtilization,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="inference-health-panel__utilization-heading">
                  <span>
                    <Gauge
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    GPU
                  </span>

                  <strong>
                    {formatRate(
                      inference?.gpuUtilization,
                    )}
                  </strong>
                </div>

                <div className="inference-health-panel__utilization-track">
                  <div
                    className="inference-health-panel__utilization-value"
                    style={{
                      width:
                        rateWidth(
                          inference?.gpuUtilization,
                        ),
                    }}
                  />
                </div>
              </div>

              <div>
                <div className="inference-health-panel__utilization-heading">
                  <span>
                    <MemoryStick
                      size={14}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    GPU Memory
                  </span>

                  <strong>
                    {formatRate(
                      inference?.gpuMemoryUtilization,
                    )}
                  </strong>
                </div>

                <div className="inference-health-panel__utilization-track">
                  <div
                    className="inference-health-panel__utilization-value"
                    style={{
                      width:
                        rateWidth(
                          inference?.gpuMemoryUtilization,
                        ),
                    }}
                  />
                </div>
              </div>
            </div>
          </div>


          {/* =================================================
              LLM Usage
              ================================================= */}

          <div className="inference-health-panel__section">
            <div className="inference-health-panel__section-heading">
              <div>
                <h4>
                  Token Runtime
                </h4>

                <span>
                  Optional language-model token and prompt-cache telemetry.
                </span>
              </div>
            </div>

            <div className="inference-health-panel__tokens">
              <div>
                <span>
                  Prompt Tokens
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.promptTokens,
                      )}
                </strong>
              </div>

              <div>
                <span>
                  Completion Tokens
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.completionTokens,
                      )}
                </strong>
              </div>

              <div>
                <span>
                  Cached Tokens
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.cachedTokens,
                      )}
                </strong>
              </div>

              <div>
                <span>
                  Cache Hit Rate
                </span>

                <strong>
                  {loading
                    ? "--"
                    : formatRate(
                        inference?.cacheHitRate,
                      )}
                </strong>
              </div>

              <div>
                <span>
                  Avg Tokens / Request
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        inference?.averageTokensPerRequest,
                      )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Endpoint Health
              ================================================= */}

          <div className="inference-health-panel__section">
            <div className="inference-health-panel__section-heading">
              <div>
                <h4>
                  Endpoint Health
                </h4>

                <span>
                  Runtime health and performance by deployed inference endpoint.
                </span>
              </div>

              {!loading && (
                <strong
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  <span className="inference-health-panel__sr-only">
                    Inference endpoints:{" "}
                  </span>

                  {endpoints.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="inference-health-panel__endpoints">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <EndpointSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : endpoints.length === 0 ? (
              <EmptyState
                title="No inference endpoints"
                description="Online model endpoints and runtime health will appear here when the inference service is connected."
                icon={
                  <BrainCircuit
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="inference-health-panel__endpoints">
                {endpoints.map(
                  (endpoint) => (
                    <button
                      key={endpoint.id}
                      type="button"
                      className={[
                        "inference-health-panel__endpoint",
                        `inference-health-panel__endpoint--${endpoint.health ?? "unknown"}`,
                      ].join(" ")}
                      aria-label={[
                        endpoint.name,
                        endpoint.modelName,
                        `version ${endpoint.modelVersion}`,
                        endpointStateLabel(
                          endpoint.state,
                        ),
                        `${healthLabel(
                          endpoint.health,
                        )} health`,
                      ].join(", ")}
                      onClick={() =>
                        onEndpointSelect?.(
                          endpoint,
                        )
                      }
                    >
                      <div className="inference-health-panel__endpoint-icon">
                        {endpoint.health ===
                        "healthy" ? (
                          <CheckCircle2
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : endpoint.health ===
                          "critical" ? (
                          <XCircle
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <TriangleAlert
                            size={17}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="inference-health-panel__endpoint-copy">
                        <div className="inference-health-panel__endpoint-heading">
                          <div>
                            <span>
                              {endpoint.environment ??
                                "Unknown environment"}
                            </span>

                            <strong>
                              {endpoint.name}
                            </strong>
                          </div>

                          <div className="inference-health-panel__endpoint-status">
                            <StatusBadge
                              status={
                                endpoint.status ??
                                healthStatus(
                                  endpoint.health,
                                )
                              }
                              label={
                                healthLabel(
                                  endpoint.health,
                                )
                              }
                              size="sm"
                              showDot
                            />

                            <StatusBadge
                              status={
                                endpointStatus(
                                  endpoint.state,
                                )
                              }
                              label={
                                endpointStateLabel(
                                  endpoint.state,
                                )
                              }
                              size="sm"
                            />
                          </div>
                        </div>

                        <p>
                          {endpoint.modelName}
                          {" · "}
                          v{endpoint.modelVersion}
                        </p>

                        <div className="inference-health-panel__endpoint-meta">
                          <span>
                            Replicas{" "}
                            <strong>
                              {displayNumber(
                                endpoint.readyReplicas,
                              )}
                              /
                              {displayNumber(
                                endpoint.replicas,
                              )}
                            </strong>
                          </span>

                          <span>
                            Throughput{" "}
                            <strong>
                              {displayNumber(
                                endpoint.requestsPerMinute,
                              )}{" "}
                              rpm
                            </strong>
                          </span>

                          <span>
                            P95{" "}
                            <strong>
                              {formatLatency(
                                endpoint.p95LatencyMs,
                              )}
                            </strong>
                          </span>

                          <span>
                            Error{" "}
                            <strong>
                              {formatRate(
                                endpoint.errorRate,
                              )}
                            </strong>
                          </span>

                          <span>
                            Queue{" "}
                            <strong>
                              {displayNumber(
                                endpoint.queueDepth,
                              )}
                            </strong>
                          </span>

                          <span>
                            Accelerator{" "}
                            <strong>
                              {acceleratorLabel(
                                endpoint.accelerator,
                              )}
                            </strong>
                          </span>
                        </div>

                        {endpoint.lastError && (
                          <div className="inference-health-panel__endpoint-error">
                            <TriangleAlert
                              size={12}
                              strokeWidth={1.8}
                              aria-hidden="true"
                            />

                            <span>
                              {endpoint.lastError}
                            </span>
                          </div>
                        )}
                      </div>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Notice
              ================================================= */}

          {inference && (
            <div className="inference-health-panel__notice">
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Health must be enforced by the serving layer
                </strong>

                <span>
                  Production routing should use current endpoint readiness, queue pressure, latency, error and timeout rates, capacity, model version, deployment policy, and rollback state. UI health indicators must not be the source of truth for request routing.
                </span>
              </div>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default InferenceHealthPanel;
