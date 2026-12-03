export interface APIResponseMetadata {
  generated_at: string;
  schema_version: string;
  request_id?: string | null;
  duration_ms?: number | null;
}

interface ObservabilityRecord {
  id: string;
  timestamp: string;
  environment: string;
  resource?: string;
}

type ObservabilityAttributes = Record<string, string | number | boolean | null>;

export interface ObservabilityLogRecord extends ObservabilityRecord {
  kind: "log";
  message: string;
  level: "trace" | "debug" | "info" | "warning" | "error" | "critical" | "unknown";
  source: string;
  service?: string;
  namespace?: string;
  traceId?: string;
  metadata: ObservabilityAttributes;
}

export interface ObservabilityEventRecord extends ObservabilityRecord {
  kind: "event";
  title: string;
  description?: string;
  type: "collector" | "security" | "system" | "other";
  severity: "info" | "warning" | "critical" | "unknown";
  source: string;
  namespace?: string;
  reason?: string;
  metadata: ObservabilityAttributes;
}

export interface ObservabilityTraceRecord extends ObservabilityRecord {
  kind: "trace";
  rootService: string;
  operation: string;
  durationMs: number;
  status: "ok" | "error" | "unset" | "unknown";
  spanCount: number;
  errorCount: number;
  spans: {
    id: string;
    parentId?: string;
    service: string;
    operation: string;
    durationMs: number;
    status: "ok" | "error" | "unset" | "unknown";
    startedAt: string;
  }[];
  attributes: ObservabilityAttributes;
}

export interface ObservabilityFeedResponse {
  items: (ObservabilityLogRecord | ObservabilityEventRecord | ObservabilityTraceRecord)[];
  pagination: PaginationMetadata;
  metadata: APIResponseMetadata;
}

export interface HealthComponent {
  component: string;
  status: string;
  message: string;
  critical: boolean;
  attributes: Record<string, unknown>;
}

export interface HealthResponse {
  service: string;
  status: string;
  ready: boolean;
  live: boolean;
  version?: string | null;
  components: HealthComponent[];
  metadata: APIResponseMetadata;
}

export interface PaginationMetadata {
  limit: number;
  offset: number;
  returned: number;
  total?: number | null;
  has_more?: boolean | null;
}

export interface Incident {
  incident_id: string;
  title: string;
  summary?: string | null;
  severity: string;
  status: string;
  service?: string | null;
  environment?: string | null;
  signal_count: number;
  created_at: string;
  updated_at: string;
  attributes?: Record<string, unknown>;
}

export interface IncidentListResponse {
  incidents: Incident[];
  pagination: PaginationMetadata;
  metadata: APIResponseMetadata;
}

export interface Model {
  model_id: string;
  name: string;
  family: string;
  version?: string;
  state: string;
  ready: boolean;
  loaded: boolean;
  device?: string | null;
  model_config?: Record<string, unknown>;
  attributes?: Record<string, unknown>;
  registered_at?: string | null;
  loaded_at?: string | null;
}

export interface ModelListResponse {
  models: Model[];
  pagination: PaginationMetadata;
  metadata: APIResponseMetadata;
}

export interface OperationResponse {
  operation_id: string;
  state: string;
  message?: string | null;
  result: Record<string, unknown>;
  metadata: APIResponseMetadata;
}

export interface ModelRefreshResponse {
  discovered: number;
  registered: number;
  failed: number;
  failures: Record<string, unknown>[];
  metadata: APIResponseMetadata;
}

export interface InferenceRequest {
  features: number[];
  model_name?: string;
  model_version?: string;
  threshold?: number;
  payload?: Record<string, unknown>;
  options?: Record<string, unknown>;
}

export interface InferencePrediction {
  label: string;
  score?: number | null;
  probability?: number | null;
  attributes: Record<string, unknown>;
}

export interface InferenceResponse {
  request_id: string;
  state: string;
  model: {
    model_id: string;
    name: string;
    family: string;
    version: string;
  };
  predictions: InferencePrediction[];
  anomaly?: {
    probability: number;
    threshold: number;
    anomalous: boolean;
    score?: number | null;
    representation_dimension?: number | null;
    attributes: Record<string, unknown>;
  } | null;
  latency_ms?: number | null;
  attributes: Record<string, unknown>;
  metadata: APIResponseMetadata;
}

export type CapacityMetric = "cpu" | "memory" | "disk" | "network";

export interface CapacityTelemetryPoint {
  timestamp: string;
  value: number;
}

export interface CapacityForecastRequest {
  resource_id: string;
  metric: CapacityMetric;
  history: CapacityTelemetryPoint[];
  horizon_hours?: number;
  step_minutes?: number;
}

export interface CapacityForecastResponse {
  resource_id: string;
  metric: CapacityMetric;
  generated_at: string;
  horizon_hours: number;
  current_value: number;
  threshold: number;
  status: "healthy" | "warning" | "critical" | "insufficient_data";
  points: {
    timestamp: string;
    value: number;
    lower_bound?: number | null;
    upper_bound?: number | null;
  }[];
  predicted_threshold_time?: string | null;
  time_to_threshold_hours?: number | null;
  confidence: number;
  model_name: string;
  diagnostics: Record<string, unknown>;
  metadata: APIResponseMetadata;
}

export interface DecisionEvaluateRequest {
  incident_id: string;
  candidate_action: string;
  target: Record<string, unknown>;
  context?: Record<string, unknown>;
  dry_run: boolean;
}

export interface DecisionResponse {
  decision_id: string;
  incident_id: string;
  status: string;
  candidate_action: string;
  reason: string;
  risk: string;
  approval_required: boolean;
  policy_results: Record<string, unknown>[];
  created_at: string;
  expires_at?: string | null;
  attributes: Record<string, unknown>;
}

export interface RemediationStepInput {
  step_id: string;
  action: string;
  provider: string;
  target: Record<string, unknown>;
  parameters: Record<string, unknown>;
  timeout_seconds: number;
  reversible: boolean;
  rollback_action?: string | null;
}

export interface RemediationStep {
  step_id: string;
  action: string;
  provider: string;
  state: string;
  reversible: boolean;
  started_at?: string | null;
  completed_at?: string | null;
  attributes: Record<string, unknown>;
}

export interface RemediationPlan {
  plan_id: string;
  version: number;
  incident_id: string;
  decision_id: string;
  title: string;
  description?: string | null;
  risk: string;
  status: string;
  dry_run: boolean;
  approval_required: boolean;
  approved_by?: string | null;
  approved_at?: string | null;
  steps: RemediationStep[];
  created_at: string;
  updated_at: string;
  attributes: Record<string, unknown>;
}

export interface RemediationPlanListResponse {
  plans: RemediationPlan[];
  pagination: PaginationMetadata;
  metadata: APIResponseMetadata;
}

export interface RemediationPlanCreateRequest {
  incident_id: string;
  decision_id: string;
  title: string;
  description?: string;
  risk: string;
  steps: RemediationStepInput[];
  dry_run: true;
  idempotency_key: string;
}

export interface RemediationApprovalRequest {
  approved: boolean;
  reason: string;
  expected_plan_version: number;
}

export interface RemediationExecutionRequest {
  confirm: true;
  dry_run: true;
  idempotency_key: string;
  expected_plan_version: number;
}

export interface AutomationRule {
  rule_id: string;
  version: number;
  name: string;
  description?: string | null;
  device_id: string;
  metric: "cpu" | "memory";
  operator: "gt" | "gte";
  threshold: number;
  incident_id: string;
  candidate_action: string;
  target: Record<string, unknown>;
  context: Record<string, unknown>;
  plan_title: string;
  plan_description?: string | null;
  risk: "high" | "critical";
  steps: RemediationStepInput[];
  enabled: boolean;
  created_at: string;
  updated_at: string;
  last_evaluated_at?: string | null;
  last_evaluated_value?: number | null;
  last_triggered_at?: string | null;
  last_plan_id?: string | null;
}

export interface AutomationRuleListResponse {
  rules: AutomationRule[];
  pagination: PaginationMetadata;
  metadata: APIResponseMetadata;
}

export interface AutomationRuleCreateRequest {
  name: string;
  description?: string;
  device_id: string;
  metric: "cpu" | "memory";
  operator: "gt" | "gte";
  threshold: number;
  incident_id: string;
  candidate_action: string;
  target: Record<string, unknown>;
  context: Record<string, unknown>;
  plan_title: string;
  plan_description?: string;
  risk: "high" | "critical";
  steps: RemediationStepInput[];
  enabled: boolean;
}

export interface AutomationEvaluationResponse {
  rule: AutomationRule;
  triggered: boolean;
  value: number;
  sampled_at: string;
  plan?: RemediationPlan | null;
  message?: string | null;
  metadata: APIResponseMetadata;
}

export interface AcceleratorDevice {
  device_id: string;
  kind: string;
  name?: string | null;
  state: string;
  available: boolean;
  degraded?: boolean;
  accelerator: boolean;
  vendor?: string | null;
}

export interface AcceleratorInventoryResponse {
  devices: AcceleratorDevice[];
  device_count: number;
  available_device_count: number;
  accelerator_device_count: number;
  detected_at?: string | null;
  metadata: APIResponseMetadata;
}

export interface AcceleratorMetricsResponse {
  device_id: string;
  metrics: {
    [key: string]: unknown;
    cpu_percent?: number | null;
    memory?: {
      total_bytes?: number | null;
      used_bytes?: number | null;
      utilization_percent?: number | null;
    } | null;
    sampled_at?: string | null;
  };
  sampled_at?: string | null;
  metadata: APIResponseMetadata;
}

export type KubernetesTopologyStatus =
  | "healthy"
  | "warning"
  | "critical"
  | "unknown"
  | "offline";

export type KubernetesTopologyResourceType =
  | "cluster"
  | "namespace"
  | "node"
  | "deployment"
  | "pod"
  | "service"
  | "ingress";

export interface KubernetesTopologyNode {
  id: string;
  label: string;
  resource_type: KubernetesTopologyResourceType;
  status: KubernetesTopologyStatus;
  namespace?: string | null;
  subtitle?: string | null;
  metadata?: string | null;
}

export interface KubernetesTopologyEdge {
  id: string;
  source: string;
  target: string;
  label: string;
  relationship: string;
}

export interface KubernetesTopologyResponse {
  cluster_name: string;
  available_namespaces: string[];
  nodes: KubernetesTopologyNode[];
  edges: KubernetesTopologyEdge[];
  summary: {
    namespaces: number;
    nodes: number;
    pods: number;
    deployments: number;
    services: number;
    ingresses: number;
  };
  truncated: boolean;
  metadata: APIResponseMetadata;
}

export type TelemetrySource = "linux" | "kubernetes";

export interface TelemetryRecord {
  record_id: string;
  environment_id: string;
  source: TelemetrySource;
  worker_id: string;
  collected_at: string;
  signal_type: string;
  record: Record<string, unknown>;
}

export interface TelemetryRecordsResponse {
  records: TelemetryRecord[];
  pagination: PaginationMetadata;
  metadata: APIResponseMetadata;
}

export interface TelemetryMetricDefinition {
  name: string;
  unit?: string | null;
}

export interface TelemetryMetricResource {
  source: TelemetrySource;
  resource_id: string;
  resource_name?: string | null;
}

export interface TelemetryMetricSample {
  timestamp: string;
  value: number;
  unit?: string | null;
  source: TelemetrySource;
  resource_id?: string | null;
  resource_name?: string | null;
}

export interface TelemetryMetricsResponse {
  environment_id: string;
  metrics: TelemetryMetricDefinition[];
  resources: TelemetryMetricResource[];
  samples: TelemetryMetricSample[];
  metadata: APIResponseMetadata;
}