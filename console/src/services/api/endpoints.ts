import {
  apiDelete,
  apiGet,
  apiPatch,
  apiPost,
} from "@/services/api/client";
import type {
  AcceleratorInventoryResponse,
  AcceleratorMetricsResponse,
  AutomationEvaluationResponse,
  AutomationRule,
  AutomationRuleCreateRequest,
  AutomationRuleListResponse,
  CapacityForecastRequest,
  CapacityForecastResponse,
  DecisionEvaluateRequest,
  DecisionResponse,
  HealthResponse,
  InferenceRequest,
  InferenceResponse,
  Incident,
  IncidentListResponse,
  KubernetesTopologyResponse,
  Model,
  ModelListResponse,
  ModelRefreshResponse,
  OperationResponse,
  ObservabilityFeedResponse,
  RemediationApprovalRequest,
  RemediationExecutionRequest,
  RemediationPlan,
  RemediationPlanCreateRequest,
  RemediationPlanListResponse,
  TelemetryMetricsResponse,
  TelemetryRecordsResponse,
  TelemetrySource,
} from "@/types/api";

export function getObservabilityFeed(
  signal: "logs" | "events" | "traces",
): Promise<ObservabilityFeedResponse> {
  return apiGet<ObservabilityFeedResponse>(
    `/api/v1/observability/${signal}?range_minutes=1440&limit=500`,
  );
}

export function getHealth(): Promise<HealthResponse> {
  return apiGet<HealthResponse>("/health", {
    acceptedStatusCodes: [503],
  });
}

export function getIncidents(
  parameters: {
    limit?: number;
    offset?: number;
    status?: string;
  } = {},
): Promise<IncidentListResponse> {
  const search = new URLSearchParams();
  search.set("limit", String(parameters.limit ?? 100));
  search.set("offset", String(parameters.offset ?? 0));
  if (parameters.status) {
    search.set("status", parameters.status);
  }
  return apiGet<IncidentListResponse>(
    `/api/v1/incidents?${search.toString()}`,
  );
}

export function getIncident(
  incidentId: string,
): Promise<Incident> {
  return apiGet<Incident>(
    `/api/v1/incidents/${encodeURIComponent(incidentId)}`,
  );
}

export function getModels(
  parameters: {
    limit?: number;
    offset?: number;
    ready?: boolean;
    family?: string;
    state?: string;
    loaded?: boolean;
  } = {},
): Promise<ModelListResponse> {
  const search = new URLSearchParams();
  search.set("limit", String(parameters.limit ?? 100));
  search.set("offset", String(parameters.offset ?? 0));
  if (parameters.ready !== undefined) {
    search.set("ready", String(parameters.ready));
  }
  if (parameters.family) {
    search.set("family", parameters.family);
  }
  if (parameters.state) {
    search.set("state", parameters.state);
  }
  if (parameters.loaded !== undefined) {
    search.set("loaded", String(parameters.loaded));
  }
  return apiGet<ModelListResponse>(
    `/api/v1/models?${search.toString()}`,
  );
}

export function getModel(modelId: string): Promise<Model> {
  return apiGet<Model>(`/api/v1/models/${encodeURIComponent(modelId)}`);
}

export function refreshModels(): Promise<ModelRefreshResponse> {
  return apiPost<ModelRefreshResponse>("/api/v1/models/refresh", {
    fail_fast: false,
    replace: false,
  });
}

export function loadModel(
  modelId: string,
  idempotencyKey: string,
): Promise<OperationResponse> {
  return apiPost<OperationResponse>(
    `/api/v1/models/${encodeURIComponent(modelId)}/load`,
    { force: false, idempotency_key: idempotencyKey },
  );
}

export function unloadModel(
  modelId: string,
  idempotencyKey: string,
): Promise<OperationResponse> {
  return apiPost<OperationResponse>(
    `/api/v1/models/${encodeURIComponent(modelId)}/unload`,
    { force: false, idempotency_key: idempotencyKey },
  );
}

export function runAnomalyInference(
  request: InferenceRequest,
): Promise<InferenceResponse> {
  return apiPost<InferenceResponse>("/api/v1/inference/anomalies", request);
}

export function forecastCapacity(
  request: CapacityForecastRequest,
): Promise<CapacityForecastResponse> {
  return apiPost<CapacityForecastResponse>(
    "/api/v1/forecasting/capacity",
    request,
  );
}

export function evaluateDecision(
  request: DecisionEvaluateRequest,
  idempotencyKey: string,
): Promise<DecisionResponse> {
  return apiPost<DecisionResponse>(
    "/api/v1/decisions/evaluate",
    request,
    { "Idempotency-Key": idempotencyKey },
  );
}

export function getRemediationPlans(
  parameters: {
    limit?: number;
    offset?: number;
    status?: string;
  } = {},
): Promise<RemediationPlanListResponse> {
  const search = new URLSearchParams({
    limit: String(parameters.limit ?? 100),
    offset: String(parameters.offset ?? 0),
  });
  if (parameters.status) {
    search.set("status", parameters.status);
  }
  return apiGet<RemediationPlanListResponse>(
    `/api/v1/remediation/plans?${search.toString()}`,
  );
}

export function createRemediationPlan(
  request: RemediationPlanCreateRequest,
): Promise<RemediationPlan> {
  return apiPost<RemediationPlan>("/api/v1/remediation/plans", request);
}

export function approveRemediationPlan(
  planId: string,
  request: RemediationApprovalRequest,
): Promise<RemediationPlan> {
  return apiPost<RemediationPlan>(
    `/api/v1/remediation/plans/${encodeURIComponent(planId)}/approve`,
    request,
  );
}

export function executeRemediationPlan(
  planId: string,
  request: RemediationExecutionRequest,
): Promise<RemediationPlan> {
  return apiPost<RemediationPlan>(
    `/api/v1/remediation/plans/${encodeURIComponent(planId)}/execute`,
    request,
  );
}

export function getAutomationRules(): Promise<AutomationRuleListResponse> {
  return apiGet<AutomationRuleListResponse>("/api/v1/automation/rules");
}

export function createAutomationRule(
  request: AutomationRuleCreateRequest,
): Promise<AutomationRule> {
  return apiPost<AutomationRule>("/api/v1/automation/rules", request);
}

export function setAutomationRuleEnabled(
  ruleId: string,
  enabled: boolean,
  expectedVersion: number,
): Promise<AutomationRule> {
  return apiPatch<AutomationRule>(
    `/api/v1/automation/rules/${encodeURIComponent(ruleId)}`,
    { enabled, expected_version: expectedVersion },
  );
}

export function deleteAutomationRule(
  ruleId: string,
  expectedVersion: number,
): Promise<OperationResponse> {
  const search = new URLSearchParams({
    expected_version: String(expectedVersion),
  });
  return apiDelete<OperationResponse>(
    `/api/v1/automation/rules/${encodeURIComponent(ruleId)}?${search.toString()}`,
  );
}

export function evaluateAutomationRule(
  ruleId: string,
): Promise<AutomationEvaluationResponse> {
  return apiPost<AutomationEvaluationResponse>(
    `/api/v1/automation/rules/${encodeURIComponent(ruleId)}/evaluate`,
    {},
  );
}

export function getAccelerators(): Promise<AcceleratorInventoryResponse> {
  return apiGet<AcceleratorInventoryResponse>("/api/v1/accelerators");
}

export function getAcceleratorMetrics(
  deviceId: string,
): Promise<AcceleratorMetricsResponse> {
  return apiGet<AcceleratorMetricsResponse>(
    `/api/v1/accelerators/${encodeURIComponent(deviceId)}/metrics`,
  );
}

export function getKubernetesTopology(
  namespace?: string,
): Promise<KubernetesTopologyResponse> {
  const search = new URLSearchParams();
  if (namespace) {
    search.set("namespace", namespace);
  }
  const query = search.size > 0 ? `?${search.toString()}` : "";
  return apiGet<KubernetesTopologyResponse>(
    `/api/v1/kubernetes/topology${query}`,
  );
}

export function getTelemetryRecords(
  parameters: {
    rangeMinutes?: number;
    source?: TelemetrySource;
    signalTypes?: string[];
    resourceKinds?: string[];
    metricNames?: string[];
    limit?: number;
    offset?: number;
  } = {},
): Promise<TelemetryRecordsResponse> {
  const search = new URLSearchParams({
    range_minutes: String(parameters.rangeMinutes ?? 1_440),
    limit: String(parameters.limit ?? 500),
    offset: String(parameters.offset ?? 0),
  });
  if (parameters.source) {
    search.set("source", parameters.source);
  }
  parameters.signalTypes?.forEach((signalType) =>
    search.append("signal_types", signalType),
  );
  parameters.resourceKinds?.forEach((resourceKind) =>
    search.append("resource_kinds", resourceKind),
  );
  parameters.metricNames?.forEach((metricName) =>
    search.append("metric_names", metricName),
  );
  return apiGet<TelemetryRecordsResponse>(
    `/api/v1/telemetry/records?${search.toString()}`,
  );
}

export function getTelemetryMetrics(
  parameters: {
    rangeMinutes?: number;
    source?: TelemetrySource;
    metricName?: string;
    resourceId?: string;
    limit?: number;
  } = {},
): Promise<TelemetryMetricsResponse> {
  const search = new URLSearchParams({
    range_minutes: String(parameters.rangeMinutes ?? 60),
    limit: String(parameters.limit ?? 1_000),
  });
  if (parameters.source) {
    search.set("source", parameters.source);
  }
  if (parameters.metricName) {
    search.set("metric_name", parameters.metricName);
  }
  if (parameters.resourceId) {
    search.set("resource_id", parameters.resourceId);
  }
  return apiGet<TelemetryMetricsResponse>(
    `/api/v1/telemetry/metrics?${search.toString()}`,
  );
}