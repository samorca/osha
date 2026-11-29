/* =========================================================
   OSHA Console
   Application Route Definitions
   ========================================================= */


/*
 * Centralized route paths.
 *
 * Components should reference these constants instead of
 * hardcoding route strings throughout the console.
 */
export const ROUTES = {
  root: "/",

  login: "/login",

  app: {
    root: "/app",
    findings: "/app/findings",
  },

  overview: "/overview",

  infrastructure: {
    root: "/infrastructure",
    resources: "/infrastructure/resources",
    topology: "/infrastructure/topology",
    kubernetes: "/infrastructure/kubernetes",
    linux: "/infrastructure/linux",
    cloud: "/infrastructure/cloud",
    storage: "/infrastructure/storage",
    databases: "/infrastructure/databases",
    accelerators: "/infrastructure/accelerators",
  },

  observability: {
    root: "/observability",
    metrics: "/observability/metrics",
    logs: "/observability/logs",
    events: "/observability/events",
    traces: "/observability/traces",
  },

  intelligence: {
    root: "/intelligence",
    anomalies: "/intelligence/anomalies",
    correlations: "/intelligence/correlations",
    predictions: "/intelligence/predictions",
    forecasting: "/intelligence/forecasting",
    rootCause: "/intelligence/root-cause",
  },

  incidents: {
    root: "/incidents",
    active: "/incidents/active",
    resolved: "/incidents/resolved",
  },

  remediation: {
    root: "/remediation",
    recommendations: "/remediation/recommendations",
    approvals: "/remediation/approvals",
    executions: "/remediation/executions",
    history: "/remediation/history",
  },

  automation: {
    root: "/automation",
    policies: "/automation/policies",
    actions: "/automation/actions",
    runs: "/automation/runs",
    safety: "/automation/safety",
  },

  models: {
    root: "/models",
    registry: "/models/registry",
    deployments: "/models/deployments",
    evaluation: "/models/evaluation",
    inference: "/models/inference",
    governance: "/models/governance",
  },

  security: {
    root: "/security",
    findings: "/security/findings",
    vulnerabilities: "/security/vulnerabilities",
    identity: "/security/identity",
    secrets: "/security/secrets",
    policies: "/security/policies",
  },

  sources: {
    root: "/sources",
    cloud: "/sources/cloud",
    kubernetes: "/sources/kubernetes",
    observability: "/sources/observability",
    databases: "/sources/databases",
    integrations: "/sources/integrations",
  },

  audit: {
    root: "/audit",
    events: "/audit/events",
    access: "/audit/access",
    decisions: "/audit/decisions",
    exports: "/audit/exports",
    retention: "/audit/retention",
  },

  settings: {
    root: "/settings",
    organization: "/settings/organization",
    integrations: "/settings/integrations",
    notifications: "/settings/notifications",
    data: "/settings/data",
    api: "/settings/api",
    advanced: "/settings/advanced",
  },
} as const;


/* =========================================================
   Dynamic Route Builders
   ========================================================= */


/*
 * These helpers build URLs for pages representing a
 * particular OSHA resource.
 *
 * Individual route parameters are encoded before becoming
 * part of the URL.
 */

export function resourceRoute(resourceId: string): string {
  return `${ROUTES.infrastructure.resources}/${encodeURIComponent(resourceId)}`;
}


export function incidentRoute(incidentId: string): string {
  return `${ROUTES.incidents.root}/${encodeURIComponent(incidentId)}`;
}


export function anomalyRoute(anomalyId: string): string {
  return `${ROUTES.intelligence.anomalies}/${encodeURIComponent(anomalyId)}`;
}


export function modelRoute(modelId: string): string {
  return `${ROUTES.models.root}/${encodeURIComponent(modelId)}`;
}


export function sourceRoute(sourceId: string): string {
  return `${ROUTES.sources.root}/${encodeURIComponent(sourceId)}`;
}


/* =========================================================
   Router Parameter Paths
   ========================================================= */


/*
 * These patterns are intended for React Router route
 * definitions rather than application links.
 */
export const ROUTE_PATTERNS = {
  appFinding: `${ROUTES.app.findings}/:findingId`,
  resource: `${ROUTES.infrastructure.resources}/:resourceId`,
  incident: `${ROUTES.incidents.root}/:incidentId`,
  anomaly: `${ROUTES.intelligence.anomalies}/:anomalyId`,
  model: `${ROUTES.models.root}/:modelId`,
  source: `${ROUTES.sources.root}/:sourceId`,
} as const;


/* =========================================================
   Route Types
   ========================================================= */

type PrimitiveRouteValue =
  | string
  | Readonly<Record<string, string>>;

export type AppRoutes = typeof ROUTES;

export type RouteSection =
  keyof typeof ROUTES;

export type RouteValue =
  PrimitiveRouteValue;
