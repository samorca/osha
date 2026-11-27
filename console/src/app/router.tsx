import {
  Navigate,
  Outlet,
  RouterProvider,
  createBrowserRouter,
} from "react-router-dom";

import {
  ROUTES,
  ROUTE_PATTERNS,
} from "@/app/routes";


/* =========================================================
   Temporary Console Layout
   ========================================================= */

/*
 * This temporary layout gives the router an Outlet while the
 * production AppShell, Sidebar, and TopBar are being built.
 *
 * It will later be replaced with:
 *
 *   <AppShell />
 *
 * AppShell itself will own the nested <Outlet />.
 */
function RouterLayout() {
  return (
    <div className="osha-theme">
      <Outlet />
    </div>
  );
}


/* =========================================================
   Temporary Route Placeholder
   ========================================================= */

/*
 * RoutePlaceholder allows us to establish and test the full
 * application route tree before every OSHA page has been
 * implemented.
 *
 * Each placeholder will be replaced incrementally with its
 * corresponding production page component.
 */
interface RoutePlaceholderProps {
  title: string;
  description: string;
}

function RoutePlaceholder({
  title,
  description,
}: RoutePlaceholderProps) {
  return (
    <main className="page">
      <div className="page-content">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h1 className="panel-title">
                {title}
              </h1>

              <p className="panel-subtitle">
                {description}
              </p>
            </div>

            <span className="status status-healthy">
              Console Ready
            </span>
          </div>

          <div className="panel-content">
            <p className="text-secondary">
              This OSHA Console workspace is ready for implementation.
            </p>
          </div>
        </section>
      </div>
    </main>
  );
}


/* =========================================================
   Not Found
   ========================================================= */

function NotFoundPage() {
  return (
    <main className="page">
      <div className="page-content">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h1 className="panel-title">
                Page Not Found
              </h1>

              <p className="panel-subtitle">
                The requested OSHA Console route does not exist.
              </p>
            </div>

            <span className="severity severity-medium">
              404
            </span>
          </div>
        </section>
      </div>
    </main>
  );
}


/* =========================================================
   Router
   ========================================================= */

export const router = createBrowserRouter([
  {
    path: ROUTES.root,
    element: <RouterLayout />,

    children: [
      {
        index: true,
        element: (
          <Navigate
            to={ROUTES.overview}
            replace
          />
        ),
      },

      /* -----------------------------------------------------
         Overview
         ----------------------------------------------------- */

      {
        path: ROUTES.overview,
        element: (
          <RoutePlaceholder
            title="Overview"
            description="Infrastructure health and operational status."
          />
        ),
      },

      /* -----------------------------------------------------
         Infrastructure
         ----------------------------------------------------- */

      {
        path: ROUTES.infrastructure.root,
        element: (
          <RoutePlaceholder
            title="Infrastructure"
            description="Infrastructure resources and operational health."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.resources,
        element: (
          <RoutePlaceholder
            title="Resources"
            description="Discovered and managed infrastructure resources."
          />
        ),
      },

      {
        path: ROUTE_PATTERNS.resource,
        element: (
          <RoutePlaceholder
            title="Resource Details"
            description="Health, telemetry, relationships, and activity for a resource."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.topology,
        element: (
          <RoutePlaceholder
            title="Topology"
            description="Infrastructure relationships and dependency topology."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.kubernetes,
        element: (
          <RoutePlaceholder
            title="Kubernetes"
            description="Clusters, nodes, workloads, pods, and Kubernetes health."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.linux,
        element: (
          <RoutePlaceholder
            title="Linux"
            description="Linux hosts, services, processes, storage, and networking."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.cloud,
        element: (
          <RoutePlaceholder
            title="Cloud"
            description="Cloud infrastructure resources and services."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.storage,
        element: (
          <RoutePlaceholder
            title="Storage"
            description="Storage capacity, performance, and health."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.databases,
        element: (
          <RoutePlaceholder
            title="Databases"
            description="Database resources and operational health."
          />
        ),
      },

      {
        path: ROUTES.infrastructure.accelerators,
        element: (
          <RoutePlaceholder
            title="Accelerators"
            description="CPU, GPU, CUDA, ROCm, and accelerator telemetry."
          />
        ),
      },

      /* -----------------------------------------------------
         Observability
         ----------------------------------------------------- */

      {
        path: ROUTES.observability.root,
        element: (
          <Navigate
            to={ROUTES.observability.metrics}
            replace
          />
        ),
      },

      {
        path: ROUTES.observability.metrics,
        element: (
          <RoutePlaceholder
            title="Metrics"
            description="Real-time and historical infrastructure telemetry."
          />
        ),
      },

      {
        path: ROUTES.observability.logs,
        element: (
          <RoutePlaceholder
            title="Logs"
            description="Search and investigate operational logs."
          />
        ),
      },

      {
        path: ROUTES.observability.events,
        element: (
          <RoutePlaceholder
            title="Events"
            description="Infrastructure and system event activity."
          />
        ),
      },

      {
        path: ROUTES.observability.traces,
        element: (
          <RoutePlaceholder
            title="Traces"
            description="Distributed execution and service trace investigation."
          />
        ),
      },

      /* -----------------------------------------------------
         Intelligence
         ----------------------------------------------------- */

      {
        path: ROUTES.intelligence.root,
        element: (
          <Navigate
            to={ROUTES.intelligence.anomalies}
            replace
          />
        ),
      },

      {
        path: ROUTES.intelligence.anomalies,
        element: (
          <RoutePlaceholder
            title="Anomalies"
            description="Detected abnormal infrastructure behavior."
          />
        ),
      },

      {
        path: ROUTE_PATTERNS.anomaly,
        element: (
          <RoutePlaceholder
            title="Anomaly Details"
            description="Anomaly evidence, affected resources, and analysis."
          />
        ),
      },

      {
        path: ROUTES.intelligence.correlations,
        element: (
          <RoutePlaceholder
            title="Correlations"
            description="Relationships between metrics, events, anomalies, and resources."
          />
        ),
      },

      {
        path: ROUTES.intelligence.predictions,
        element: (
          <RoutePlaceholder
            title="Predictions"
            description="Model-generated infrastructure predictions."
          />
        ),
      },

      {
        path: ROUTES.intelligence.forecasting,
        element: (
          <RoutePlaceholder
            title="Forecasting"
            description="Capacity and resource trend forecasting."
          />
        ),
      },

      {
        path: ROUTES.intelligence.rootCause,
        element: (
          <RoutePlaceholder
            title="Root Cause"
            description="Evidence-based infrastructure cause analysis."
          />
        ),
      },

      /* -----------------------------------------------------
         Incidents
         ----------------------------------------------------- */

      {
        path: ROUTES.incidents.root,
        element: (
          <RoutePlaceholder
            title="Incidents"
            description="Operational incidents requiring investigation."
          />
        ),
      },

      {
        path: ROUTE_PATTERNS.incident,
        element: (
          <RoutePlaceholder
            title="Incident Workspace"
            description="Incident timeline, evidence, impact, and remediation."
          />
        ),
      },

      /* -----------------------------------------------------
         Remediation
         ----------------------------------------------------- */

      {
        path: ROUTES.remediation.root,
        element: (
          <Navigate
            to={ROUTES.remediation.recommendations}
            replace
          />
        ),
      },

      {
        path: ROUTES.remediation.recommendations,
        element: (
          <RoutePlaceholder
            title="Recommendations"
            description="Proposed corrective actions and operational guidance."
          />
        ),
      },

      {
        path: ROUTES.remediation.approvals,
        element: (
          <RoutePlaceholder
            title="Approvals"
            description="Remediation actions awaiting authorization."
          />
        ),
      },

      {
        path: ROUTES.remediation.executions,
        element: (
          <RoutePlaceholder
            title="Executions"
            description="Active and completed remediation executions."
          />
        ),
      },

      {
        path: ROUTES.remediation.history,
        element: (
          <RoutePlaceholder
            title="Remediation History"
            description="Historical remediation activity and outcomes."
          />
        ),
      },

      /* -----------------------------------------------------
         Automation
         ----------------------------------------------------- */

      {
        path: ROUTES.automation.root,
        element: (
          <RoutePlaceholder
            title="Automation"
            description="Operational automation rules and execution policies."
          />
        ),
      },

      /* -----------------------------------------------------
         Models
         ----------------------------------------------------- */

      {
        path: ROUTES.models.root,
        element: (
          <RoutePlaceholder
            title="Models"
            description="AI and machine learning model operations."
          />
        ),
      },

      {
        path: ROUTE_PATTERNS.model,
        element: (
          <RoutePlaceholder
            title="Model Details"
            description="Model versions, status, performance, and deployment information."
          />
        ),
      },

      /* -----------------------------------------------------
         Security
         ----------------------------------------------------- */

      {
        path: ROUTES.security.root,
        element: (
          <RoutePlaceholder
            title="Security"
            description="Authorization, policy, and console security status."
          />
        ),
      },

      /* -----------------------------------------------------
         Data Sources
         ----------------------------------------------------- */

      {
        path: ROUTES.sources.root,
        element: (
          <RoutePlaceholder
            title="Data Sources"
            description="Collectors, integrations, and telemetry sources."
          />
        ),
      },

      {
        path: ROUTE_PATTERNS.source,
        element: (
          <RoutePlaceholder
            title="Data Source Details"
            description="Collector configuration, health, and activity."
          />
        ),
      },

      /* -----------------------------------------------------
         Audit
         ----------------------------------------------------- */

      {
        path: ROUTES.audit.root,
        element: (
          <RoutePlaceholder
            title="Audit"
            description="Operational and administrative audit history."
          />
        ),
      },

      /* -----------------------------------------------------
         Settings
         ----------------------------------------------------- */

      {
        path: ROUTES.settings.root,
        element: (
          <RoutePlaceholder
            title="Settings"
            description="OSHA Console configuration and preferences."
          />
        ),
      },

      /* -----------------------------------------------------
         Fallback
         ----------------------------------------------------- */

      {
        path: "*",
        element: <NotFoundPage />,
      },
    ],
  },
]);


/* =========================================================
   Router Provider
   ========================================================= */

export function AppRouter() {
  return (
    <RouterProvider router={router} />
  );
}
