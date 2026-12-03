import {
  Navigate,
  RouterProvider,
  createBrowserRouter,
  useLocation,
} from "react-router-dom";

import AppShell from "@/components/layout/AppShell";
import "@/styles/operational-pages.css";
import PublicSiteLayout from "@/components/layout/PublicSiteLayout";
import {
  useConsolePreview,
} from "@/context/ConsolePreviewContext";
import {
  ROUTES,
  ROUTE_PATTERNS,
} from "@/app/routes";
import HomePage from "@/app/page";
import LoginPage from "@/app/login/page";
import SignupPage from "@/app/signup/page";
import ProductPage from "@/app/product/page";
import SolutionsPage from "@/app/solutions/page";
import DocumentationPage from "@/app/docs/page";
import InstallationPage from "@/app/docs/InstallationPage";
import { previewRoute } from "@/app/preview/routes";
import AppFindingsPage from "@/app/app/findings/page";
import InfrastructurePage from "@/pages/infrastructure/InfrastructurePage";
import ResourcesPage from "@/pages/infrastructure/ResourcesPage";
import OverviewPage from "@/pages/overview/OverviewPage";
import AnomaliesPage from "@/pages/intelligence/AnomaliesPage";
import CorrelationsPage from "@/pages/intelligence/CorrelationsPage";
import PredictionsPage from "@/pages/intelligence/PredictionsPage";
import ForecastingPage from "@/pages/intelligence/ForecastingPage";
import RootCausePage from "@/pages/intelligence/RootCausePage";
import IncidentsPage from "@/pages/incidents/IncidentsPage";
import IncidentDetailPage from "@/pages/incidents/IncidentDetailPage";
import RemediationPage from "@/pages/remediation/RemediationPage";
import RecommendationsPage from "@/pages/remediation/RecommendationsPage";
import ApprovalsPage from "@/pages/remediation/ApprovalsPage";
import ExecutionsPage from "@/pages/remediation/ExecutionsPage";
import RemediationHistoryPage from "@/pages/remediation/RemediationHistoryPage";
import AutomationPage from "@/pages/automation/AutomationPage";
import AutomationPoliciesPage from "@/pages/automation/AutomationPoliciesPage";
import AutomationActionsPage from "@/pages/automation/AutomationActionsPage";
import AutomationRunsPage from "@/pages/automation/AutomationRunsPage";
import AutomationSafetyPage from "@/pages/automation/AutomationSafetyPage";
import DataSourcesPage from "@/pages/data-sources/DataSourcesPage";
import CloudSourcesPage from "@/pages/data-sources/CloudSourcesPage";
import DatabaseSourcesPage from "@/pages/data-sources/DatabaseSourcesPage";
import KubernetesSourcesPage from "@/pages/data-sources/KubernetesSourcesPage";
import ObservabilitySourcesPage from "@/pages/data-sources/ObservabilitySourcesPage";
import IntegrationsSourcesPage from "@/pages/data-sources/IntegrationsSourcesPage";
import MetricsPage from "@/pages/observability/MetricsPage";
import LogsPage from "@/pages/observability/LogsPage";
import EventsPage from "@/pages/observability/EventsPage";
import TracesPage from "@/pages/observability/TracesPage";


/* =========================================================
   Console Layout
   ========================================================= */

function RouterLayout() {
  const {
    previewAccessGranted,
  } = useConsolePreview();
  const location = useLocation();

  if (!previewAccessGranted) {
    return (
      <Navigate
        to={ROUTES.login}
        replace
        state={{
          from: location,
        }}
      />
    );
  }

  return <AppShell />;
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
}: RoutePlaceholderProps) {
  return (
    <div className="page">
      <div className="page-content">
        <section className="panel">
          <div className="panel-header">
            <div>
              <h1 className="panel-title">
                {title}
              </h1>

            </div>

            <span className="status status-healthy">
              Console Ready
            </span>
          </div>

        </section>
      </div>
    </div>
  );
}


/* =========================================================
   Not Found
   ========================================================= */

function NotFoundPage() {
  return (
    <div className="page">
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
    </div>
  );
}


/* =========================================================
   Router
   ========================================================= */

export const router = createBrowserRouter([
  {
    element: <PublicSiteLayout />,
    children: [
      {
        index: true,
        element: <HomePage />,
      },
      {
        path: ROUTES.login,
        element: <LoginPage />,
      },
      {
        path: "/signup",
        element: <SignupPage />,
      },
      {
        path: "/signup/verify-email",
        lazy: async () => ({ Component: (await import("./signup/verify-email/page")).default }),
      },
      {
        path: "/signup/organization",
        lazy: async () => ({ Component: (await import("./signup/organization/page")).default }),
      },
      {
        path: "/signup/security",
        lazy: async () => ({ Component: (await import("./signup/security/page")).default }),
      },
      previewRoute,
      {
        path: "/product",
        element: <ProductPage />,
      },
      {
        path: "/solutions",
        element: <SolutionsPage />,
      },
      {
        path: "/docs",
        element: <DocumentationPage />,
      },
      { path: "/docs/installation", element: <InstallationPage /> },
    ],
  },

  {
    element: <RouterLayout />,

    children: [
      {
        path: ROUTES.app.root,
        element: <OverviewPage />,
      },

      {
        path: ROUTES.app.findings,
        element: <AppFindingsPage />,
      },

      {
        path: ROUTE_PATTERNS.appFinding,
        element: <AppFindingsPage />,
      },

      /* -----------------------------------------------------
         Overview
         ----------------------------------------------------- */

      {
        path: ROUTES.overview,
        element: <OverviewPage />,
      },

      /* -----------------------------------------------------
         Infrastructure
         ----------------------------------------------------- */

      {
        path: ROUTES.infrastructure.root,
        element: <InfrastructurePage />,
      },

      {
        path: ROUTES.infrastructure.resources,
        element: <ResourcesPage />,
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
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/TopologyPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.infrastructure.kubernetes,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/KubernetesPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.infrastructure.linux,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/LinuxPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.infrastructure.cloud,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/CloudPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.infrastructure.storage,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/StoragePage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.infrastructure.databases,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/DatabasesPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.infrastructure.accelerators,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/infrastructure/AcceleratorsPage"
            )
          ).default,
        }),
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
        element: <MetricsPage />,
      },

      {
        path: ROUTES.observability.logs,
        element: <LogsPage />,
      },

      {
        path: ROUTES.observability.events,
        element: <EventsPage />,
      },

      {
        path: ROUTES.observability.traces,
        element: <TracesPage />,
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
        element: <AnomaliesPage />,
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
        element: <CorrelationsPage />,
      },

      {
        path: ROUTES.intelligence.predictions,
        element: <PredictionsPage />,
      },

      {
        path: ROUTES.intelligence.forecasting,
        element: <ForecastingPage />,
      },

      {
        path: ROUTES.intelligence.rootCause,
        element: <RootCausePage />,
      },

      /* -----------------------------------------------------
         Incidents
         ----------------------------------------------------- */

      {
        path: ROUTES.incidents.root,
        element: <IncidentsPage />,
      },

      {
        path: ROUTES.incidents.active,
        element: <IncidentsPage initialState="active" />,
      },

      {
        path: ROUTES.incidents.resolved,
        element: <IncidentsPage initialState="resolved" />,
      },

      {
        path: ROUTE_PATTERNS.incident,
        element: <IncidentDetailPage />,
      },

      /* -----------------------------------------------------
         Remediation
         ----------------------------------------------------- */

      {
        path: ROUTES.remediation.root,
        element: <RemediationPage />,
      },

      {
        path: ROUTES.remediation.recommendations,
        element: <RecommendationsPage />,
      },

      {
        path: ROUTES.remediation.approvals,
        element: <ApprovalsPage />,
      },

      {
        path: ROUTES.remediation.executions,
        element: <ExecutionsPage />,
      },

      {
        path: ROUTES.remediation.history,
        element: <RemediationHistoryPage />,
      },

      /* -----------------------------------------------------
         Automation
         ----------------------------------------------------- */

      {
        path: ROUTES.automation.root,
        element: <AutomationPage />,
      },

      {
        path: ROUTES.automation.policies,
        element: <AutomationPoliciesPage />,
      },

      {
        path: ROUTES.automation.actions,
        element: <AutomationActionsPage />,
      },

      {
        path: ROUTES.automation.runs,
        element: <AutomationRunsPage />,
      },

      {
        path: ROUTES.automation.safety,
        element: <AutomationSafetyPage />,
      },

      /* -----------------------------------------------------
         Models
         ----------------------------------------------------- */

      {
        path: ROUTES.models.root,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.models.registry,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelRegistryPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.models.deployments,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelDeploymentsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.models.evaluation,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelEvaluationPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.models.inference,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelInferencePage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.models.governance,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelGovernancePage"
            )
          ).default,
        }),
      },

      {
        path: ROUTE_PATTERNS.model,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/models/ModelsPage"
            )
          ).default,
        }),
      },

      /* -----------------------------------------------------
         Security
         ----------------------------------------------------- */

      {
        path: ROUTES.security.root,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/security/SecurityPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.security.findings,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/security/SecurityFindingsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.security.vulnerabilities,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/security/SecurityVulnerabilitiesPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.security.identity,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/security/SecurityIdentityPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.security.secrets,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/security/SecuritySecretsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.security.policies,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/security/SecurityPoliciesPage"
            )
          ).default,
        }),
      },

      /* -----------------------------------------------------
         Data Sources
         ----------------------------------------------------- */

      {
        path: ROUTES.sources.root,
        element: <DataSourcesPage />,
      },

      {
        path: ROUTES.sources.cloud,
        element: <CloudSourcesPage />,
      },

      {
        path: ROUTES.sources.kubernetes,
        element: <KubernetesSourcesPage />,
      },

      {
        path: ROUTES.sources.observability,
        element: <ObservabilitySourcesPage />,
      },

      {
        path: ROUTES.sources.databases,
        element: <DatabaseSourcesPage />,
      },

      {
        path: ROUTES.sources.integrations,
        element: <IntegrationsSourcesPage />,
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
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/audit/AuditPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.audit.events,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/audit/AuditEventsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.audit.access,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/audit/AuditAccessPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.audit.decisions,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/audit/AuditDecisionsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.audit.exports,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/audit/AuditExportsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.audit.retention,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/audit/AuditRetentionPage"
            )
          ).default,
        }),
      },

      /* -----------------------------------------------------
         Settings
         ----------------------------------------------------- */

      {
        path: ROUTES.settings.root,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.settings.organization,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsOrganizationPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.settings.integrations,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsIntegrationsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.settings.notifications,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsNotificationsPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.settings.data,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsDataPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.settings.api,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsApiPage"
            )
          ).default,
        }),
      },

      {
        path: ROUTES.settings.advanced,
        lazy: async () => ({
          Component: (
            await import(
              "@/pages/settings/SettingsAdvancedPage"
            )
          ).default,
        }),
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
