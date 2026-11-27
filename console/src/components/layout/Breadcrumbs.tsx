import {
  ChevronRight,
  Home,
} from "lucide-react";

import {
  Link,
  useLocation,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";


/* =========================================================
   OSHA Console
   Breadcrumb Navigation
   ========================================================= */

interface BreadcrumbItem {
  label: string;
  path: string;
  current: boolean;
}


/* =========================================================
   Human-readable Route Labels
   ========================================================= */

const ROUTE_LABELS: Record<string, string> = {
  overview: "Overview",

  infrastructure: "Infrastructure",
  resources: "Resources",
  topology: "Topology",
  kubernetes: "Kubernetes",
  linux: "Linux",
  cloud: "Cloud",
  storage: "Storage",
  databases: "Databases",
  accelerators: "Accelerators",

  observability: "Observability",
  metrics: "Metrics",
  logs: "Logs",
  events: "Events",
  traces: "Traces",

  intelligence: "Intelligence",
  anomalies: "Anomalies",
  correlations: "Correlations",
  predictions: "Predictions",
  forecasting: "Forecasting",
  "root-cause": "Root Cause",

  incidents: "Incidents",

  remediation: "Remediation",
  recommendations: "Recommendations",
  approvals: "Approvals",
  executions: "Executions",
  history: "History",

  automation: "Automation",
  models: "Models",
  security: "Security",

  sources: "Data Sources",
  audit: "Audit",
  settings: "Settings",
};


/* =========================================================
   Label Formatter
   ========================================================= */

function formatSegment(segment: string): string {
  const decoded = decodeURIComponent(segment);

  const knownLabel = ROUTE_LABELS[decoded];

  if (knownLabel) {
    return knownLabel;
  }

  return decoded
    .replace(/[-_]+/g, " ")
    .replace(/\b\w/g, (character) =>
      character.toUpperCase(),
    );
}


/* =========================================================
   Breadcrumb Builder
   ========================================================= */

function buildBreadcrumbs(
  pathname: string,
): BreadcrumbItem[] {
  const segments = pathname
    .split("/")
    .filter(Boolean);

  if (segments.length === 0) {
    return [
      {
        label: "Overview",
        path: ROUTES.overview,
        current: true,
      },
    ];
  }

  return segments.map((segment, index) => {
    const path =
      "/" +
      segments
        .slice(0, index + 1)
        .join("/");

    return {
      label: formatSegment(segment),
      path,
      current: index === segments.length - 1,
    };
  });
}


/* =========================================================
   Breadcrumbs
   ========================================================= */

export function Breadcrumbs() {
  const location = useLocation();

  const breadcrumbs = buildBreadcrumbs(
    location.pathname,
  );

  const isOverview =
    location.pathname === ROUTES.overview ||
    location.pathname === ROUTES.root;

  return (
    <nav
      className="breadcrumbs"
      aria-label="Breadcrumb"
    >
      <ol className="breadcrumbs__list">
        {!isOverview && (
          <li className="breadcrumbs__item">
            <Link
              to={ROUTES.overview}
              className="breadcrumbs__home"
              aria-label="Overview"
            >
              <Home
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            </Link>

            <ChevronRight
              className="breadcrumbs__separator"
              size={13}
              strokeWidth={1.6}
              aria-hidden="true"
            />
          </li>
        )}

        {breadcrumbs.map((item, index) => (
          <li
            key={item.path}
            className="breadcrumbs__item"
          >
            {item.current ? (
              <span
                className="breadcrumbs__current"
                aria-current="page"
              >
                {item.label}
              </span>
            ) : (
              <Link
                to={item.path}
                className="breadcrumbs__link"
              >
                {item.label}
              </Link>
            )}

            {index < breadcrumbs.length - 1 && (
              <ChevronRight
                className="breadcrumbs__separator"
                size={13}
                strokeWidth={1.6}
                aria-hidden="true"
              />
            )}
          </li>
        ))}
      </ol>
    </nav>
  );
}


export default Breadcrumbs;
