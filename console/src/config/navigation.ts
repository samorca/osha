import {
  Activity,
  Bot,
  BrainCircuit,
  Boxes,
  Cloud,
  Container,
  Cpu,
  Database,
  FileClock,
  Gauge,
  HardDrive,
  Layers3,
  Network,
  Orbit,
  Server,
  Settings,
  ShieldCheck,
  Siren,
  Sparkles,
  Terminal,
  Waypoints,
  Wrench,
} from "lucide-react";

import {
  ROUTES,
} from "@/app/routes";

import type {
  LucideIcon,
} from "lucide-react";


/* =========================================================
   OSHA Console
   Navigation Configuration
   ========================================================= */


/* =========================================================
   Types
   ========================================================= */

export type NavigationSectionId =
  | "operations"
  | "intelligence"
  | "platform";


export interface NavigationChild {
  id: string;

  label: string;

  path: string;

  icon?: LucideIcon;

  description?: string;

  end?: boolean;
}


export interface NavigationItem {
  id: string;

  label: string;

  path: string;

  icon: LucideIcon;

  description?: string;

  end?: boolean;

  children?: NavigationChild[];
}


export interface NavigationSection {
  id: NavigationSectionId;

  label: string;

  items: NavigationItem[];
}


/* =========================================================
   Primary Console Navigation
   ========================================================= */

export const NAVIGATION: NavigationSection[] = [
  {
    id: "operations",

    label: "Operations",

    items: [
      {
        id: "overview",

        label: "Overview",

        path: ROUTES.overview,

        icon: Gauge,

        end: true,

        description:
          "Infrastructure health, operational status, incidents, and activity.",
      },

      {
        id: "infrastructure",

        label: "Infrastructure",

        path: ROUTES.infrastructure.root,

        icon: Network,

        description:
          "Resources, topology, workloads, storage, databases, and accelerators.",

        children: [
          {
            id: "resources",

            label: "Resources",

            path:
              ROUTES.infrastructure.resources,

            icon: Boxes,

            description:
              "Discovered infrastructure resources.",
          },

          {
            id: "topology",

            label: "Topology",

            path:
              ROUTES.infrastructure.topology,

            icon: Waypoints,

            description:
              "Infrastructure relationships and dependencies.",
          },

          {
            id: "kubernetes",

            label: "Kubernetes",

            path:
              ROUTES.infrastructure.kubernetes,

            icon: Orbit,

            description:
              "Clusters, nodes, workloads, and pods.",
          },

          {
            id: "linux",

            label: "Linux",

            path:
              ROUTES.infrastructure.linux,

            icon: Terminal,

            description:
              "Hosts, services, processes, networking, and storage.",
          },

          {
            id: "cloud",

            label: "Cloud",

            path:
              ROUTES.infrastructure.cloud,

            icon: Cloud,

            description:
              "Cloud infrastructure and services.",
          },

          {
            id: "storage",

            label: "Storage",

            path:
              ROUTES.infrastructure.storage,

            icon: HardDrive,

            description:
              "Capacity, performance, and storage health.",
          },

          {
            id: "databases",

            label: "Databases",

            path:
              ROUTES.infrastructure.databases,

            icon: Database,

            description:
              "Database resources and operational state.",
          },

          {
            id: "accelerators",

            label: "Accelerators",

            path:
              ROUTES.infrastructure.accelerators,

            icon: Cpu,

            description:
              "CPU, GPU, CUDA, ROCm, and accelerator telemetry.",
          },
        ],
      },

      {
        id: "observability",

        label: "Observability",

        path:
          ROUTES.observability.metrics,

        icon: Activity,

        description:
          "Metrics, logs, events, and distributed traces.",

        children: [
          {
            id: "metrics",

            label: "Metrics",

            path:
              ROUTES.observability.metrics,

            description:
              "Real-time and historical telemetry.",
          },

          {
            id: "logs",

            label: "Logs",

            path:
              ROUTES.observability.logs,

            description:
              "Operational and infrastructure logs.",
          },

          {
            id: "events",

            label: "Events",

            path:
              ROUTES.observability.events,

            description:
              "Infrastructure and system events.",
          },

          {
            id: "traces",

            label: "Traces",

            path:
              ROUTES.observability.traces,

            description:
              "Distributed service execution traces.",
          },
        ],
      },

      {
        id: "incidents",

        label: "Incidents",

        path:
          ROUTES.incidents.root,

        icon: Siren,

        description:
          "Operational incidents requiring investigation.",
      },
    ],
  },


  /* =======================================================
     Intelligence
     ======================================================= */

  {
    id: "intelligence",

    label: "Intelligence",

    items: [
      {
        id: "intelligence",

        label: "Intelligence",

        path:
          ROUTES.intelligence.anomalies,

        icon: BrainCircuit,

        description:
          "Anomalies, correlations, predictions, and root-cause evidence.",

        children: [
          {
            id: "anomalies",

            label: "Anomalies",

            path:
              ROUTES.intelligence.anomalies,

            description:
              "Abnormal infrastructure behavior.",
          },

          {
            id: "correlations",

            label: "Correlations",

            path:
              ROUTES.intelligence.correlations,

            description:
              "Relationships across telemetry, events, and resources.",
          },

          {
            id: "predictions",

            label: "Predictions",

            path:
              ROUTES.intelligence.predictions,

            description:
              "Model-generated predictions.",
          },

          {
            id: "root-cause",

            label: "Root Cause",

            path:
              ROUTES.intelligence.rootCause,

            description:
              "Evidence-based probable cause analysis.",
          },
        ],
      },

      {
        id: "forecasting",

        label: "Forecasting",

        path:
          ROUTES.intelligence.forecasting,

        icon: Sparkles,

        description:
          "Capacity, utilization, and resource forecasts.",
      },

      {
        id: "remediation",

        label: "Remediation",

        path:
          ROUTES.remediation.recommendations,

        icon: Wrench,

        description:
          "Recommendations, approvals, execution, and remediation history.",

        children: [
          {
            id: "recommendations",

            label: "Recommendations",

            path:
              ROUTES.remediation.recommendations,
          },

          {
            id: "approvals",

            label: "Approvals",

            path:
              ROUTES.remediation.approvals,
          },

          {
            id: "executions",

            label: "Executions",

            path:
              ROUTES.remediation.executions,
          },

          {
            id: "history",

            label: "History",

            path:
              ROUTES.remediation.history,
          },
        ],
      },

      {
        id: "automation",

        label: "Automation",

        path:
          ROUTES.automation.root,

        icon: Bot,

        description:
          "Operational automation rules and policy-controlled actions.",
      },

      {
        id: "models",

        label: "Models",

        path:
          ROUTES.models.root,

        icon: Layers3,

        description:
          "Model versions, training, performance, deployment, and lifecycle.",
      },
    ],
  },


  /* =======================================================
     Platform
     ======================================================= */

  {
    id: "platform",

    label: "Platform",

    items: [
      {
        id: "sources",

        label: "Data Sources",

        path:
          ROUTES.sources.root,

        icon: Server,

        description:
          "Collectors, integrations, and telemetry sources.",
      },

      {
        id: "security",

        label: "Security",

        path:
          ROUTES.security.root,

        icon: ShieldCheck,

        description:
          "Authorization, policy, and security controls.",
      },

      {
        id: "audit",

        label: "Audit",

        path:
          ROUTES.audit.root,

        icon: FileClock,

        description:
          "Operational, administrative, and remediation history.",
      },
    ],
  },
];


/* =========================================================
   Footer Navigation
   ========================================================= */

export const SETTINGS_NAVIGATION: NavigationItem = {
  id: "settings",

  label: "Settings",

  path:
    ROUTES.settings.root,

  icon: Settings,

  description:
    "OSHA Console configuration and preferences.",
};


/* =========================================================
   Navigation Helpers
   ========================================================= */

export function getNavigationItem(
  id: string,
): NavigationItem | undefined {
  for (const section of NAVIGATION) {
    const item =
      section.items.find(
        (candidate) =>
          candidate.id === id,
      );

    if (item) {
      return item;
    }
  }

  if (
    SETTINGS_NAVIGATION.id === id
  ) {
    return SETTINGS_NAVIGATION;
  }

  return undefined;
}


export function getNavigationItemByPath(
  pathname: string,
): NavigationItem | undefined {
  const candidates =
    NAVIGATION.flatMap(
      (section) =>
        section.items,
    );


  const matches =
    candidates.filter(
      (item) =>
        pathname === item.path ||
        pathname.startsWith(
          `${item.path}/`,
        ) ||
        item.children?.some(
          (child) =>
            pathname === child.path ||
            pathname.startsWith(
              `${child.path}/`,
            ),
        ),
    );


  return matches.sort(
    (a, b) =>
      b.path.length -
      a.path.length,
  )[0];
}


export function getNavigationChildByPath(
  pathname: string,
): NavigationChild | undefined {
  for (const section of NAVIGATION) {
    for (const item of section.items) {
      const child =
        item.children?.find(
          (candidate) =>
            pathname ===
              candidate.path ||
            pathname.startsWith(
              `${candidate.path}/`,
            ),
        );

      if (child) {
        return child;
      }
    }
  }

  return undefined;
}


export function getSectionNavigation(
  itemId: string,
): NavigationChild[] {
  return (
    getNavigationItem(
      itemId,
    )?.children ?? []
  );
}


/* =========================================================
   Flat Navigation
   ========================================================= */

export const FLAT_NAVIGATION =
  NAVIGATION.flatMap(
    (section) =>
      section.items,
  );

export const ALL_NAVIGATION_PATHS = [
  ...FLAT_NAVIGATION.map(
    (item) =>
      item.path,
  ),

  ...FLAT_NAVIGATION.flatMap(
    (item) =>
      item.children?.map(
        (child) =>
          child.path,
      ) ?? [],
  ),

  SETTINGS_NAVIGATION.path,
];
