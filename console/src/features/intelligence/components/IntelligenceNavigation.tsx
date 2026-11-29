import {
  BrainCircuit,
  Crosshair,
  GitBranch,
  Sparkles,
  TrendingUp,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./IntelligenceNavigation.css";


/* =========================================================
   OSHA Console
   Intelligence Navigation
   ========================================================= */

export interface IntelligenceNavigationProps {
  compact?: boolean;

  className?: string;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const INTELLIGENCE_ITEMS = [
  {
    id: "anomalies",

    label: "Anomalies",

    path:
      ROUTES.intelligence.anomalies,

    icon: BrainCircuit,
  },

  {
    id: "correlations",

    label: "Correlations",

    path:
      ROUTES.intelligence.correlations,

    icon: GitBranch,
  },

  {
    id: "predictions",

    label: "Predictions",

    path:
      ROUTES.intelligence.predictions,

    icon: Sparkles,
  },

  {
    id: "forecasting",

    label: "Forecasting",

    path:
      ROUTES.intelligence.forecasting,

    icon: TrendingUp,
  },

  {
    id: "root-cause",

    label: "Root Cause",

    path:
      ROUTES.intelligence.rootCause,

    icon: Crosshair,
  },
];


/* =========================================================
   IntelligenceNavigation
   ========================================================= */

export function IntelligenceNavigation({
  compact = false,
  className,
}: IntelligenceNavigationProps) {
  const classes = [
    "intelligence-navigation",
  ];

  if (compact) {
    classes.push(
      "intelligence-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Intelligence workspace navigation"
    >
      {INTELLIGENCE_ITEMS.map(
        (item) => {
          const Icon =
            item.icon;

          return (
            <NavLink
              key={item.id}
              to={item.path}
              end
              className={({
                isActive,
                isPending,
              }) => {
                const linkClasses = [
                  "intelligence-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "intelligence-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "intelligence-navigation__link--pending",
                  );
                }

                return linkClasses.join(" ");
              }}
            >
              <Icon
                size={14}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                {item.label}
              </span>
            </NavLink>
          );
        },
      )}
    </nav>
  );
}


export default IntelligenceNavigation;
