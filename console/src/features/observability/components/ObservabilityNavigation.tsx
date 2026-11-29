import {
  Activity,
  FileText,
  Radio,
  Route,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./ObservabilityNavigation.css";


/* =========================================================
   OSHA Console
   Observability Navigation
   ========================================================= */

const OBSERVABILITY_ITEMS = [
  {
    id: "metrics",

    label: "Metrics",

    path:
      ROUTES.observability.metrics,

    icon: Activity,
  },

  {
    id: "logs",

    label: "Logs",

    path:
      ROUTES.observability.logs,

    icon: FileText,
  },

  {
    id: "events",

    label: "Events",

    path:
      ROUTES.observability.events,

    icon: Radio,
  },

  {
    id: "traces",

    label: "Traces",

    path:
      ROUTES.observability.traces,

    icon: Route,
  },
];


/* =========================================================
   ObservabilityNavigation
   ========================================================= */

export function ObservabilityNavigation({
  compact = false,
  className,
}: {
  compact?: boolean;

  className?: string;
}) {
  const classes = [
    "observability-navigation",
  ];

  if (compact) {
    classes.push(
      "observability-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Observability workspace navigation"
    >
      {OBSERVABILITY_ITEMS.map(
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
                  "observability-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "observability-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "observability-navigation__link--pending",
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


export default ObservabilityNavigation;
