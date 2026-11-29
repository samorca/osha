import {
  Boxes,
  Cloud,
  Database,
  Gauge,
  Link2,
  RadioTower,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./DataSourceNavigation.css";


/* =========================================================
   OSHA Console
   Data Source Navigation
   ========================================================= */

export interface DataSourceNavigationProps {
  compact?: boolean;

  className?: string;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const DATA_SOURCE_ITEMS = [
  {
    id: "overview",

    label: "Overview",

    path:
      ROUTES.sources.root,

    icon: RadioTower,

    end: true,
  },

  {
    id: "cloud",

    label: "Cloud",

    path:
      ROUTES.sources.cloud,

    icon: Cloud,

    end: true,
  },

  {
    id: "kubernetes",

    label: "Kubernetes",

    path:
      ROUTES.sources.kubernetes,

    icon: Boxes,

    end: true,
  },

  {
    id: "observability",

    label: "Observability",

    path:
      ROUTES.sources.observability,

    icon: Gauge,

    end: true,
  },

  {
    id: "databases",

    label: "Databases",

    path:
      ROUTES.sources.databases,

    icon: Database,

    end: true,
  },

  {
    id: "integrations",

    label: "Integrations",

    path:
      ROUTES.sources.integrations,

    icon: Link2,

    end: true,
  },
];


/* =========================================================
   DataSourceNavigation
   ========================================================= */

export function DataSourceNavigation({
  compact = false,
  className,
}: DataSourceNavigationProps) {
  const classes = [
    "data-source-navigation",
  ];

  if (compact) {
    classes.push(
      "data-source-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Data source workspace navigation"
    >
      {DATA_SOURCE_ITEMS.map(
        (item) => {
          const Icon =
            item.icon;

          return (
            <NavLink
              key={item.id}
              to={item.path}
              end={item.end}
              className={({
                isActive,
                isPending,
              }) => {
                const linkClasses = [
                  "data-source-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "data-source-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "data-source-navigation__link--pending",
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


export default DataSourceNavigation;
