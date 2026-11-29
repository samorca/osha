import {
  CheckCircle2,
  CircleAlert,
  ListFilter,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./IncidentNavigation.css";


/* =========================================================
   OSHA Console
   Incident Navigation
   ========================================================= */

export interface IncidentNavigationProps {
  compact?: boolean;

  className?: string;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const INCIDENT_ITEMS = [
  {
    id: "incidents",

    label: "Incidents",

    path:
      ROUTES.incidents.root,

    icon: ListFilter,

    end: true,
  },

  {
    id: "active",

    label: "Active",

    path:
      ROUTES.incidents.active,

    icon: CircleAlert,

    end: true,
  },

  {
    id: "resolved",

    label: "Resolved",

    path:
      ROUTES.incidents.resolved,

    icon: CheckCircle2,

    end: true,
  },
];


/* =========================================================
   IncidentNavigation
   ========================================================= */

export function IncidentNavigation({
  compact = false,
  className,
}: IncidentNavigationProps) {
  const classes = [
    "incident-navigation",
  ];

  if (compact) {
    classes.push(
      "incident-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Incident workspace navigation"
    >
      {INCIDENT_ITEMS.map(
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
                  "incident-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "incident-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "incident-navigation__link--pending",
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


export default IncidentNavigation;
