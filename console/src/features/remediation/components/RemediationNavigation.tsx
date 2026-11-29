import {
  CheckCheck,
  ClipboardCheck,
  History,
  Wrench,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./RemediationNavigation.css";


/* =========================================================
   OSHA Console
   Remediation Navigation
   ========================================================= */

export interface RemediationNavigationProps {
  compact?: boolean;

  className?: string;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const REMEDIATION_ITEMS = [
  {
    id: "recommendations",

    label: "Recommendations",

    path:
      ROUTES.remediation.recommendations,

    icon: Wrench,

    end: true,
  },

  {
    id: "approvals",

    label: "Approvals",

    path:
      ROUTES.remediation.approvals,

    icon: ClipboardCheck,

    end: true,
  },

  {
    id: "executions",

    label: "Executions",

    path:
      ROUTES.remediation.executions,

    icon: CheckCheck,

    end: true,
  },

  {
    id: "history",

    label: "History",

    path:
      ROUTES.remediation.history,

    icon: History,

    end: true,
  },
];


/* =========================================================
   RemediationNavigation
   ========================================================= */

export function RemediationNavigation({
  compact = false,
  className,
}: RemediationNavigationProps) {
  const classes = [
    "remediation-navigation",
  ];

  if (compact) {
    classes.push(
      "remediation-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Remediation workspace navigation"
    >
      {REMEDIATION_ITEMS.map(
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
                  "remediation-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "remediation-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "remediation-navigation__link--pending",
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


export default RemediationNavigation;
