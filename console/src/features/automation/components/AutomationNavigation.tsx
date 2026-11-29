import {
  Activity,
  Bot,
  ShieldCheck,
  Workflow,
  Wrench,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./AutomationNavigation.css";


/* =========================================================
   OSHA Console
   Automation Navigation
   ========================================================= */

export interface AutomationNavigationProps {
  compact?: boolean;

  className?: string;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const AUTOMATION_ITEMS = [
  {
    id: "overview",

    label: "Overview",

    path:
      ROUTES.automation.root,

    icon: Bot,

    end: true,
  },

  {
    id: "policies",

    label: "Policies",

    path:
      ROUTES.automation.policies,

    icon: Workflow,

    end: true,
  },

  {
    id: "actions",

    label: "Actions",

    path:
      ROUTES.automation.actions,

    icon: Wrench,

    end: true,
  },

  {
    id: "runs",

    label: "Runs",

    path:
      ROUTES.automation.runs,

    icon: Activity,

    end: true,
  },

  {
    id: "safety",

    label: "Safety",

    path:
      ROUTES.automation.safety,

    icon: ShieldCheck,

    end: true,
  },
];


/* =========================================================
   AutomationNavigation
   ========================================================= */

export function AutomationNavigation({
  compact = false,
  className,
}: AutomationNavigationProps) {
  const classes = [
    "automation-navigation",
  ];

  if (compact) {
    classes.push(
      "automation-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Automation workspace navigation"
    >
      {AUTOMATION_ITEMS.map(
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
                  "automation-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "automation-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "automation-navigation__link--pending",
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


export default AutomationNavigation;
