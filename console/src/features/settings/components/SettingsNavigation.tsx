import {
  BellRing,
  Braces,
  Building2,
  Database,
  KeyRound,
  PlugZap,
  Settings2,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import type {
  LucideIcon,
} from "lucide-react";

import {
  ROUTES,
} from "@/app/routes";

import "./SettingsNavigation.css";


/* =========================================================
   OSHA Console
   Settings Workspace Navigation
   ========================================================= */

export interface SettingsNavigationProps {
  compact?: boolean;

  className?: string;
}


interface SettingsNavigationItem {
  id: string;

  label: string;

  path: string;

  icon: LucideIcon;

  end?: boolean;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const SETTINGS_ITEMS:
  SettingsNavigationItem[] = [
  {
    id: "general",

    label: "General",

    path:
      ROUTES.settings.root,

    icon: Settings2,

    end: true,
  },

  {
    id: "organization",

    label: "Organization",

    path:
      ROUTES.settings.organization,

    icon: Building2,

    end: true,
  },

  {
    id: "integrations",

    label: "Integrations",

    path:
      ROUTES.settings.integrations,

    icon: PlugZap,

    end: true,
  },

  {
    id: "notifications",

    label: "Notifications",

    path:
      ROUTES.settings.notifications,

    icon: BellRing,

    end: true,
  },

  {
    id: "data",

    label: "Data",

    path:
      ROUTES.settings.data,

    icon: Database,

    end: true,
  },

  {
    id: "api",

    label: "API & Webhooks",

    path:
      ROUTES.settings.api,

    icon: KeyRound,

    end: true,
  },

  {
    id: "advanced",

    label: "Advanced",

    path:
      ROUTES.settings.advanced,

    icon: Braces,

    end: true,
  },
];


/* =========================================================
   SettingsNavigation
   ========================================================= */

export function SettingsNavigation({
  compact = false,
  className,
}: SettingsNavigationProps) {
  const classes = [
    "settings-navigation",
  ];

  if (compact) {
    classes.push(
      "settings-navigation--compact",
    );
  }

  if (className) {
    classes.push(
      className,
    );
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Settings workspace navigation"
    >
      {SETTINGS_ITEMS.map(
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
                  "settings-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "settings-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "settings-navigation__link--pending",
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


export default SettingsNavigation;
