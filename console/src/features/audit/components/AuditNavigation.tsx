import {
  Archive,
  ClipboardCheck,
  FileClock,
  FileOutput,
  ListFilter,
  ShieldCheck,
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

import "./AuditNavigation.css";


/* =========================================================
   OSHA Console
   Audit Workspace Navigation
   ========================================================= */

export interface AuditNavigationProps {
  compact?: boolean;

  className?: string;
}


interface AuditNavigationItem {
  id: string;

  label: string;

  path: string;

  icon: LucideIcon;

  end?: boolean;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const AUDIT_ITEMS:
  AuditNavigationItem[] = [
  {
    id: "overview",

    label: "Overview",

    path:
      ROUTES.audit.root,

    icon: FileClock,

    end: true,
  },

  {
    id: "events",

    label: "Events",

    path:
      ROUTES.audit.events,

    icon: ListFilter,

    end: true,
  },

  {
    id: "access",

    label: "Access",

    path:
      ROUTES.audit.access,

    icon: ShieldCheck,

    end: true,
  },

  {
    id: "decisions",

    label: "Decisions",

    path:
      ROUTES.audit.decisions,

    icon: ClipboardCheck,

    end: true,
  },

  {
    id: "exports",

    label: "Exports",

    path:
      ROUTES.audit.exports,

    icon: FileOutput,

    end: true,
  },

  {
    id: "retention",

    label: "Retention",

    path:
      ROUTES.audit.retention,

    icon: Archive,

    end: true,
  },
];


/* =========================================================
   AuditNavigation
   ========================================================= */

export function AuditNavigation({
  compact = false,
  className,
}: AuditNavigationProps) {
  const classes = [
    "audit-navigation",
  ];

  if (compact) {
    classes.push(
      "audit-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Audit workspace navigation"
    >
      {AUDIT_ITEMS.map(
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
                  "audit-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "audit-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "audit-navigation__link--pending",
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


export default AuditNavigation;
