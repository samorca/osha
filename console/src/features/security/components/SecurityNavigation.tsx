import {
  Bug,
  FileWarning,
  KeyRound,
  LockKeyhole,
  ShieldCheck,
  UserCheck,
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

import "./SecurityNavigation.css";


/* =========================================================
   OSHA Console
   Security Workspace Navigation
   ========================================================= */

export interface SecurityNavigationProps {
  compact?: boolean;

  className?: string;
}


interface SecurityNavigationItem {
  id: string;

  label: string;

  path: string;

  icon: LucideIcon;

  end?: boolean;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const SECURITY_ITEMS:
  SecurityNavigationItem[] = [
  {
    id: "overview",

    label: "Overview",

    path:
      ROUTES.security.root,

    icon: ShieldCheck,

    end: true,
  },

  {
    id: "findings",

    label: "Findings",

    path:
      ROUTES.security.findings,

    icon: FileWarning,

    end: true,
  },

  {
    id: "vulnerabilities",

    label: "Vulnerabilities",

    path:
      ROUTES.security.vulnerabilities,

    icon: Bug,

    end: true,
  },

  {
    id: "identity",

    label: "Identity",

    path:
      ROUTES.security.identity,

    icon: UserCheck,

    end: true,
  },

  {
    id: "secrets",

    label: "Secrets",

    path:
      ROUTES.security.secrets,

    icon: KeyRound,

    end: true,
  },

  {
    id: "policies",

    label: "Policies",

    path:
      ROUTES.security.policies,

    icon: LockKeyhole,

    end: true,
  },
];


/* =========================================================
   SecurityNavigation
   ========================================================= */

export function SecurityNavigation({
  compact = false,
  className,
}: SecurityNavigationProps) {
  const classes = [
    "security-navigation",
  ];

  if (compact) {
    classes.push(
      "security-navigation--compact",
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
      aria-label="Security workspace navigation"
    >
      {SECURITY_ITEMS.map(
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
                  "security-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "security-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "security-navigation__link--pending",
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


export default SecurityNavigation;
