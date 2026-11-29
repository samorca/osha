import {
  Boxes,
  LayoutDashboard,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import {
  getSectionNavigation,
} from "@/config/navigation";

import type {
  ReactNode,
} from "react";

import "./InfrastructureNavigation.css";


/* =========================================================
   OSHA Console
   Infrastructure Navigation
   ========================================================= */

export interface InfrastructureNavigationProps {
  compact?: boolean;

  className?: string;

  actions?: ReactNode;
}


/* =========================================================
   Navigation Data
   ========================================================= */

const INFRASTRUCTURE_NAVIGATION =
  getSectionNavigation(
    "infrastructure",
  );


/* =========================================================
   InfrastructureNavigation
   ========================================================= */

export function InfrastructureNavigation({
  compact = false,
  className,
  actions,
}: InfrastructureNavigationProps) {
  const classes = [
    "infrastructure-navigation",
  ];

  if (compact) {
    classes.push(
      "infrastructure-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Navigation
          --------------------------------------------------- */}

      <nav
        className="infrastructure-navigation__nav"
        aria-label="Infrastructure workspace navigation"
      >

        {/* Infrastructure Overview */}

        <NavLink
          to={
            ROUTES.infrastructure.root
          }
          end
          className={({
            isActive,
            isPending,
          }) => {
            const linkClasses = [
              "infrastructure-navigation__link",
            ];

            if (isActive) {
              linkClasses.push(
                "infrastructure-navigation__link--active",
              );
            }

            if (isPending) {
              linkClasses.push(
                "infrastructure-navigation__link--pending",
              );
            }

            return linkClasses.join(" ");
          }}
        >
          <LayoutDashboard
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Overview
          </span>
        </NavLink>


        {/* Resource Workspaces */}

        {INFRASTRUCTURE_NAVIGATION.map(
          (item) => {
            const Icon =
              item.icon ??
              Boxes;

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
                    "infrastructure-navigation__link",
                  ];

                  if (isActive) {
                    linkClasses.push(
                      "infrastructure-navigation__link--active",
                    );
                  }

                  if (isPending) {
                    linkClasses.push(
                      "infrastructure-navigation__link--pending",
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


      {/* ---------------------------------------------------
          Actions
          --------------------------------------------------- */}

      {actions && (
        <div className="infrastructure-navigation__actions">
          {actions}
        </div>
      )}

    </div>
  );
}


export default InfrastructureNavigation;
