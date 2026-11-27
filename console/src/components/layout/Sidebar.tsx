import {
  Activity,
  Bot,
  BrainCircuit,
  Database,
  FileClock,
  Gauge,
  HardDrive,
  Network,
  Settings,
  ShieldCheck,
  Siren,
  Sparkles,
  TerminalSquare,
  Wrench,
} from "lucide-react";

import { NavLink } from "react-router-dom";

import { ROUTES } from "@/app/routes";

import type { LucideIcon } from "lucide-react";


/* =========================================================
   OSHA Console
   Sidebar Navigation
   ========================================================= */

interface NavigationItem {
  label: string;
  path: string;
  icon: LucideIcon;
  end?: boolean;
}

interface NavigationSection {
  label: string;
  items: NavigationItem[];
}


/* =========================================================
   Navigation Structure
   ========================================================= */

const navigationSections: NavigationSection[] = [
  {
    label: "Operations",
    items: [
      {
        label: "Overview",
        path: ROUTES.overview,
        icon: Gauge,
        end: true,
      },
      {
        label: "Infrastructure",
        path: ROUTES.infrastructure.root,
        icon: Network,
      },
      {
        label: "Observability",
        path: ROUTES.observability.metrics,
        icon: Activity,
      },
      {
        label: "Incidents",
        path: ROUTES.incidents.root,
        icon: Siren,
      },
    ],
  },

  {
    label: "Intelligence",
    items: [
      {
        label: "Intelligence",
        path: ROUTES.intelligence.anomalies,
        icon: BrainCircuit,
      },
      {
        label: "Forecasting",
        path: ROUTES.intelligence.forecasting,
        icon: Sparkles,
      },
      {
        label: "Remediation",
        path: ROUTES.remediation.recommendations,
        icon: Wrench,
      },
      {
        label: "Automation",
        path: ROUTES.automation.root,
        icon: Bot,
      },
      {
        label: "Models",
        path: ROUTES.models.root,
        icon: Database,
      },
    ],
  },

  {
    label: "Platform",
    items: [
      {
        label: "Data Sources",
        path: ROUTES.sources.root,
        icon: HardDrive,
      },
      {
        label: "Security",
        path: ROUTES.security.root,
        icon: ShieldCheck,
      },
      {
        label: "Audit",
        path: ROUTES.audit.root,
        icon: FileClock,
      },
    ],
  },
];


/* =========================================================
   Navigation Link
   ========================================================= */

function NavigationLink({
  item,
}: {
  item: NavigationItem;
}) {
  const Icon = item.icon;

  return (
    <NavLink
      to={item.path}
      end={item.end}
      className={({ isActive, isPending }) => {
        const classes = ["sidebar__link"];

        if (isActive) {
          classes.push("sidebar__link--active");
        }

        if (isPending) {
          classes.push("sidebar__link--pending");
        }

        return classes.join(" ");
      }}
    >
      <Icon
        className="sidebar__icon"
        size={18}
        strokeWidth={1.8}
        aria-hidden="true"
      />

      <span className="sidebar__label">
        {item.label}
      </span>
    </NavLink>
  );
}


/* =========================================================
   Sidebar
   ========================================================= */

export function Sidebar() {
  return (
    <div className="sidebar">

      {/* ---------------------------------------------------
          Brand
          --------------------------------------------------- */}

      <div className="sidebar__brand">
        <NavLink
          to={ROUTES.overview}
          className="sidebar__brand-link"
          aria-label="Open OSHA Console overview"
        >
          <div
            className="sidebar__brand-mark"
            aria-hidden="true"
          >
            O
          </div>

          <div className="sidebar__brand-copy">
            <span className="sidebar__brand-name">
              OSHA
            </span>

            <span className="sidebar__brand-product">
              Operations Console
            </span>
          </div>
        </NavLink>
      </div>


      {/* ---------------------------------------------------
          Infrastructure Status
          --------------------------------------------------- */}

      <div className="sidebar__environment">
        <div className="sidebar__environment-status">
          <span
            className="sidebar__environment-dot"
            aria-hidden="true"
          />

          <div className="sidebar__environment-copy">
            <span className="sidebar__environment-name">
              Infrastructure
            </span>

            <span className="sidebar__environment-state">
              Monitoring
            </span>
          </div>
        </div>
      </div>


      {/* ---------------------------------------------------
          Main Navigation
          --------------------------------------------------- */}

      <nav
        className="sidebar__navigation"
        aria-label="OSHA Console navigation"
      >
        {navigationSections.map((section) => (
          <section
            key={section.label}
            className="sidebar__section"
          >
            <h2 className="sidebar__section-title">
              {section.label}
            </h2>

            <ul className="sidebar__list">
              {section.items.map((item) => (
                <li
                  key={item.path}
                  className="sidebar__list-item"
                >
                  <NavigationLink item={item} />
                </li>
              ))}
            </ul>
          </section>
        ))}
      </nav>


      {/* ---------------------------------------------------
          Footer
          --------------------------------------------------- */}

      <div className="sidebar__footer">

        <NavLink
          to={ROUTES.settings.root}
          className={({ isActive, isPending }) => {
            const classes = [
              "sidebar__link",
              "sidebar__settings",
            ];

            if (isActive) {
              classes.push("sidebar__link--active");
            }

            if (isPending) {
              classes.push("sidebar__link--pending");
            }

            return classes.join(" ");
          }}
        >
          <Settings
            className="sidebar__icon"
            size={18}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span className="sidebar__label">
            Settings
          </span>
        </NavLink>

        <div className="sidebar__system">
          <TerminalSquare
            size={15}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            OSHA Console
          </span>
        </div>
      </div>
    </div>
  );
}


export default Sidebar;
