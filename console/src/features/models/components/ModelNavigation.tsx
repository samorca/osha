import {
  Activity,
  BrainCircuit,
  FlaskConical,
  Library,
  Rocket,
  ShieldCheck,
} from "lucide-react";

import {
  NavLink,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import "./ModelNavigation.css";


/* =========================================================
   OSHA Console
   Model Navigation
   ========================================================= */

export interface ModelNavigationProps {
  compact?: boolean;

  className?: string;
}


/* =========================================================
   Navigation Items
   ========================================================= */

const MODEL_ITEMS = [
  {
    id: "overview",

    label: "Overview",

    path:
      ROUTES.models.root,

    icon: BrainCircuit,

    end: true,
  },

  {
    id: "registry",

    label: "Registry",

    path:
      ROUTES.models.registry,

    icon: Library,

    end: true,
  },

  {
    id: "deployments",

    label: "Deployments",

    path:
      ROUTES.models.deployments,

    icon: Rocket,

    end: true,
  },

  {
    id: "evaluation",

    label: "Evaluation",

    path:
      ROUTES.models.evaluation,

    icon: FlaskConical,

    end: true,
  },

  {
    id: "inference",

    label: "Inference",

    path:
      ROUTES.models.inference,

    icon: Activity,

    end: true,
  },

  {
    id: "governance",

    label: "Governance",

    path:
      ROUTES.models.governance,

    icon: ShieldCheck,

    end: true,
  },
];


/* =========================================================
   ModelNavigation
   ========================================================= */

export function ModelNavigation({
  compact = false,
  className,
}: ModelNavigationProps) {
  const classes = [
    "model-navigation",
  ];

  if (compact) {
    classes.push(
      "model-navigation--compact",
    );
  }

  if (className) {
    classes.push(className);
  }


  return (
    <nav
      className={classes.join(" ")}
      aria-label="Model workspace navigation"
    >
      {MODEL_ITEMS.map(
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
                  "model-navigation__link",
                ];

                if (isActive) {
                  linkClasses.push(
                    "model-navigation__link--active",
                  );
                }

                if (isPending) {
                  linkClasses.push(
                    "model-navigation__link--pending",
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


export default ModelNavigation;
