import {
  ChevronRight,
  Clock3,
  Server,
  Sparkles,
  Timer,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import EmptyState from "@/components/ui/EmptyState";
import Search from "@/components/ui/Search";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./PredictionExplorer.css";


/* =========================================================
   OSHA Console
   Prediction Explorer
   ========================================================= */

export type PredictionSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type PredictionState =
  | "active"
  | "monitoring"
  | "confirmed"
  | "expired"
  | "dismissed"
  | "resolved"
  | "unknown";


export type PredictionType =
  | "failure"
  | "degradation"
  | "capacity"
  | "availability"
  | "performance"
  | "resource-pressure"
  | "incident-risk"
  | "behavior"
  | "other";


export type PredictionHorizon =
  | "15m"
  | "1h"
  | "6h"
  | "24h"
  | "7d"
  | "30d";


export interface OperationalPrediction {
  id: string;

  title: string;

  description?: string;

  type?: PredictionType;

  severity?: PredictionSeverity;

  state?: PredictionState;

  operationalStatus?: OperationalStatus;

  probability?: number | null;

  confidence?: number | null;

  score?: number | null;

  horizon?: PredictionHorizon | string;

  predictedFor?: string;

  expiresAt?: string;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  source?: string;

  environment?: string;

  model?: string;

  createdAt: string;

  updatedAt?: string;

  evidenceCount?: number | null;

  correlatedAnomalies?: number | null;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface PredictionExplorerProps {
  predictions?: OperationalPrediction[];

  loading?: boolean;

  onPredictionSelect?: (
    prediction: OperationalPrediction,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const SEVERITY_OPTIONS = [
  {
    value: "all",
    label: "All severities",
  },

  {
    value: "critical",
    label: "Critical",
  },

  {
    value: "high",
    label: "High",
  },

  {
    value: "medium",
    label: "Medium",
  },

  {
    value: "low",
    label: "Low",
  },

  {
    value: "info",
    label: "Info",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const STATE_OPTIONS = [
  {
    value: "all",
    label: "All states",
  },

  {
    value: "active",
    label: "Active",
  },

  {
    value: "monitoring",
    label: "Monitoring",
  },

  {
    value: "confirmed",
    label: "Confirmed",
  },

  {
    value: "resolved",
    label: "Resolved",
  },

  {
    value: "expired",
    label: "Expired",
  },

  {
    value: "dismissed",
    label: "Dismissed",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All prediction types",
  },

  {
    value: "failure",
    label: "Failure",
  },

  {
    value: "degradation",
    label: "Degradation",
  },

  {
    value: "capacity",
    label: "Capacity",
  },

  {
    value: "availability",
    label: "Availability",
  },

  {
    value: "performance",
    label: "Performance",
  },

  {
    value: "resource-pressure",
    label: "Resource Pressure",
  },

  {
    value: "incident-risk",
    label: "Incident Risk",
  },

  {
    value: "behavior",
    label: "Behavior",
  },
];


const HORIZON_OPTIONS = [
  {
    value: "all",
    label: "All horizons",
  },

  {
    value: "15m",
    label: "Next 15 minutes",
  },

  {
    value: "1h",
    label: "Next hour",
  },

  {
    value: "6h",
    label: "Next 6 hours",
  },

  {
    value: "24h",
    label: "Next 24 hours",
  },

  {
    value: "7d",
    label: "Next 7 days",
  },

  {
    value: "30d",
    label: "Next 30 days",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function severityStatus(
  severity?: PredictionSeverity,
): OperationalStatus {
  switch (severity) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "info":
      return "info";

    case "unknown":
    default:
      return "unknown";
  }
}


function severityLabel(
  severity?: PredictionSeverity,
): string {
  switch (severity) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "info":
      return "Info";

    default:
      return "Unknown";
  }
}


function stateLabel(
  state?: PredictionState,
): string {
  switch (state) {
    case "active":
      return "Active";

    case "monitoring":
      return "Monitoring";

    case "confirmed":
      return "Confirmed";

    case "expired":
      return "Expired";

    case "dismissed":
      return "Dismissed";

    case "resolved":
      return "Resolved";

    default:
      return "Unknown";
  }
}


function predictionTypeLabel(
  type?: PredictionType,
): string {
  switch (type) {
    case "failure":
      return "Failure";

    case "degradation":
      return "Degradation";

    case "capacity":
      return "Capacity";

    case "availability":
      return "Availability";

    case "performance":
      return "Performance";

    case "resource-pressure":
      return "Resource Pressure";

    case "incident-risk":
      return "Incident Risk";

    case "behavior":
      return "Behavior";

    default:
      return "Other";
  }
}


function formatPercent(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  const percentage =
    value >= 0 &&
    value <= 1
      ? value * 100
      : value;

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 1,
    },
  ).format(percentage)}%`;
}


function formatTimestamp(
  value?: string,
): string {
  if (!value) {
    return "--";
  }

  const date =
    new Date(value);

  if (
    Number.isNaN(
      date.getTime(),
    )
  ) {
    return value;
  }

  return new Intl.DateTimeFormat(
    undefined,
    {
      year: "2-digit",
      month: "2-digit",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


/* =========================================================
   Skeleton
   ========================================================= */

function PredictionSkeleton() {
  return (
    <div
      className="prediction-explorer__item prediction-explorer__item--loading"
      aria-hidden="true"
    >
      <div className="prediction-explorer__skeleton-icon" />

      <div className="prediction-explorer__skeleton-content">
        <div className="prediction-explorer__skeleton prediction-explorer__skeleton--title" />

        <div className="prediction-explorer__skeleton prediction-explorer__skeleton--description" />

        <div className="prediction-explorer__skeleton prediction-explorer__skeleton--metadata" />
      </div>

      <div className="prediction-explorer__skeleton prediction-explorer__skeleton--value" />
    </div>
  );
}


/* =========================================================
   PredictionExplorer
   ========================================================= */

export function PredictionExplorer({
  predictions = [],
  loading = false,
  onPredictionSelect,
  className,
}: PredictionExplorerProps) {
  const [query, setQuery] =
    useState("");

  const [
    severityFilter,
    setSeverityFilter,
  ] = useState("all");

  const [
    stateFilter,
    setStateFilter,
  ] = useState("active");

  const [
    typeFilter,
    setTypeFilter,
  ] = useState("all");

  const [
    horizonFilter,
    setHorizonFilter,
  ] = useState("all");


  const filteredPredictions =
    useMemo(() => {
      const search =
        query
          .trim()
          .toLowerCase();


      return predictions.filter(
        (prediction) => {
          const severity =
            prediction.severity ??
            "unknown";

          const state =
            prediction.state ??
            "unknown";

          const type =
            prediction.type ??
            "other";


          const matchesSeverity =
            severityFilter === "all" ||
            severity ===
              severityFilter;


          const matchesState =
            stateFilter === "all" ||
            state === stateFilter;


          const matchesType =
            typeFilter === "all" ||
            type === typeFilter;


          const matchesHorizon =
            horizonFilter === "all" ||
            prediction.horizon ===
              horizonFilter;


          const matchesSearch =
            search.length === 0 ||
            prediction.id
              .toLowerCase()
              .includes(search) ||
            prediction.title
              .toLowerCase()
              .includes(search) ||
            prediction.description
              ?.toLowerCase()
              .includes(search) ||
            prediction.resourceName
              ?.toLowerCase()
              .includes(search) ||
            prediction.resourceId
              ?.toLowerCase()
              .includes(search) ||
            prediction.model
              ?.toLowerCase()
              .includes(search) ||
            prediction.source
              ?.toLowerCase()
              .includes(search);


          return (
            matchesSeverity &&
            matchesState &&
            matchesType &&
            matchesHorizon &&
            matchesSearch
          );
        },
      );
    }, [
      predictions,
      query,
      severityFilter,
      stateFilter,
      typeFilter,
      horizonFilter,
    ]);


  const classes = [
    "prediction-explorer",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Controls
          --------------------------------------------------- */}

      <div className="prediction-explorer__controls">
        <div className="prediction-explorer__search">
          <Search
            value={query}
            onValueChange={
              setQuery
            }
            placeholder="Search predictions by resource, model, source, or outcome..."
            fullWidth
            clearable
          />
        </div>

        <Select
          aria-label="Prediction severity"
          value={severityFilter}
          onChange={(event) =>
            setSeverityFilter(
              event.target.value,
            )
          }
          options={SEVERITY_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Prediction state"
          value={stateFilter}
          onChange={(event) =>
            setStateFilter(
              event.target.value,
            )
          }
          options={STATE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Prediction type"
          value={typeFilter}
          onChange={(event) =>
            setTypeFilter(
              event.target.value,
            )
          }
          options={TYPE_OPTIONS}
          selectSize="sm"
        />

        <Select
          aria-label="Prediction horizon"
          value={horizonFilter}
          onChange={(event) =>
            setHorizonFilter(
              event.target.value,
            )
          }
          options={HORIZON_OPTIONS}
          selectSize="sm"
        />

        <div className="prediction-explorer__context">
          <Clock3
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            {predictions.length === 0
              ? "--"
              : filteredPredictions.length}
          </span>
        </div>
      </div>


      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <div className="prediction-explorer__header">
        <span>
          Prediction
        </span>

        <span>
          Resource
        </span>

        <span>
          Type
        </span>

        <span>
          Severity
        </span>

        <span>
          State
        </span>

        <span>
          Probability
        </span>

        <span>
          Confidence
        </span>

        <span>
          Horizon
        </span>

        <span>
          Predicted For
        </span>

        <span />
      </div>


      {/* ---------------------------------------------------
          Predictions
          --------------------------------------------------- */}

      <div className="prediction-explorer__list">
        {loading ? (
          Array.from({
            length: 7,
          }).map((_, index) => (
            <PredictionSkeleton
              key={index}
            />
          ))
        ) : filteredPredictions.length ===
          0 ? (
          <EmptyState
            title={
              predictions.length === 0
                ? "No prediction data"
                : "No matching predictions"
            }
            description={
              predictions.length === 0
                ? "Model-generated operational predictions will appear here when intelligence data is connected."
                : "No predictions match the current search and filter selection."
            }
            icon={
              <Sparkles
                size={26}
                strokeWidth={1.8}
              />
            }
            size="lg"
          />
        ) : (
          filteredPredictions.map(
            (prediction) => {
              const severity =
                prediction.severity ??
                "unknown";

              const state =
                prediction.state ??
                "unknown";


              return (
                <button
                  key={prediction.id}
                  type="button"
                  className="prediction-explorer__item"
                  onClick={() =>
                    onPredictionSelect?.(
                      prediction,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Prediction
                      ---------------------------------------- */}

                  <div className="prediction-explorer__prediction">
                    <div
                      className={[
                        "prediction-explorer__icon",
                        `prediction-explorer__icon--${severity}`,
                      ].join(" ")}
                      aria-hidden="true"
                    >
                      <Sparkles
                        size={17}
                        strokeWidth={1.8}
                      />
                    </div>

                    <div className="prediction-explorer__prediction-copy">
                      <span className="prediction-explorer__title">
                        {prediction.title}
                      </span>

                      <span className="prediction-explorer__description">
                        {prediction.description ??
                          prediction.id}
                      </span>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <div className="prediction-explorer__resource">
                    <Server
                      size={12}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <span>
                        {prediction.resourceName ??
                          prediction.resourceId ??
                          "--"}
                      </span>

                      <small>
                        {prediction.resourceType ??
                          "Resource"}
                      </small>
                    </div>
                  </div>


                  {/* ----------------------------------------
                      Type
                      ---------------------------------------- */}

                  <span className="prediction-explorer__type">
                    {predictionTypeLabel(
                      prediction.type,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Severity
                      ---------------------------------------- */}

                  <StatusBadge
                    status={
                      prediction.operationalStatus ??
                      severityStatus(
                        severity,
                      )
                    }
                    label={
                      severityLabel(
                        severity,
                      )
                    }
                    size="sm"
                    showDot
                  />


                  {/* ----------------------------------------
                      State
                      ---------------------------------------- */}

                  <span
                    className={[
                      "prediction-explorer__state",
                      `prediction-explorer__state--${state}`,
                    ].join(" ")}
                  >
                    {stateLabel(state)}
                  </span>


                  {/* ----------------------------------------
                      Probability
                      ---------------------------------------- */}

                  <span className="prediction-explorer__probability">
                    {formatPercent(
                      prediction.probability,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Confidence
                      ---------------------------------------- */}

                  <span className="prediction-explorer__confidence">
                    {formatPercent(
                      prediction.confidence,
                    )}
                  </span>


                  {/* ----------------------------------------
                      Horizon
                      ---------------------------------------- */}

                  <span className="prediction-explorer__horizon">
                    <Timer
                      size={11}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    {prediction.horizon ??
                      "--"}
                  </span>


                  {/* ----------------------------------------
                      Predicted For
                      ---------------------------------------- */}

                  <span className="prediction-explorer__timestamp">
                    {formatTimestamp(
                      prediction.predictedFor,
                    )}
                  </span>


                  <ChevronRight
                    className="prediction-explorer__chevron"
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </button>
              );
            },
          )
        )}
      </div>
    </div>
  );
}


export default PredictionExplorer;
