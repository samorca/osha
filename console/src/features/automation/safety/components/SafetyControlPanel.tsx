import {
  AlertOctagon,
  Clock3,
  Gauge,
  KeyRound,
  LockKeyhole,
  PauseCircle,
  RotateCcw,
  Server,
  ShieldCheck,
  TriangleAlert,
  Users,
} from "lucide-react";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./SafetyControlPanel.css";


/* =========================================================
   OSHA Console
   Automation Safety Control Panel
   ========================================================= */

export type SafetyControlState =
  | "enforced"
  | "monitoring"
  | "warning"
  | "violated"
  | "disabled"
  | "unknown";


export type EmergencyStopState =
  | "ready"
  | "engaged"
  | "unavailable"
  | "unknown";


export interface AutomationSafetyControl {
  id: string;

  name: string;

  description?: string;

  state?: SafetyControlState;

  status?: OperationalStatus;

  category?:
    | "authorization"
    | "scope"
    | "concurrency"
    | "cooldown"
    | "timeout"
    | "rollback"
    | "verification"
    | "audit"
    | "other";

  currentValue?: string | number | null;

  configuredLimit?: string | number | null;

  unit?: string;

  policyCount?: number | null;

  lastEvaluatedAt?: string;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface AutomationSafetySummary {
  emergencyStop?: EmergencyStopState;

  status?: OperationalStatus;

  controls?: AutomationSafetyControl[];

  activePolicies?: number | null;

  protectedResources?: number | null;

  pendingViolations?: number | null;

  blockedRuns?: number | null;

  approvalRequiredPolicies?: number | null;

  rollbackRequiredPolicies?: number | null;

  verificationRequiredPolicies?: number | null;

  maxAffectedResources?: number | null;

  maxConcurrentRuns?: number | null;

  defaultTimeout?: string;

  defaultCooldown?: string;

  lastEvaluationAt?: string;
}


export interface SafetyControlPanelProps {
  safety?: AutomationSafetySummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onControlSelect?: (
    control: AutomationSafetyControl,
  ) => void;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function displayValue(
  value?: string | number | null,
  unit?: string,
): string {
  if (
    value === undefined ||
    value === null ||
    value === ""
  ) {
    return "--";
  }

  const formatted =
    typeof value === "number"
      ? new Intl.NumberFormat(
          undefined,
        ).format(value)
      : value;

  return unit
    ? `${formatted} ${unit}`
    : String(formatted);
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
      year: "numeric",
      month: "short",
      day: "2-digit",
      hour: "2-digit",
      minute: "2-digit",
    },
  ).format(date);
}


function controlStatus(
  state?: SafetyControlState,
): OperationalStatus {
  switch (state) {
    case "enforced":
      return "healthy";

    case "monitoring":
      return "info";

    case "warning":
      return "warning";

    case "violated":
      return "critical";

    default:
      return "unknown";
  }
}


function stateLabel(
  state?: SafetyControlState,
): string {
  switch (state) {
    case "enforced":
      return "Enforced";

    case "monitoring":
      return "Monitoring";

    case "warning":
      return "Warning";

    case "violated":
      return "Violated";

    case "disabled":
      return "Disabled";

    default:
      return "Unknown";
  }
}


function emergencyStopLabel(
  state?: EmergencyStopState,
): string {
  switch (state) {
    case "ready":
      return "Ready";

    case "engaged":
      return "Engaged";

    case "unavailable":
      return "Unavailable";

    default:
      return "Unknown";
  }
}


function emergencyStopStatus(
  state?: EmergencyStopState,
): OperationalStatus {
  switch (state) {
    case "ready":
      return "healthy";

    case "engaged":
      return "critical";

    case "unavailable":
    case "unknown":
    default:
      return "unknown";
  }
}


function controlIcon(
  category?: AutomationSafetyControl["category"],
) {
  switch (category) {
    case "authorization":
      return KeyRound;

    case "scope":
      return Gauge;

    case "concurrency":
      return Users;

    case "cooldown":
    case "timeout":
      return Clock3;

    case "rollback":
      return RotateCcw;

    case "verification":
      return ShieldCheck;

    case "audit":
      return LockKeyhole;

    default:
      return TriangleAlert;
  }
}


/* =========================================================
   Loading
   ========================================================= */

function ControlSkeleton() {
  return (
    <div
      className="safety-control-panel__control safety-control-panel__control--loading"
      aria-hidden="true"
    >
      <div className="safety-control-panel__skeleton-icon" />

      <div className="safety-control-panel__skeleton-copy">
        <div className="safety-control-panel__skeleton safety-control-panel__skeleton--title" />

        <div className="safety-control-panel__skeleton safety-control-panel__skeleton--description" />

        <div className="safety-control-panel__skeleton safety-control-panel__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   SafetyControlPanel
   ========================================================= */

export function SafetyControlPanel({
  safety,
  loading = false,
  title = "Safety Controls",
  description = "Automation authorization, blast-radius limits, concurrency protection, rollback, verification, and emergency-stop readiness.",
  onControlSelect,
  className,
}: SafetyControlPanelProps) {
  const controls =
    safety?.controls ??
    [];

  const classes = [
    "safety-control-panel",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <Card className={classes.join(" ")}>
      <CardHeader
        title={title}
        description={description}
        icon={
          <ShieldCheck
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                safety?.status ??
                "unknown"
              }
              label={
                safety
                  ? "Safety posture"
                  : "No data"
              }
              size="sm"
            />
          ) : undefined
        }
      />

      <CardContent>

        {/* =================================================
            Emergency Stop
            ================================================= */}

        <div
          className={[
            "safety-control-panel__emergency",
            `safety-control-panel__emergency--${safety?.emergencyStop ?? "unknown"}`,
          ].join(" ")}
        >
          <div className="safety-control-panel__emergency-icon">
            {safety?.emergencyStop ===
            "engaged" ? (
              <AlertOctagon
                size={23}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            ) : (
              <PauseCircle
                size={23}
                strokeWidth={1.8}
                aria-hidden="true"
              />
            )}
          </div>

          <div className="safety-control-panel__emergency-copy">
            <span>
              Emergency Stop
            </span>

            <strong>
              {emergencyStopLabel(
                safety?.emergencyStop,
              )}
            </strong>

          </div>

          <StatusBadge
            status={
              emergencyStopStatus(
                safety?.emergencyStop,
              )
            }
            label={
              emergencyStopLabel(
                safety?.emergencyStop,
              )
            }
            size="sm"
          />
        </div>


        {/* =================================================
            Safety Metrics
            ================================================= */}

        <div className="safety-control-panel__metrics">
          <div>
            <ShieldCheck
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Active Policies
            </span>

            <strong>
              {displayValue(
                safety?.activePolicies,
              )}
            </strong>
          </div>

          <div>
            <Server
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Protected Resources
            </span>

            <strong>
              {displayValue(
                safety?.protectedResources,
              )}
            </strong>
          </div>

          <div>
            <TriangleAlert
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Pending Violations
            </span>

            <strong>
              {displayValue(
                safety?.pendingViolations,
              )}
            </strong>
          </div>

          <div>
            <LockKeyhole
              size={16}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Blocked Runs
            </span>

            <strong>
              {displayValue(
                safety?.blockedRuns,
              )}
            </strong>
          </div>
        </div>


        {/* =================================================
            Safety Defaults
            ================================================= */}

        <div className="safety-control-panel__defaults">
          <div>
            <span>
              Maximum Scope
            </span>

            <strong>
              {displayValue(
                safety?.maxAffectedResources,
                "resources",
              )}
            </strong>
          </div>

          <div>
            <span>
              Concurrent Runs
            </span>

            <strong>
              {displayValue(
                safety?.maxConcurrentRuns,
              )}
            </strong>
          </div>

          <div>
            <span>
              Default Timeout
            </span>

            <strong>
              {safety?.defaultTimeout ??
                "--"}
            </strong>
          </div>

          <div>
            <span>
              Default Cooldown
            </span>

            <strong>
              {safety?.defaultCooldown ??
                "--"}
            </strong>
          </div>

          <div>
            <span>
              Last Evaluation
            </span>

            <strong>
              {formatTimestamp(
                safety?.lastEvaluationAt,
              )}
            </strong>
          </div>
        </div>


        {/* =================================================
            Policy Requirements
            ================================================= */}

        <div className="safety-control-panel__requirements">
          <div>
            <KeyRound
              size={15}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Approval Required
            </span>

            <strong>
              {displayValue(
                safety?.approvalRequiredPolicies,
              )}
            </strong>
          </div>

          <div>
            <RotateCcw
              size={15}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Rollback Required
            </span>

            <strong>
              {displayValue(
                safety?.rollbackRequiredPolicies,
              )}
            </strong>
          </div>

          <div>
            <ShieldCheck
              size={15}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              Verification Required
            </span>

            <strong>
              {displayValue(
                safety?.verificationRequiredPolicies,
              )}
            </strong>
          </div>
        </div>


        {/* =================================================
            Individual Controls
            ================================================= */}

        <div className="safety-control-panel__section">
          <div className="safety-control-panel__section-heading">
            <div>
              <h4>
                Guardrails
              </h4>

              <span>
                Runtime constraints evaluated before and during automation execution.
              </span>
            </div>

            {!loading && (
              <strong>
                {controls.length === 0
                  ? "--"
                  : controls.length}
              </strong>
            )}
          </div>


          {loading ? (
            <div className="safety-control-panel__controls">
              {Array.from({
                length: 6,
              }).map((_, index) => (
                <ControlSkeleton
                  key={index}
                />
              ))}
            </div>
          ) : controls.length === 0 ? (
            <EmptyState
              title="No safety-control data"
              description="Authorization, execution limits, rollback, verification, timeout, cooldown, concurrency, and audit controls will appear here when safety data is connected."
              icon={
                <ShieldCheck
                  size={25}
                  strokeWidth={1.8}
                />
              }
              compact
            />
          ) : (
            <div className="safety-control-panel__controls">
              {controls.map(
                (control) => {
                  const Icon =
                    controlIcon(
                      control.category,
                    );

                  const state =
                    control.state ??
                    "unknown";


                  return (
                    <button
                      key={control.id}
                      type="button"
                      className={[
                        "safety-control-panel__control",
                        `safety-control-panel__control--${state}`,
                      ].join(" ")}
                      onClick={() =>
                        onControlSelect?.(
                          control,
                        )
                      }
                    >
                      <div className="safety-control-panel__control-icon">
                        <Icon
                          size={16}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      </div>

                      <div className="safety-control-panel__control-copy">
                        <div className="safety-control-panel__control-heading">
                          <strong>
                            {control.name}
                          </strong>

                          <StatusBadge
                            status={
                              control.status ??
                              controlStatus(state)
                            }
                            label={
                              stateLabel(state)
                            }
                            size="sm"
                            showDot
                          />
                        </div>

                        <p>
                          {control.description ??
                            "Automation safety control"}
                        </p>

                        <div className="safety-control-panel__control-meta">
                          <span>
                            Current{" "}
                            <strong>
                              {displayValue(
                                control.currentValue,
                                control.unit,
                              )}
                            </strong>
                          </span>

                          <span>
                            Limit{" "}
                            <strong>
                              {displayValue(
                                control.configuredLimit,
                                control.unit,
                              )}
                            </strong>
                          </span>

                          <span>
                            Policies{" "}
                            <strong>
                              {displayValue(
                                control.policyCount,
                              )}
                            </strong>
                          </span>
                        </div>
                      </div>
                    </button>
                  );
                },
              )}
            </div>
          )}
        </div>


        {/* =================================================
            Notice
            ================================================= */}

        <div className="safety-control-panel__notice">
          <TriangleAlert
            size={17}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <div>
            <strong>
              Safety checks must be enforced server-side
            </strong>

            <span>
              Client-visible controls communicate posture only. Authorization, target validation, blast-radius limits, concurrency locks, cooldowns, rollback readiness, verification, and audit persistence must be revalidated by the execution service.
            </span>
          </div>
        </div>

      </CardContent>
    </Card>
  );
}


export default SafetyControlPanel;
