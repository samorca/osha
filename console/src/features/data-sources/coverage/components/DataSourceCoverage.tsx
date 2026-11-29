import {
  Activity,
  CheckCircle2,
  Cloud,
  Database,
  Eye,
  Gauge,
  Globe2,
  MapPin,
  RadioTower,
  Server,
  ShieldAlert,
  TriangleAlert,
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

import "./DataSourceCoverage.css";


/* =========================================================
   OSHA Console
   Data Source Coverage
   ========================================================= */

export type DataSourceCoverageState =
  | "complete"
  | "partial"
  | "limited"
  | "missing"
  | "unknown";


export type DataSourceCoverageCapability =
  | "discovery"
  | "metrics"
  | "logs"
  | "events"
  | "traces"
  | "topology"
  | "changes"
  | "health";


export interface DataSourceCapabilityCoverage {
  capability: DataSourceCoverageCapability;

  coveredResources?: number | null;

  totalResources?: number | null;

  coverageRate?: number | null;

  state?: DataSourceCoverageState;
}


export interface DataSourceCoverageGroup {
  id: string;

  name: string;

  description?: string;

  type:
    | "provider"
    | "environment"
    | "region"
    | "resource-type"
    | "source";

  coveredResources?: number | null;

  totalResources?: number | null;

  coverageRate?: number | null;

  state?: DataSourceCoverageState;

  status?: OperationalStatus;
}


export interface DataSourceBlindSpot {
  id: string;

  name: string;

  description?: string;

  provider?: string;

  environment?: string;

  region?: string;

  resourceType?: string;

  missingCapabilities?: DataSourceCoverageCapability[];

  affectedResources?: number | null;

  state?: DataSourceCoverageState;

  status?: OperationalStatus;

  recommendation?: string;
}


export interface DataSourceCoverageSummary {
  status?: OperationalStatus;

  state?: DataSourceCoverageState;

  discoveredResources?: number | null;

  expectedResources?: number | null;

  coveredResources?: number | null;

  uncoveredResources?: number | null;

  overallCoverageRate?: number | null;

  providersCovered?: number | null;

  providersExpected?: number | null;

  environmentsCovered?: number | null;

  environmentsExpected?: number | null;

  regionsCovered?: number | null;

  regionsExpected?: number | null;

  capabilities?: DataSourceCapabilityCoverage[];

  groups?: DataSourceCoverageGroup[];

  blindSpots?: DataSourceBlindSpot[];
}


export interface DataSourceCoverageProps {
  coverage?: DataSourceCoverageSummary;

  loading?: boolean;

  title?: string;

  description?: string;

  onGroupSelect?: (
    group: DataSourceCoverageGroup,
  ) => void;

  onBlindSpotSelect?: (
    blindSpot: DataSourceBlindSpot,
  ) => void;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function displayNumber(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
  ).format(value);
}


function normalizeRate(
  value?: number | null,
): number | null {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return null;
  }

  /*
   * Coverage rates use a 0..1 API contract.
   */
  return Math.min(
    1,
    Math.max(0, value),
  );
}


function formatRate(
  value?: number | null,
): string {
  const normalized =
    normalizeRate(value);

  if (normalized === null) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
    {
      style: "percent",
      maximumFractionDigits: 1,
    },
  ).format(normalized);
}


function widthForRate(
  value?: number | null,
): string {
  const normalized =
    normalizeRate(value);

  return normalized === null
    ? "0%"
    : `${normalized * 100}%`;
}


function coverageStateLabel(
  state?: DataSourceCoverageState,
): string {
  switch (state) {
    case "complete":
      return "Complete";

    case "partial":
      return "Partial";

    case "limited":
      return "Limited";

    case "missing":
      return "Missing";

    default:
      return "Unknown";
  }
}


function coverageStatus(
  state?: DataSourceCoverageState,
): OperationalStatus {
  switch (state) {
    case "complete":
      return "healthy";

    case "partial":
      return "info";

    case "limited":
      return "warning";

    case "missing":
      return "critical";

    default:
      return "unknown";
  }
}


function capabilityLabel(
  capability: DataSourceCoverageCapability,
): string {
  switch (capability) {
    case "discovery":
      return "Discovery";

    case "metrics":
      return "Metrics";

    case "logs":
      return "Logs";

    case "events":
      return "Events";

    case "traces":
      return "Traces";

    case "topology":
      return "Topology";

    case "changes":
      return "Changes";

    case "health":
      return "Health";
  }
}


function groupTypeLabel(
  type: DataSourceCoverageGroup["type"],
): string {
  switch (type) {
    case "provider":
      return "Provider";

    case "environment":
      return "Environment";

    case "region":
      return "Region";

    case "resource-type":
      return "Resource Type";

    case "source":
      return "Source";
  }
}


/* =========================================================
   Loading
   ========================================================= */

function CoverageSkeleton() {
  return (
    <div
      className="data-source-coverage__group data-source-coverage__group--loading"
      aria-hidden="true"
    >
      <div className="data-source-coverage__skeleton-icon" />

      <div className="data-source-coverage__skeleton-copy">
        <div className="data-source-coverage__skeleton data-source-coverage__skeleton--title" />

        <div className="data-source-coverage__skeleton data-source-coverage__skeleton--description" />

        <div className="data-source-coverage__skeleton data-source-coverage__skeleton--bar" />
      </div>
    </div>
  );
}


/* =========================================================
   DataSourceCoverage
   ========================================================= */

export function DataSourceCoverage({
  coverage,
  loading = false,
  title = "Data Source Coverage",
  description = "Infrastructure visibility, telemetry capability coverage, and known collection blind spots.",
  onGroupSelect,
  onBlindSpotSelect,
  className,
}: DataSourceCoverageProps) {
  const capabilities =
    coverage?.capabilities ??
    [];

  const groups =
    coverage?.groups ??
    [];

  const blindSpots =
    coverage?.blindSpots ??
    [];


  const classes = [
    "data-source-coverage",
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
          <Eye
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          !loading ? (
            <StatusBadge
              status={
                coverage?.status ??
                coverageStatus(
                  coverage?.state,
                )
              }
              label={
                coverage
                  ? coverageStateLabel(
                      coverage.state,
                    )
                  : "No data"
              }
              size="sm"
              showDot
            />
          ) : undefined
        }
      />

      <CardContent>
        <div
          className="data-source-coverage__content"
          aria-busy={loading}
        >
          {loading && (
            <span
              className="data-source-coverage__sr-only"
              role="status"
            >
              Loading data source coverage.
            </span>
          )}


          {/* =================================================
              Global Coverage
              ================================================= */}

          <div className="data-source-coverage__overview">
            <div className="data-source-coverage__overall">
              <div className="data-source-coverage__overall-heading">
                <div>
                  <span>
                    Overall Coverage
                  </span>

                  <strong>
                    {loading
                      ? "--"
                      : formatRate(
                          coverage?.overallCoverageRate,
                        )}
                  </strong>
                </div>

                <Eye
                  size={24}
                  strokeWidth={1.7}
                  aria-hidden="true"
                />
              </div>

              <div
                className="data-source-coverage__progress"
                role="progressbar"
                aria-label="Overall data source coverage"
                aria-valuemin={0}
                aria-valuemax={100}
                aria-valuenow={
                  normalizeRate(
                    coverage?.overallCoverageRate,
                  ) !== null
                    ? Math.round(
                        (
                          normalizeRate(
                            coverage?.overallCoverageRate,
                          ) ??
                          0
                        ) * 100,
                      )
                    : undefined
                }
              >
                <div
                  className="data-source-coverage__progress-value"
                  style={{
                    width:
                      widthForRate(
                        coverage?.overallCoverageRate,
                      ),
                  }}
                />
              </div>

              <div className="data-source-coverage__overall-meta">
                <span>
                  Covered{" "}
                  <strong>
                    {displayNumber(
                      coverage?.coveredResources,
                    )}
                  </strong>
                </span>

                <span>
                  Expected{" "}
                  <strong>
                    {displayNumber(
                      coverage?.expectedResources,
                    )}
                  </strong>
                </span>
              </div>
            </div>


            <div className="data-source-coverage__metrics">
              <div>
                <Server
                  size={16}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Discovered
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        coverage?.discoveredResources,
                      )}
                </strong>
              </div>

              <div className="data-source-coverage__metric--healthy">
                <CheckCircle2
                  size={16}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Covered
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        coverage?.coveredResources,
                      )}
                </strong>
              </div>

              <div className="data-source-coverage__metric--warning">
                <TriangleAlert
                  size={16}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <span>
                  Uncovered
                </span>

                <strong>
                  {loading
                    ? "--"
                    : displayNumber(
                        coverage?.uncoveredResources,
                      )}
                </strong>
              </div>
            </div>
          </div>


          {/* =================================================
              Domain Coverage
              ================================================= */}

          <div className="data-source-coverage__domains">
            <div>
              <Cloud
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Providers
              </span>

              <strong>
                {loading
                  ? "--"
                  : `${displayNumber(
                      coverage?.providersCovered,
                    )} / ${displayNumber(
                      coverage?.providersExpected,
                    )}`}
              </strong>
            </div>

            <div>
              <Database
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Environments
              </span>

              <strong>
                {loading
                  ? "--"
                  : `${displayNumber(
                      coverage?.environmentsCovered,
                    )} / ${displayNumber(
                      coverage?.environmentsExpected,
                    )}`}
              </strong>
            </div>

            <div>
              <MapPin
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Regions
              </span>

              <strong>
                {loading
                  ? "--"
                  : `${displayNumber(
                      coverage?.regionsCovered,
                    )} / ${displayNumber(
                      coverage?.regionsExpected,
                    )}`}
              </strong>
            </div>
          </div>


          {/* =================================================
              Capability Coverage
              ================================================= */}

          <div className="data-source-coverage__section">
            <div className="data-source-coverage__section-heading">
              <div>
                <h4>
                  Telemetry Coverage
                </h4>

                <span>
                  Visibility by discovery and telemetry capability.
                </span>
              </div>

              {!loading && (
                <strong>
                  {capabilities.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="data-source-coverage__capabilities">
                {Array.from({
                  length: 6,
                }).map((_, index) => (
                  <div
                    key={index}
                    className="data-source-coverage__capability data-source-coverage__capability--loading"
                    aria-hidden="true"
                  >
                    <div className="data-source-coverage__skeleton data-source-coverage__skeleton--title" />

                    <div className="data-source-coverage__skeleton data-source-coverage__skeleton--bar" />
                  </div>
                ))}
              </div>
            ) : capabilities.length === 0 ? (
              <EmptyState
                title="Coverage capabilities unavailable"
                description="Discovery, metrics, logs, events, traces, topology, change, and health coverage will appear here when visibility data is connected."
                icon={
                  <Gauge
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="data-source-coverage__capabilities">
                {capabilities.map(
                  (capability) => (
                    <div
                      key={capability.capability}
                      className={[
                        "data-source-coverage__capability",
                        `data-source-coverage__capability--${capability.state ?? "unknown"}`,
                      ].join(" ")}
                    >
                      <div className="data-source-coverage__capability-heading">
                        <div>
                          <Activity
                            size={14}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />

                          <strong>
                            {capabilityLabel(
                              capability.capability,
                            )}
                          </strong>
                        </div>

                        <span>
                          {formatRate(
                            capability.coverageRate,
                          )}
                        </span>
                      </div>

                      <div
                        className="data-source-coverage__capability-track"
                        role="progressbar"
                        aria-label={`${capabilityLabel(
                          capability.capability,
                        )} coverage`}
                        aria-valuemin={0}
                        aria-valuemax={100}
                        aria-valuenow={
                          normalizeRate(
                            capability.coverageRate,
                          ) !== null
                            ? Math.round(
                                (
                                  normalizeRate(
                                    capability.coverageRate,
                                  ) ??
                                  0
                                ) *
                                  100,
                              )
                            : undefined
                        }
                      >
                        <div
                          className="data-source-coverage__capability-value"
                          style={{
                            width:
                              widthForRate(
                                capability.coverageRate,
                              ),
                          }}
                        />
                      </div>

                      <div className="data-source-coverage__capability-meta">
                        <span>
                          Covered{" "}
                          <strong>
                            {displayNumber(
                              capability.coveredResources,
                            )}
                          </strong>
                        </span>

                        <span>
                          Total{" "}
                          <strong>
                            {displayNumber(
                              capability.totalResources,
                            )}
                          </strong>
                        </span>
                      </div>
                    </div>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Groups
              ================================================= */}

          <div className="data-source-coverage__section">
            <div className="data-source-coverage__section-heading">
              <div>
                <h4>
                  Coverage by Scope
                </h4>

                <span>
                  Provider, environment, region, resource-type, and source visibility.
                </span>
              </div>

              {!loading && (
                <strong>
                  {groups.length}
                </strong>
              )}
            </div>


            {loading ? (
              <div className="data-source-coverage__groups">
                {Array.from({
                  length: 4,
                }).map((_, index) => (
                  <CoverageSkeleton
                    key={index}
                  />
                ))}
              </div>
            ) : groups.length === 0 ? (
              <EmptyState
                title="Coverage scopes unavailable"
                description="Provider, environment, region, and resource coverage will appear here when discovery data is connected."
                icon={
                  <Globe2
                    size={25}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            ) : (
              <div className="data-source-coverage__groups">
                {groups.map(
                  (group) => (
                    <button
                      key={group.id}
                      type="button"
                      className={[
                        "data-source-coverage__group",
                        `data-source-coverage__group--${group.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onGroupSelect?.(
                          group,
                        )
                      }
                      aria-label={`${group.name}, ${groupTypeLabel(
                        group.type,
                      )}, ${coverageStateLabel(
                        group.state,
                      )}, ${formatRate(
                        group.coverageRate,
                      )} coverage`}
                    >
                      <div className="data-source-coverage__group-icon">
                        {group.type ===
                        "region" ? (
                          <MapPin
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : group.type ===
                          "provider" ? (
                          <Cloud
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        ) : (
                          <Server
                            size={16}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        )}
                      </div>

                      <div className="data-source-coverage__group-copy">
                        <div className="data-source-coverage__group-heading">
                          <div>
                            <span>
                              {groupTypeLabel(
                                group.type,
                              )}
                            </span>

                            <strong>
                              {group.name}
                            </strong>
                          </div>

                          <StatusBadge
                            status={
                              group.status ??
                              coverageStatus(
                                group.state,
                              )
                            }
                            label={
                              coverageStateLabel(
                                group.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        {group.description && (
                          <p>
                            {group.description}
                          </p>
                        )}

                        <div className="data-source-coverage__group-progress">
                          <div className="data-source-coverage__group-progress-heading">
                            <span>
                              {formatRate(
                                group.coverageRate,
                              )}
                            </span>

                            <small>
                              {displayNumber(
                                group.coveredResources,
                              )}
                              {" / "}
                              {displayNumber(
                                group.totalResources,
                              )}
                            </small>
                          </div>

                          <div className="data-source-coverage__group-track">
                            <div
                              className="data-source-coverage__group-value"
                              style={{
                                width:
                                  widthForRate(
                                    group.coverageRate,
                                  ),
                              }}
                            />
                          </div>
                        </div>
                      </div>
                    </button>
                  ),
                )}
              </div>
            )}
          </div>


          {/* =================================================
              Blind Spots
              ================================================= */}

          <div className="data-source-coverage__section">
            <div className="data-source-coverage__section-heading">
              <div>
                <h4>
                  Visibility Blind Spots
                </h4>

                <span>
                  Discovered or expected infrastructure without required visibility.
                </span>
              </div>

              {!loading && (
                <strong
                  role="status"
                  aria-live="polite"
                  aria-atomic="true"
                >
                  <span className="data-source-coverage__sr-only">
                    Visibility blind spots:{" "}
                  </span>

                  {blindSpots.length}
                </strong>
              )}
            </div>


            {!loading &&
            blindSpots.length === 0 ? (
              coverage ? (
                <div className="data-source-coverage__complete">
                  <CheckCircle2
                    size={20}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <div>
                    <strong>
                      No reported blind spots
                    </strong>

                    <span>
                      No expected visibility gaps are currently reported by discovery and coverage analysis.
                    </span>
                  </div>
                </div>
              ) : (
                <EmptyState
                  title="Blind-spot data unavailable"
                  description="Missing telemetry and infrastructure visibility will appear here when coverage analysis is connected."
                  icon={
                    <ShieldAlert
                      size={25}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )
            ) : !loading ? (
              <div className="data-source-coverage__blind-spots">
                {blindSpots.map(
                  (blindSpot) => (
                    <button
                      key={blindSpot.id}
                      type="button"
                      className={[
                        "data-source-coverage__blind-spot",
                        `data-source-coverage__blind-spot--${blindSpot.state ?? "unknown"}`,
                      ].join(" ")}
                      onClick={() =>
                        onBlindSpotSelect?.(
                          blindSpot,
                        )
                      }
                      aria-label={[
                        blindSpot.name,
                        coverageStateLabel(
                          blindSpot.state,
                        ),
                        blindSpot.affectedResources !==
                          undefined &&
                        blindSpot.affectedResources !==
                          null
                          ? `${blindSpot.affectedResources} affected resources`
                          : null,
                      ]
                        .filter(Boolean)
                        .join(", ")}
                    >
                      <div className="data-source-coverage__blind-spot-icon">
                        <TriangleAlert
                          size={16}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      </div>

                      <div className="data-source-coverage__blind-spot-copy">
                        <div className="data-source-coverage__blind-spot-heading">
                          <strong>
                            {blindSpot.name}
                          </strong>

                          <StatusBadge
                            status={
                              blindSpot.status ??
                              coverageStatus(
                                blindSpot.state,
                              )
                            }
                            label={
                              coverageStateLabel(
                                blindSpot.state,
                              )
                            }
                            size="sm"
                          />
                        </div>

                        <p>
                          {blindSpot.description ??
                            "Infrastructure visibility requires attention."}
                        </p>

                        <div className="data-source-coverage__blind-spot-meta">
                          {blindSpot.provider && (
                            <span>
                              Provider{" "}
                              <strong>
                                {blindSpot.provider}
                              </strong>
                            </span>
                          )}

                          {blindSpot.environment && (
                            <span>
                              Environment{" "}
                              <strong>
                                {blindSpot.environment}
                              </strong>
                            </span>
                          )}

                          {blindSpot.region && (
                            <span>
                              Region{" "}
                              <strong>
                                {blindSpot.region}
                              </strong>
                            </span>
                          )}

                          {blindSpot.resourceType && (
                            <span>
                              Type{" "}
                              <strong>
                                {blindSpot.resourceType}
                              </strong>
                            </span>
                          )}

                          <span>
                            Affected{" "}
                            <strong>
                              {displayNumber(
                                blindSpot.affectedResources,
                              )}
                            </strong>
                          </span>
                        </div>

                        {blindSpot.missingCapabilities &&
                          blindSpot.missingCapabilities.length >
                            0 && (
                          <div className="data-source-coverage__missing">
                            {blindSpot.missingCapabilities.map(
                              (capability) => (
                                <span
                                  key={capability}
                                >
                                  {capabilityLabel(
                                    capability,
                                  )}
                                </span>
                              ),
                            )}
                          </div>
                        )}

                        {blindSpot.recommendation && (
                          <div className="data-source-coverage__recommendation">
                            <strong>
                              Recommendation
                            </strong>

                            <span>
                              {blindSpot.recommendation}
                            </span>
                          </div>
                        )}
                      </div>
                    </button>
                  ),
                )}
              </div>
            ) : null}
          </div>


          {/* =================================================
              Notice
              ================================================= */}

          {coverage && (
            <div className="data-source-coverage__notice">
              <RadioTower
                size={15}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <span>
                Coverage should compare discovered infrastructure against expected inventory. A connected collector does not guarantee complete visibility if IAM permissions, namespaces, regions, exporters, API scopes, or telemetry pipelines exclude resources.
              </span>
            </div>
          )}

        </div>
      </CardContent>
    </Card>
  );
}


export default DataSourceCoverage;
