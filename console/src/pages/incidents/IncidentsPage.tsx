import {
  Activity,
  CheckCircle2,
  Clock3,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  Siren,
  TriangleAlert,
  Users,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";
import { useQuery } from "@tanstack/react-query";
import { useNavigate } from "react-router-dom";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import DetailDrawer from "@/components/layout/DetailDrawer";
import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import ErrorState from "@/components/feedback/ErrorState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import IncidentNavigation from "@/features/incidents/components/IncidentNavigation";

import IncidentExplorer from "@/features/incidents/explorer/components/IncidentExplorer";

import type {
  IncidentSeverity,
  IncidentState,
  IncidentSummary,
} from "@/features/incidents/explorer/components/IncidentExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import {
  getIncidents,
  getModels,
} from "@/services/api/endpoints";
import {
  incidentRoute,
} from "@/app/routes";
import type {
  Incident,
} from "@/types/api";

import "./IncidentsPage.css";
import IncidentCharts from "./IncidentCharts";


/* =========================================================
   OSHA Console
   Incidents Workspace
   ========================================================= */


/* =========================================================
   Helpers
   ========================================================= */

const ACTIVE_STATES:
  IncidentState[] = [
    "open",
    "acknowledged",
    "investigating",
    "mitigated",
    "mitigating",
    "monitoring",
  ];

function mapSeverity(value: string): IncidentSeverity {
  switch (value.toLowerCase()) {
    case "critical":
      return "critical";
    case "high":
      return "high";
    case "medium":
      return "medium";
    case "low":
      return "low";
    case "info":
      return "info";
    default:
      return "unknown";
  }
}

function mapState(value: string): IncidentState {
  switch (value.toLowerCase()) {
    case "open":
      return "open";
    case "acknowledged":
      return "acknowledged";
    case "investigating":
      return "investigating";
    case "mitigated":
      return "mitigated";
    case "mitigating":
      return "mitigating";
    case "monitoring":
      return "monitoring";
    case "resolved":
      return "resolved";
    case "closed":
      return "closed";
    case "suppressed":
      return "suppressed";
    default:
      return "unknown";
  }
}


function severityStatus(
  severity?: IncidentSeverity,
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

    default:
      return "unknown";
  }
}


function severityLabel(
  severity?: IncidentSeverity,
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
  state?: IncidentState,
): string {
  switch (state) {
    case "open":
      return "Open";

    case "acknowledged":
      return "Acknowledged";

    case "investigating":
      return "Investigating";

    case "mitigated":
      return "Mitigated";

    case "mitigating":
      return "Mitigating";

    case "monitoring":
      return "Monitoring";

    case "resolved":
      return "Resolved";

    case "closed":
      return "Closed";

    case "suppressed":
      return "Suppressed";

    default:
      return "Unknown";
  }
}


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

function formatTimestamp(value?: string): string {
  if (!value) {
    return "Unavailable";
  }
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "Unavailable";
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}

function formatAge(milliseconds: number): string {
  if (!Number.isFinite(milliseconds) || milliseconds < 0) {
    return "Unavailable";
  }
  const totalHours = Math.floor(milliseconds / 3_600_000);
  if (totalHours < 24) {
    return `${totalHours}h`;
  }
  const days = Math.floor(totalHours / 24);
  const hours = totalHours % 24;
  return `${days}d ${hours}h`;
}


/* =========================================================
   IncidentsPage
   ========================================================= */

interface IncidentsPageProps {
  initialState?: "all" | "active" | "resolved";
}

export function IncidentsPage({
  initialState = "all",
}: IncidentsPageProps) {
  const navigate = useNavigate();
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    serviceFilter,
    setServiceFilter,
  ] = useState("all");

  const [
    ownerFilter,
    setOwnerFilter,
  ] = useState("all");

  const [
    selectedIncidentId,
    setSelectedIncidentId,
  ] = useState<string | null>(
    null,
  );

  const incidentsQuery = useQuery({
    queryKey: ["incidents", "list"],
    queryFn: () => getIncidents({ limit: 1000 }),
    refetchInterval: 30_000,
    refetchIntervalInBackground: true,
  });
  const modelsQuery = useQuery({
    queryKey: ["models", "inventory"],
    queryFn: () => getModels({ limit: 1000 }),
    refetchInterval: 30_000,
    refetchIntervalInBackground: true,
    retry: 1,
  });
  const allIncidents: IncidentSummary[] = (
    incidentsQuery.data?.incidents ?? []
  ).map((incident: Incident) => ({
    id: incident.incident_id,
    title: incident.title,
    description: incident.summary ?? undefined,
    severity: mapSeverity(incident.severity),
    state: mapState(incident.status),
    source: typeof incident.attributes?.["source"] === "string" ? incident.attributes["source"] : undefined,
    metadata: {
      unconfirmed: incident.attributes?.["qualification"] === "unconfirmed_detector_candidate",
    },
    environment: incident.environment ?? undefined,
    service: incident.service ?? undefined,
    createdAt: incident.created_at,
    updatedAt: incident.updated_at,
  }));
  const environmentValues = Array.from(
    new Set(
      allIncidents
        .map((incident) => incident.environment)
        .filter((value): value is string => Boolean(value)),
    ),
  ).sort();
  const serviceValues = Array.from(
    new Set(
      allIncidents
        .map((incident) => incident.service)
        .filter((value): value is string => Boolean(value)),
    ),
  ).sort();
  const ownerValues = Array.from(
    new Set(
      allIncidents
        .flatMap((incident) => [
          incident.assignee,
          incident.ownerTeam,
        ])
        .filter((value): value is string => Boolean(value)),
    ),
  ).sort();
  const environmentOptions = [
    { value: "all", label: "All environments" },
    ...environmentValues.map((value) => ({
      value,
      label: value,
    })),
  ];
  const serviceOptions = [
    { value: "all", label: "All services" },
    ...serviceValues.map((value) => ({
      value,
      label: value,
    })),
  ];
  const ownerOptions = ownerValues.length === 0
    ? [{ value: "all", label: "Owner data unavailable" }]
    : [
        { value: "all", label: "All owners" },
        ...ownerValues.map((value) => ({
          value,
          label: value,
        })),
      ];
  const incidents = allIncidents.filter((incident) =>
    (environmentFilter === "all" ||
      incident.environment === environmentFilter) &&
    (serviceFilter === "all" ||
      incident.service === serviceFilter) &&
    (ownerFilter === "all" ||
      incident.assignee === ownerFilter ||
      incident.ownerTeam === ownerFilter),
  );
  const selectedIncident =
      allIncidents.find(
        (incident) => incident.id === selectedIncidentId,
      ) ?? null;
  const hasIncidentData = incidentsQuery.data !== undefined;
  const incidentCount =
    incidentsQuery.data?.pagination.total ??
    allIncidents.length;
  const serviceCount = new Set(
    incidents
      .map((incident) => incident.service)
      .filter((value): value is string => Boolean(value)),
  ).size;
  const environmentCount = new Set(
    incidents
      .map((incident) => incident.environment)
      .filter((value): value is string => Boolean(value)),
  ).size;
  const oldestActiveCreatedAt = incidents
    .filter((incident) =>
      ACTIVE_STATES.includes(incident.state ?? "unknown"),
    )
    .map((incident) => Date.parse(incident.createdAt))
    .filter(Number.isFinite)
    .reduce<number | undefined>(
      (oldest, createdAt) =>
        oldest === undefined
          ? createdAt
          : Math.min(oldest, createdAt),
      undefined,
    );

  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return incidents.reduce(
        (
          result,
          incident,
        ) => {
          result.total += 1;

          const state =
            incident.state ??
            "unknown";

          if (state === "open") {
            result.open += 1;
          }
          if (state === "acknowledged") {
            result.acknowledged += 1;
          }
          if (state === "investigating") {
            result.investigating += 1;
          }
          if (state === "mitigated") {
            result.mitigated += 1;
          }
          if (state === "monitoring") {
            result.monitoring += 1;
          }


          if (
            ACTIVE_STATES.includes(
              state,
            )
          ) {
            result.active += 1;
          }


          if (
            incident.severity ===
            "critical"
          ) {
            result.critical += 1;
          }


          if (
            state ===
              "investigating" ||
            state ===
              "mitigated" ||
            state ===
              "mitigating"
          ) {
            result.inProgress += 1;
          }


          if (
            state ===
              "resolved" ||
            state ===
              "closed"
          ) {
            result.resolved += 1;
          }


          return result;
        },
        {
          total: 0,
          active: 0,
          critical: 0,
          inProgress: 0,
          resolved: 0,
          open: 0,
          acknowledged: 0,
          investigating: 0,
          mitigated: 0,
          monitoring: 0,
        },
      );
    }, [incidents]);


  return (
    <ContentArea
      size="wide"
      className="incidents-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Operations"
        title="Incidents"
        description="Investigate active operational incidents, affected infrastructure, evidence, ownership, mitigation, and resolution state."
        status={
          <div className="incidents-page__header-status">
            <StatusBadge
              status={incidentsQuery.isError ? "failed" : "unknown"}
              label={
                incidentsQuery.isError
                  ? "Incident data unavailable"
                  : incidentsQuery.isPending
                    ? "Loading incidents"
                    : `${incidentCount} incidents`
              }
              size="sm"
            />

            <span>
              Updated {formatTimestamp(
                incidentsQuery.data?.metadata.generated_at,
              )}
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            loading={incidentsQuery.isFetching || modelsQuery.isFetching}
            onClick={() => {
              void incidentsQuery.refetch();
              void modelsQuery.refetch();
            }}
            leftIcon={
              <RefreshCw
                size={15}
                strokeWidth={1.8}
              />
            }
          >
            Refresh
          </Button>
        }
      />


      {/* ===================================================
          Navigation
          =================================================== */}

      <IncidentNavigation />

      {/* ===================================================
          Scope
          =================================================== */}

      <div className="incidents-page__scope">
        <Select
          label="Environment"
          value={
            environmentFilter
          }
          onChange={(event) =>
            setEnvironmentFilter(
              event.target.value,
            )
          }
          options={environmentOptions}
          selectSize="sm"
        />

        <Select
          label="Service"
          value={serviceFilter}
          onChange={(event) =>
            setServiceFilter(
              event.target.value,
            )
          }
          options={serviceOptions}
          selectSize="sm"
        />

        <Select
          label="Owner"
          value={ownerFilter}
          onChange={(event) =>
            setOwnerFilter(
              event.target.value,
            )
          }
          options={ownerOptions}
          disabled={ownerValues.length === 0}
          selectSize="sm"
        />

        <div className="incidents-page__scope-count">
          <ShieldAlert
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Incidents
          </span>

          <strong>
            {!hasIncidentData
              ? "--"
              : incidents.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Operational Summary
          =================================================== */}

      <ContentSection
        title="Incident Summary"
        description="Current incident workload and operational response state."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Active"
            value={
              !hasIncidentData
                ? "--"
                : summary.active
            }
            label="Open operational incidents"
            icon={
              <Siren
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel={hasIncidentData ? "Live data" : "No data"}
          />

          <StatusCard
            title="Critical"
            value={
              !hasIncidentData
                ? "--"
                : summary.critical
            }
            label="Critical-severity incidents"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel={hasIncidentData ? "Live data" : "No data"}
          />

          <StatusCard
            title="In Progress"
            value={
              !hasIncidentData
                ? "--"
                : summary.inProgress
            }
            label="Investigating or mitigating"
            icon={
              <Search
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel={hasIncidentData ? "Live data" : "No data"}
          />

          <StatusCard
            title="Resolved"
            value={
              !hasIncidentData
                ? "--"
                : summary.resolved
            }
            label="Resolved or closed incidents"
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel={hasIncidentData ? "Live data" : "No data"}
          />
        </ContentGrid>
      </ContentSection>


      <IncidentCharts
        incidents={hasIncidentData ? incidents : undefined}
        models={modelsQuery.data?.models}
        observedAt={incidentsQuery.dataUpdatedAt}
        incidentError={incidentsQuery.isError}
        modelError={modelsQuery.isError}
        truncated={Boolean(
          incidentsQuery.data?.pagination.has_more ||
          modelsQuery.data?.pagination.has_more,
        )}
      />

      {/* ===================================================
          Incident Explorer
          =================================================== */}

      <ContentSection
        title="Incident Queue"
        description="Search, filter, and inspect operational incidents requiring review."
      >
        {incidentsQuery.data?.pagination.has_more && (
          <p>Only the returned incident subset is shown. Refine the scope before interpreting totals.</p>
        )}
        {incidentsQuery.isError && !incidentsQuery.data ? (
          <ErrorState
            title="Incident queue unavailable"
            error={incidentsQuery.error}
            onRetry={() => void incidentsQuery.refetch()}
          />
        ) : (
          <IncidentExplorer
            key={initialState}
            incidents={incidents}
            loading={incidentsQuery.isPending}
            initialState={initialState}
            onIncidentSelect={(incident) =>
              setSelectedIncidentId(incident.id)
            }
          />
        )}
      </ContentSection>


      {/* ===================================================
          Queue / Coverage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Response Queue"
              description="Incident workload by operational response state."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="incidents-page__queue">
                <div>
                  <span>
                    Open
                  </span>

                  <strong>
                    {hasIncidentData ? summary.open : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Acknowledged
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Investigating
                  </span>

                  <strong>
                    {hasIncidentData ? summary.investigating : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Mitigated
                  </span>

                  <strong>
                    {hasIncidentData ? summary.mitigated : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Monitoring
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Unassigned
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Incident Coverage"
              description="Operational scope represented by current incidents."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="incidents-page__coverage">
                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Services
                  </span>

                  <strong>
                    {hasIncidentData ? serviceCount : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Environments
                  </span>

                  <strong>
                    {hasIncidentData ? environmentCount : "--"}
                  </strong>
                </div>

                <div>
                  <span>
                    Owners
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Response Metrics
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-5">
            <CardHeader
              title="Response Metrics"
              description="Incident acknowledgement, mitigation, and resolution performance."
              icon={
                <Clock3
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="incidents-page__response-metrics">
                <div>
                  <span>
                    Mean Time to Acknowledge
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Mean Time to Mitigate
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Mean Time to Resolve
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Oldest Active Incident
                  </span>

                  <strong>
                    {hasIncidentData
                      ? oldestActiveCreatedAt === undefined
                        ? "None"
                        : formatAge(Date.now() - oldestActiveCreatedAt)
                      : "--"}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Recent Incident Activity"
              description="Acknowledgements, assignments, state changes, mitigation, and resolution events."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="No incident activity"
                description="The current API exposes incident state and timestamps, but not incident activity history."
                icon={
                  <Activity
                    size={24}
                    strokeWidth={1.8}
                  />
                }
                compact
              />
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Incident Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedIncident !== null
        }
        title={
          selectedIncident?.title ??
          "Incident"
        }
        description={
          selectedIncident?.description
        }
        eyebrow={
          selectedIncident?.id ??
          "Incident"
        }
        status={
          selectedIncident ? (
            <StatusBadge
              status={
                selectedIncident.operationalStatus ??
                severityStatus(
                  selectedIncident.severity,
                )
              }
              label={
                severityLabel(
                  selectedIncident.severity,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        footer={
          selectedIncident ? (
            <Button
              variant="primary"
              onClick={() =>
                navigate(
                  incidentRoute(selectedIncident.id),
                )
              }
            >
              Open incident workspace
            </Button>
          ) : undefined
        }
        onClose={() =>
          setSelectedIncidentId(null)
        }
      >
        {selectedIncident && (
          <div className="incidents-page__detail">

            {/* ---------------------------------------------
                Core State
                --------------------------------------------- */}

            <div className="incidents-page__detail-summary">
              <div>
                <span>
                  State
                </span>

                <strong>
                  {stateLabel(
                    selectedIncident.state,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Duration
                </span>

                <strong>
                  {selectedIncident.duration ??
                    "--"}
                </strong>
              </div>

              <div>
                <span>
                  Owner
                </span>

                <strong>
                  {selectedIncident.assignee ??
                    selectedIncident.ownerTeam ??
                    "Unassigned"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Incident
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Incident
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedIncident.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIncident.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Environment
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIncident.environment ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Service
                </span>

                <span className="detail-drawer__field-value">
                  {selectedIncident.service ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Created
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedIncident.createdAt}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedIncident.updatedAt ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Primary Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Primary Resource
              </h3>

              <div className="incidents-page__resource">
                <div className="incidents-page__resource-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedIncident.primaryResourceName ??
                      selectedIncident.primaryResourceId ??
                      "Unknown resource"}
                  </strong>

                  <span>
                    {selectedIncident.primaryResourceType ??
                      "Resource"}
                  </span>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Impact
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Impact
              </h3>

              <div className="incidents-page__impact">
                <div>
                  <Server
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Resources
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.affectedResources,
                    )}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Services
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.affectedServices,
                    )}
                  </strong>
                </div>

                <div>
                  <Users
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Users
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.affectedUsers,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Evidence
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              <div className="incidents-page__evidence">
                <div>
                  <span>
                    Anomalies
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.anomalyCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Events
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.eventCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Correlations
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.correlationCount,
                    )}
                  </strong>
                </div>

                <div>
                  <span>
                    Recommendations
                  </span>

                  <strong>
                    {displayNumber(
                      selectedIncident.recommendationCount,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Root Cause
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Root Cause
              </h3>

              <div className="incidents-page__root-cause">
                <Search
                  size={17}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <span>
                    Root-cause confidence
                  </span>

                  <strong>
                    {selectedIncident.rootCauseConfidence !==
                      undefined &&
                    selectedIncident.rootCauseConfidence !==
                      null
                      ? `${new Intl.NumberFormat(
                          undefined,
                          {
                            maximumFractionDigits: 1,
                          },
                        ).format(
                          selectedIncident.rootCauseConfidence <=
                            1
                            ? selectedIncident.rootCauseConfidence *
                                100
                            : selectedIncident.rootCauseConfidence,
                        )}%`
                      : "--"}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedIncident.metadata &&
              Object.keys(
                selectedIncident.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedIncident.metadata,
                ).map(
                  ([
                    key,
                    value,
                  ]) => (
                    <div
                      key={key}
                      className="detail-drawer__field"
                    >
                      <span className="detail-drawer__field-label">
                        {key}
                      </span>

                      <span className="detail-drawer__field-value monospace">
                        {value === null
                          ? "null"
                          : String(
                              value,
                            )}
                      </span>
                    </div>
                  ),
                )}
              </div>
            )}

          </div>
        )}
      </DetailDrawer>

    </ContentArea>
  );
}


export default IncidentsPage;
