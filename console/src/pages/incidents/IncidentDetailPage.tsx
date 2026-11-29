import {
  Activity,
  ArrowLeft,
  BrainCircuit,
  CheckCircle2,
  Clock3,
  FileSearch,
  Network,
  RefreshCw,
  Server,
  ShieldAlert,
  Siren,
  Wrench,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";
import { useQuery } from "@tanstack/react-query";

import {
  Link,
  useParams,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

import DetailDrawer from "@/components/layout/DetailDrawer";
import ErrorState from "@/components/feedback/ErrorState";
import PageHeader from "@/components/layout/PageHeader";

import Button from "@/components/ui/Button";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import StatusBadge from "@/components/ui/StatusBadge";

import {
  Tabs,
  TabsContent,
  TabsList,
  TabsTrigger,
} from "@/components/ui/Tabs";

import IncidentNavigation from "@/features/incidents/components/IncidentNavigation";

import IncidentEvidence from "@/features/incidents/evidence/components/IncidentEvidence";

import IncidentTimeline from "@/features/incidents/timeline/components/IncidentTimeline";

import RootCauseAnalysis from "@/features/intelligence/root-cause/components/RootCauseAnalysis";

import type {
  IncidentEvidenceItem,
} from "@/features/incidents/evidence/components/IncidentEvidence";

import type {
  IncidentTimelineEntry,
} from "@/features/incidents/timeline/components/IncidentTimeline";

import type {
  RootCauseInvestigation,
} from "@/features/intelligence/root-cause/components/RootCauseAnalysis";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import {
  getIncident,
} from "@/services/api/endpoints";
import type {
  Incident,
} from "@/types/api";

import "./IncidentDetailPage.css";


/* =========================================================
   OSHA Console
   Incident Detail Workspace
   ========================================================= */

type IncidentDetailState =
  | "open"
  | "acknowledged"
  | "investigating"
  | "mitigated"
  | "mitigating"
  | "monitoring"
  | "resolved"
  | "closed"
  | "suppressed"
  | "unknown";


type IncidentDetailSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


interface IncidentDetailRecord {
  id: string;

  title: string;

  description?: string;

  severity?: IncidentDetailSeverity;

  state?: IncidentDetailState;

  operationalStatus?: OperationalStatus;

  source?: string;

  environment?: string;

  service?: string;

  ownerTeam?: string;

  assignee?: string;

  createdAt?: string;

  acknowledgedAt?: string;

  updatedAt?: string;

  resolvedAt?: string;

  duration?: string;

  primaryResourceId?: string;

  primaryResourceName?: string;

  primaryResourceType?: string;

  anomalyCount?: number | null;

  correlationCount?: number | null;

  eventCount?: number | null;

  recommendationCount?: number | null;

  signalCount?: number;

  timeline?: IncidentTimelineEntry[];

  evidence?: IncidentEvidenceItem[];

  rootCause?: RootCauseInvestigation;

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


/* =========================================================
   Helpers
   ========================================================= */

function mapSeverity(value: string): IncidentDetailSeverity {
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

function mapState(value: string): IncidentDetailState {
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

function metadataFromAttributes(
  attributes?: Record<string, unknown>,
): IncidentDetailRecord["metadata"] {
  if (!attributes) {
    return undefined;
  }

  const metadata: NonNullable<IncidentDetailRecord["metadata"]> = {};
  for (const [key, value] of Object.entries(attributes)) {
    if (
      value === null ||
      typeof value === "string" ||
      typeof value === "number" ||
      typeof value === "boolean"
    ) {
      metadata[key] = value;
    }
  }

  return Object.keys(metadata).length > 0
    ? metadata
    : undefined;
}

function severityStatus(
  severity?: IncidentDetailSeverity,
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
  severity?: IncidentDetailSeverity,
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
  state?: IncidentDetailState,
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


/* =========================================================
   IncidentDetailPage
   ========================================================= */

export function IncidentDetailPage() {
  const {
    incidentId = "",
  } = useParams<{
    incidentId: string;
  }>();

  const [
    activeTab,
    setActiveTab,
  ] = useState("overview");

  const [
    selectedTimelineEntry,
    setSelectedTimelineEntry,
  ] = useState<IncidentTimelineEntry | null>(
    null,
  );

  const [
    selectedEvidence,
    setSelectedEvidence,
  ] = useState<IncidentEvidenceItem | null>(
    null,
  );

  const incidentQuery = useQuery({
    queryKey: ["incidents", "detail", incidentId],
    queryFn: () => getIncident(incidentId),
    enabled: Boolean(incidentId),
  });

  const incident =
    useMemo(
      (): IncidentDetailRecord | undefined => {
        const apiIncident: Incident | undefined = incidentQuery.data;
        if (!apiIncident) {
          return undefined;
        }

        return {
          id: apiIncident.incident_id,
          title: apiIncident.title,
          description: apiIncident.summary ?? undefined,
          severity: mapSeverity(apiIncident.severity),
          state: mapState(apiIncident.status),
          environment: apiIncident.environment ?? undefined,
          service: apiIncident.service ?? undefined,
          createdAt: apiIncident.created_at,
          updatedAt: apiIncident.updated_at,
          signalCount: apiIncident.signal_count,
          metadata: metadataFromAttributes(apiIncident.attributes),
          timeline: [],
          evidence: [],
        };
      },
      [incidentQuery.data],
    );


  const displayId =
    incident?.id ||
    incidentId ||
    "Incident";


  const selectedContext =
    selectedTimelineEntry ??
    selectedEvidence;


  function clearSelection() {
    setSelectedTimelineEntry(
      null,
    );

    setSelectedEvidence(
      null,
    );
  }


  return (
    <ContentArea
      size="wide"
      className="incident-detail-page"
    >

      {/* ===================================================
          Back Navigation
          =================================================== */}

      <Link
        to={
          ROUTES.incidents.root
        }
        className="incident-detail-page__back"
      >
        <ArrowLeft
          size={14}
          strokeWidth={1.8}
          aria-hidden="true"
        />

        Back to incidents
      </Link>


      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow={displayId}
        title={
          incident?.title ??
          "Incident Detail"
        }
        description={
          incident?.description ??
          "Incident context, impact, timeline, evidence, causal analysis, and remediation state."
        }
        status={
          <div className="incident-detail-page__header-status">
            <StatusBadge
              status={
                incident?.operationalStatus ??
                severityStatus(
                  incident?.severity,
                )
              }
              label={
                incident
                  ? severityLabel(
                      incident.severity,
                    )
                  : incidentQuery.isPending
                    ? "Loading"
                    : incidentQuery.isError
                      ? "Unavailable"
                      : "Not found"
              }
              size="sm"
            />

            <span>
              {incident
                ? stateLabel(
                    incident.state,
                  )
                : incidentQuery.isPending
                  ? "Loading incident"
                  : incidentQuery.isError
                    ? "Load failed"
                    : "Incident not found"}
            </span>
          </div>
        }
        actions={
          <>
            <Button
              variant="secondary"
              size="sm"
              disabled={!incidentId}
              loading={incidentQuery.isFetching}
              onClick={() => void incidentQuery.refetch()}
              leftIcon={
                <RefreshCw
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              Refresh
            </Button>

            <Button
              variant="primary"
              size="sm"
              disabled
              leftIcon={
                <Wrench
                  size={15}
                  strokeWidth={1.8}
                />
              }
            >
              View Remediation
            </Button>
          </>
        }
      />

      {incidentQuery.isError && (
        <ErrorState
          title="Unable to load incident"
          description="The incident detail could not be retrieved from the API."
          error={incidentQuery.error}
          onRetry={() => void incidentQuery.refetch()}
          retrying={incidentQuery.isFetching}
          className="incident-detail-page__load-error"
        />
      )}

      {!incidentQuery.isPending &&
        !incidentQuery.isError &&
        !incident && (
          <ErrorState
            title="Incident not found"
            description="No incident was returned for this URL."
            variant="generic"
            className="incident-detail-page__load-error"
          />
        )}

      {/* ===================================================
          Global Incident Navigation
          =================================================== */}

      <IncidentNavigation compact />


      {/* ===================================================
          Incident Context
          =================================================== */}

      <div className="incident-detail-page__context">
        <div>
          <span>
            State
          </span>

          <strong>
            {incident
              ? stateLabel(
                  incident.state,
                )
              : "--"}
          </strong>
        </div>

        <div>
          <span>
            Duration
          </span>

          <strong>
            {incident?.duration ??
              "--"}
          </strong>
        </div>

        <div>
          <span>
            Service
          </span>

          <strong>
            {incident?.service ??
              "--"}
          </strong>
        </div>

        <div>
          <span>
            Environment
          </span>

          <strong>
            {incident?.environment ??
              "--"}
          </strong>
        </div>

        <div>
          <span>
            Owner
          </span>

          <strong>
            {incident?.assignee ??
              incident?.ownerTeam ??
              "Unassigned"}
          </strong>
        </div>

        <div>
          <span>
            Updated
          </span>

          <strong>
            {formatTimestamp(
              incident?.updatedAt,
            )}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Incident Workspace
          =================================================== */}

      <Tabs
        value={activeTab}
        onValueChange={
          setActiveTab
        }
      >
        <TabsList
          ariaLabel="Incident detail workspace"
        >
          <TabsTrigger
            value="overview"
            icon={
              <Siren
                size={15}
              />
            }
          >
            Overview
          </TabsTrigger>

          <TabsTrigger
            value="timeline"
            icon={
              <Clock3
                size={15}
              />
            }
          >
            Timeline
          </TabsTrigger>

          <TabsTrigger
            value="evidence"
            icon={
              <FileSearch
                size={15}
              />
            }
          >
            Evidence
          </TabsTrigger>

          <TabsTrigger
            value="root-cause"
            icon={
              <BrainCircuit
                size={15}
              />
            }
          >
            Root Cause
          </TabsTrigger>

          <TabsTrigger
            value="remediation"
            icon={
              <Wrench
                size={15}
              />
            }
          >
            Remediation
          </TabsTrigger>
        </TabsList>


        {/* =================================================
            Overview
            ================================================= */}

        <TabsContent value="overview">
          {!incident ? (
            <ContentSection>
              <EmptyState
                title="Incident data unavailable"
                description={`Incident ${displayId} will appear here when the incident-management API is connected.`}
                icon={
                  <ShieldAlert
                    size={28}
                    strokeWidth={1.8}
                  />
                }
                bordered
                size="lg"
              />
            </ContentSection>
          ) : (
            <>
              <ContentSection>
                <ContentGrid columns={12}>
                  <Card className="content-span-7">
                    <CardHeader
                      title="Incident Summary"
                      description="Current incident ownership and operational state."
                      icon={
                        <Siren
                          size={16}
                          strokeWidth={1.8}
                        />
                      }
                    />

                    <CardContent>
                      <div className="incident-detail-page__summary">
                        <div>
                          <span>
                            Created
                          </span>

                          <strong>
                            {formatTimestamp(
                              incident.createdAt,
                            )}
                          </strong>
                        </div>

                        <div>
                          <span>
                            Acknowledged
                          </span>

                          <strong>
                            {formatTimestamp(
                              incident.acknowledgedAt,
                            )}
                          </strong>
                        </div>

                        <div>
                          <span>
                            Resolved
                          </span>

                          <strong>
                            {formatTimestamp(
                              incident.resolvedAt,
                            )}
                          </strong>
                        </div>

                        <div>
                          <span>
                            Source
                          </span>

                          <strong>
                            {incident.source ??
                              "--"}
                          </strong>
                        </div>

                        <div>
                          <span>
                            Team
                          </span>

                          <strong>
                            {incident.ownerTeam ??
                              "--"}
                          </strong>
                        </div>

                        <div>
                          <span>
                            Assignee
                          </span>

                          <strong>
                            {incident.assignee ??
                              "Unassigned"}
                          </strong>
                        </div>
                      </div>
                    </CardContent>
                  </Card>


                  <Card className="content-span-5">
                    <CardHeader
                      title="Primary Resource"
                      description="Primary infrastructure resource associated with the incident."
                      icon={
                        <Server
                          size={16}
                          strokeWidth={1.8}
                        />
                      }
                    />

                    <CardContent>
                      <div className="incident-detail-page__resource">
                        <div className="incident-detail-page__resource-icon">
                          <Server
                            size={20}
                            strokeWidth={1.8}
                            aria-hidden="true"
                          />
                        </div>

                        <div>
                          <strong>
                            {incident.primaryResourceName ??
                              incident.primaryResourceId ??
                              "Unknown resource"}
                          </strong>

                          <span>
                            {incident.primaryResourceType ??
                              "Resource"}
                          </span>

                          <small>
                            {incident.primaryResourceId ??
                              "--"}
                          </small>
                        </div>
                      </div>
                    </CardContent>
                  </Card>
                </ContentGrid>
              </ContentSection>


              <ContentSection>
                <EmptyState
                  title="Incident impact unavailable"
                  description="The incident API does not currently provide affected resources or service impact."
                  icon={
                    <Network
                      size={24}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              </ContentSection>


              <ContentSection
                title="Operational Evidence"
                description="Signals currently associated with this incident."
              >
                <div className="incident-detail-page__evidence-summary">
                  <div>
                    <BrainCircuit
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Signals
                    </span>

                    <strong>
                      {displayNumber(
                        incident.signalCount,
                      )}
                    </strong>
                  </div>

                  <div>
                    <Activity
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Events
                    </span>

                    <strong>
                      {displayNumber(
                        incident.eventCount,
                      )}
                    </strong>
                  </div>

                  <div>
                    <FileSearch
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Correlations
                    </span>

                    <strong>
                      {displayNumber(
                        incident.correlationCount,
                      )}
                    </strong>
                  </div>

                  <div>
                    <Wrench
                      size={16}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <span>
                      Recommendations
                    </span>

                    <strong>
                      {displayNumber(
                        incident.recommendationCount,
                      )}
                    </strong>
                  </div>
                </div>
              </ContentSection>
            </>
          )}
        </TabsContent>


        {/* =================================================
            Timeline
            ================================================= */}

        <TabsContent value="timeline">
          <ContentSection
            title="Incident Timeline"
            description="Timeline and operator history are not currently exposed by the incident API."
          >
            <IncidentTimeline
              incidentId={
                displayId
              }
              loading={
                incidentQuery.isPending ||
                incidentQuery.isFetching
              }
              entries={
                incident?.timeline ??
                []
              }
              onEntrySelect={(
                entry,
              ) => {
                setSelectedTimelineEntry(
                  entry,
                );

                setSelectedEvidence(
                  null,
                );

              }}
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Evidence
            ================================================= */}

        <TabsContent value="evidence">
          <ContentSection
            title="Incident Evidence"
            description="The incident API provides a signal count but does not expose individual evidence items."
          >
            <IncidentEvidence
              incidentId={
                displayId
              }
              loading={
                incidentQuery.isPending ||
                incidentQuery.isFetching
              }
              evidence={
                incident?.evidence ??
                []
              }
              onEvidenceSelect={(
                evidence,
              ) => {
                setSelectedEvidence(
                  evidence,
                );

                setSelectedTimelineEntry(
                  null,
                );

              }}
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Root Cause
            ================================================= */}

        <TabsContent value="root-cause">
          <ContentSection
            title="Root Cause Analysis"
            description="Causal findings and validation steps are not currently exposed by the incident API."
          >
            <RootCauseAnalysis
              investigation={
                incident?.rootCause
              }
            />
          </ContentSection>
        </TabsContent>


        {/* =================================================
            Remediation
            ================================================= */}

        <TabsContent value="remediation">
          <ContentSection
            title="Incident Remediation"
            description="Recommended actions, approvals, execution state, and post-action verification."
          >
            <ContentGrid columns={12}>
              <Card className="content-span-7">
                <CardHeader
                  title="Recommended Actions"
                  description="Recommendations are not currently exposed by the incident API."
                  icon={
                    <Wrench
                      size={16}
                      strokeWidth={1.8}
                    />
                  }
                />

                <CardContent>
                  <EmptyState
                    title="No remediation recommendations"
                    description="Recommended actions will appear here when the remediation engine is connected."
                    icon={
                      <Wrench
                        size={24}
                        strokeWidth={1.8}
                      />
                    }
                    compact
                  />
                </CardContent>
              </Card>


              <Card className="content-span-5">
                <CardHeader
                  title="Execution State"
                  description="Approval, execution, and verification details are not currently exposed by the incident API."
                  icon={
                    <CheckCircle2
                      size={16}
                      strokeWidth={1.8}
                    />
                  }
                />

                <CardContent>
                  <div className="incident-detail-page__remediation-state">
                    <div>
                      <span>
                        Recommendations
                      </span>

                      <strong>
                        {displayNumber(
                          incident?.recommendationCount,
                        )}
                      </strong>
                    </div>

                    <div>
                      <span>
                        Awaiting Approval
                      </span>

                      <strong>
                        --
                      </strong>
                    </div>

                    <div>
                      <span>
                        Executing
                      </span>

                      <strong>
                        --
                      </strong>
                    </div>

                    <div>
                      <span>
                        Verified
                      </span>

                      <strong>
                        --
                      </strong>
                    </div>
                  </div>
                </CardContent>
              </Card>
            </ContentGrid>
          </ContentSection>
        </TabsContent>

      </Tabs>


      {/* ===================================================
          Selected Context Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedContext !== null
        }
        title={
          selectedTimelineEntry?.title ??
          selectedEvidence?.title ??
          "Incident Context"
        }
        description={
          selectedTimelineEntry?.description ??
          selectedEvidence?.description
        }
        eyebrow={
          selectedTimelineEntry
            ? "Timeline Activity"
            : selectedEvidence
              ? "Incident Evidence"
              : "Incident Context"
        }
        status={
          selectedTimelineEntry ? (
            <StatusBadge
              status={
                selectedTimelineEntry.status ??
                "unknown"
              }
              label={
                selectedTimelineEntry.severity ??
                "Unknown"
              }
              size="sm"
            />
          ) : selectedEvidence ? (
            <StatusBadge
              status={
                selectedEvidence.status ??
                "unknown"
              }
              label={
                selectedEvidence.direction ??
                "Neutral"
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={
          clearSelection
        }
      >
        {selectedTimelineEntry && (
          <div className="incident-detail-page__drawer-content">
            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Activity
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedTimelineEntry.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedTimelineEntry.type}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Timestamp
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedTimelineEntry.timestamp}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedTimelineEntry.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Actor
                </span>

                <span className="detail-drawer__field-value">
                  {selectedTimelineEntry.actor ??
                    "--"}
                </span>
              </div>
            </div>
          </div>
        )}


        {selectedEvidence && (
          <div className="incident-detail-page__drawer-content">
            <div className="incident-detail-page__drawer-metrics">
              <div>
                <span>
                  Strength
                </span>

                <strong>
                  {selectedEvidence.strength !==
                    undefined &&
                  selectedEvidence.strength !==
                    null
                    ? `${new Intl.NumberFormat(
                        undefined,
                        {
                          maximumFractionDigits: 1,
                        },
                      ).format(
                        selectedEvidence.strength <=
                          1
                          ? selectedEvidence.strength *
                              100
                          : selectedEvidence.strength,
                      )}%`
                    : "--"}
                </strong>
              </div>

              <div>
                <span>
                  Confidence
                </span>

                <strong>
                  {selectedEvidence.confidence !==
                    undefined &&
                  selectedEvidence.confidence !==
                    null
                    ? `${new Intl.NumberFormat(
                        undefined,
                        {
                          maximumFractionDigits: 1,
                        },
                      ).format(
                        selectedEvidence.confidence <=
                          1
                          ? selectedEvidence.confidence *
                              100
                          : selectedEvidence.confidence,
                      )}%`
                    : "--"}
                </strong>
              </div>
            </div>

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Evidence
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvidence.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvidence.type}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Direction
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvidence.direction ??
                    "neutral"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvidence.resourceName ??
                    selectedEvidence.resourceId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Metric
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvidence.metric ??
                    "--"}
                </span>
              </div>
            </div>
          </div>
        )}


      </DetailDrawer>

    </ContentArea>
  );
}


export default IncidentDetailPage;
