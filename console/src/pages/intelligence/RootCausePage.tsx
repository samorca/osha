import {
  Activity,
  BrainCircuit,
  CircleCheck,
  Crosshair,
  GitBranch,
  RefreshCw,
  Search,
  ShieldAlert,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";
import { useQuery } from "@tanstack/react-query";

import {
  ContentArea,
  ContentGrid,
  ContentSection,
} from "@/components/layout/ContentArea";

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

import IntelligenceNavigation from "@/features/intelligence/components/IntelligenceNavigation";
import { getIncidents } from "@/services/api/endpoints";

import RootCauseAnalysis from "@/features/intelligence/root-cause/components/RootCauseAnalysis";

import type {
  RootCauseCandidate,
  RootCauseInvestigation,
} from "@/features/intelligence/root-cause/components/RootCauseAnalysis";
import type {
  Incident,
} from "@/types/api";

import "./RootCausePage.css";


/* =========================================================
   OSHA Console
   Root Cause Workspace
   ========================================================= */


/*
 * Root-cause investigations remain empty until OSHA's
 * causal-analysis and investigation services are connected.
 *
 * The UI treats all generated causes as hypotheses until
 * evidence and operator verification confirm them.
 */
const INVESTIGATIONS: RootCauseInvestigation[] = [];

function formatTimestamp(value: string): string {
  const date = new Date(value);
  if (Number.isNaN(date.getTime())) {
    return "--";
  }
  return new Intl.DateTimeFormat(undefined, {
    dateStyle: "medium",
    timeStyle: "short",
  }).format(date);
}


/* =========================================================
   RootCausePage
   ========================================================= */

export function RootCausePage() {
  const [
    incidentFilter,
    setIncidentFilter,
  ] = useState("all");

  const [
    selectedCandidate,
    setSelectedCandidate,
  ] = useState<RootCauseCandidate | null>(
    null,
  );

  const incidentsQuery = useQuery({
    queryKey: ["root-cause", "incidents"],
    queryFn: () => getIncidents({ limit: 1000 }),
    refetchInterval: 30_000,
  });
  const incidents =
    incidentsQuery.data?.incidents ?? [];
  const incidentOptions = [
    {
      value: "all",
      label: "All incidents",
    },
    ...incidents.map((incident: Incident) => ({
      value: incident.incident_id,
      label: `${incident.title} · ${incident.severity}`,
    })),
  ];
  const selectedIncident =
    incidents.find(
      (incident) =>
        incident.incident_id === incidentFilter,
    ) ?? null;


  /* -------------------------------------------------------
     Selected Investigation
     ------------------------------------------------------- */

  const selectedInvestigation =
    useMemo(
      () => INVESTIGATIONS[0],
      [],
    );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return INVESTIGATIONS.reduce(
        (
          result,
          investigation,
        ) => {
          result.total += 1;

          if (
            investigation.state ===
            "analyzing"
          ) {
            result.analyzing += 1;
          }

          if (
            investigation.state ===
            "investigating"
          ) {
            result.investigating += 1;
          }

          if (
            investigation.state ===
            "confirmed"
          ) {
            result.confirmed += 1;
          }

          if (
            investigation.state ===
            "resolved"
          ) {
            result.resolved += 1;
          }

          return result;
        },
        {
          total: 0,
          analyzing: 0,
          investigating: 0,
          confirmed: 0,
          resolved: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="root-cause-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Intelligence"
        title="Root Cause"
        description="Review live incident context and causal hypotheses when the root-cause analysis service is available."
        status={
          <div className="root-cause-page__header-status">
            <StatusBadge
              status={
                incidentsQuery.isError
                  ? "failed"
                  : "unknown"
              }
              label={
                incidentsQuery.isError
                  ? "Incident data unavailable"
                  : "Causal analysis unavailable"
              }
              size="sm"
            />

            <span>
              Incident source
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            loading={incidentsQuery.isFetching}
            onClick={() => void incidentsQuery.refetch()}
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
          Intelligence Navigation
          =================================================== */}

      <IntelligenceNavigation />

      {incidentsQuery.isError && (
        <ErrorState
          title="Could not load incidents"
          error={incidentsQuery.error}
          showTechnicalDetails
          onRetry={() => void incidentsQuery.refetch()}
        />
      )}

      {/* ===================================================
          Investigation Scope
          =================================================== */}

      <div className="root-cause-page__scope">
        <Select
          label="Incident"
          value={incidentFilter}
          onChange={(event) => {
            setIncidentFilter(event.target.value);
            setSelectedCandidate(null);
          }}
          options={incidentOptions}
          selectSize="sm"
        />

        <div className="root-cause-page__scope-count">
          <Crosshair
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Incidents
          </span>

          <strong>
            {incidentsQuery.isPending ||
              incidentsQuery.isError
              ? "--"
              : incidentsQuery.data?.pagination.total ??
                incidents.length}
          </strong>
        </div>
      </div>

      {selectedIncident && (
        <Card className="root-cause-page__incident">
          <CardHeader
            title={selectedIncident.title}
            description={`${selectedIncident.incident_id} · ${selectedIncident.environment ?? "Environment unavailable"}`}
            icon={
              <ShieldAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            action={
              <StatusBadge
                status="unknown"
                label={`${selectedIncident.severity} · ${selectedIncident.status}`}
                size="sm"
              />
            }
          />
          <CardContent>
            <div className="root-cause-page__incident-details">
              <div>
                <span>Signals</span>
                <strong>{selectedIncident.signal_count}</strong>
              </div>
              <div>
                <span>Created</span>
                <strong>
                  {formatTimestamp(selectedIncident.created_at)}
                </strong>
              </div>
              <div>
                <span>Updated</span>
                <strong>
                  {formatTimestamp(selectedIncident.updated_at)}
                </strong>
              </div>
            </div>
          </CardContent>
        </Card>
      )}

      {/* ===================================================
          Investigation Summary
          =================================================== */}

      <ContentSection
        title="Investigation Summary"
        description="Current root-cause analysis and verification workload."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Analyzing"
            value={
              INVESTIGATIONS.length === 0
                ? "--"
                : summary.analyzing
            }
            label="Analysis in progress"
            icon={
              <BrainCircuit
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="Unavailable"
          />

          <StatusCard
            title="Investigating"
            value={
              INVESTIGATIONS.length === 0
                ? "--"
                : summary.investigating
            }
            label="Under operator review"
            icon={
              <Search
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="Unavailable"
          />

          <StatusCard
            title="Confirmed"
            value={
              INVESTIGATIONS.length === 0
                ? "--"
                : summary.confirmed
            }
            label="Confirmed root causes"
            icon={
              <ShieldAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="Unavailable"
          />

          <StatusCard
            title="Resolved"
            value={
              INVESTIGATIONS.length === 0
                ? "--"
                : summary.resolved
            }
            label="Resolved investigations"
            icon={
              <CircleCheck
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="Unavailable"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Root Cause Analysis
          =================================================== */}

      <ContentSection
        title="Causal Analysis"
        description="Review ranked hypotheses and validate the evidence behind each candidate."
      >
        <RootCauseAnalysis
          investigation={
            selectedInvestigation
          }
          selectedCandidateId={
            selectedCandidate?.id
          }
          onCandidateSelect={
            setSelectedCandidate
          }
        />
      </ContentSection>


      {/* ===================================================
          Evidence Coverage + Engine State
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Evidence Coverage"
              description="Operational evidence available to root-cause analysis."
              icon={
                <GitBranch
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="root-cause-page__coverage">
                <div>
                  <span>
                    Resources
                  </span>

                  <strong>Unavailable</strong>
                </div>

                <div>
                  <span>
                    Metrics
                  </span>

                  <strong>Unavailable</strong>
                </div>

                <div>
                  <span>
                    Anomalies
                  </span>

                  <strong>Unavailable</strong>
                </div>

                <div>
                  <span>
                    Events
                  </span>

                  <strong>Unavailable</strong>
                </div>

                <div>
                  <span>
                    Logs
                  </span>

                  <strong>Unavailable</strong>
                </div>

                <div>
                  <span>
                    Traces
                  </span>

                  <strong>Unavailable</strong>
                </div>

                <div>
                  <span>
                    Incidents
                  </span>

                  <strong>
                    {incidentsQuery.isPending ||
                    incidentsQuery.isError
                      ? "--"
                      : incidentsQuery.data?.pagination.total ??
                        incidents.length}
                  </strong>
                </div>

                <div>
                  <span>
                    Topology Paths
                  </span>

                  <strong>Unavailable</strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Analysis Engine"
              description="Root-cause evaluation is not exposed by the current API."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="root-cause-page__engine-state">
                <div>
                  <span>
                    Root-cause Models
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Evaluations
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Last Evaluation
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Engine Status
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Not connected"
                    size="sm"
                  />
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Verification State
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-5">
            <CardHeader
              title="Verification State"
              description="Operator review and causal-hypothesis confirmation."
              icon={
                <CircleCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="root-cause-page__verification">
                <div>
                  <span>
                    Candidates
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Confirmed
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Rejected
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>

                <div>
                  <span>
                    Awaiting Review
                  </span>

                  <strong>
                    Unavailable
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-7">
            <CardHeader
              title="Analysis Guidance"
              description="Operational context for reviewing generated causal hypotheses."
              icon={
                <Crosshair
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="root-cause-page__guidance">
                <ShieldAlert
                  size={19}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />

                <div>
                  <strong>
                    Verify before remediation
                  </strong>

                  <span>
                    Root-cause candidates are ranked hypotheses. Validate them against current telemetry, dependency topology, logs, traces, events, configuration changes, and operator evidence before executing remediation.
                  </span>
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Investigation History
          =================================================== */}

      <ContentSection
        title="Investigation History"
        description="Root-cause analysis and operator-verification history."
      >
        <EmptyState
          title="No root-cause investigation history"
          description="The current API does not expose root-cause investigation or verification history."
          icon={
            <Activity
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>

    </ContentArea>
  );
}


export default RootCausePage;
