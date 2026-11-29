import {
  Activity,
  BrainCircuit,
  CheckCircle2,
  ChevronRight,
  CircleHelp,
  Clock3,
  Crosshair,
  GitBranch,
  Search,
  Server,
  ShieldAlert,
  TriangleAlert,
  XCircle,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

import Card, {
  CardContent,
  CardHeader,
} from "@/components/ui/Card";

import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./RootCauseAnalysis.css";


/* =========================================================
   OSHA Console
   Root Cause Analysis
   ========================================================= */

export type RootCauseSeverity =
  | "critical"
  | "high"
  | "medium"
  | "low"
  | "info"
  | "unknown";


export type RootCauseState =
  | "analyzing"
  | "candidate"
  | "investigating"
  | "confirmed"
  | "rejected"
  | "resolved"
  | "unknown";


export type RootCauseEvidenceType =
  | "metric"
  | "anomaly"
  | "event"
  | "log"
  | "trace"
  | "topology"
  | "incident"
  | "change"
  | "configuration"
  | "other";


export type RootCauseEvidenceDirection =
  | "supporting"
  | "contradicting"
  | "neutral";


export interface RootCauseEvidence {
  id: string;

  type: RootCauseEvidenceType;

  title: string;

  description?: string;

  direction?: RootCauseEvidenceDirection;

  strength?: number | null;

  timestamp?: string;

  source?: string;

  resourceId?: string;

  resourceName?: string;
}


export interface RootCauseCandidate {
  id: string;

  rank?: number | null;

  title: string;

  description?: string;

  severity?: RootCauseSeverity;

  state?: RootCauseState;

  operationalStatus?: OperationalStatus;

  confidence?: number | null;

  evidenceScore?: number | null;

  causalScore?: number | null;

  resourceId?: string;

  resourceName?: string;

  resourceType?: string;

  source?: string;

  environment?: string;

  firstObservedAt?: string;

  lastObservedAt?: string;

  duration?: string;

  affectedResources?: number | null;

  supportingEvidence?: number | null;

  contradictingEvidence?: number | null;

  correlatedSignals?: number | null;

  evidence?: RootCauseEvidence[];

  recommendedChecks?: string[];

  metadata?: Record<
    string,
    string | number | boolean | null
  >;
}


export interface RootCauseInvestigation {
  id: string;

  title: string;

  description?: string;

  status?: OperationalStatus;

  state?: RootCauseState;

  incidentId?: string;

  incidentTitle?: string;

  startedAt?: string;

  updatedAt?: string;

  model?: string;

  candidates?: RootCauseCandidate[];
}


export interface RootCauseAnalysisProps {
  investigation?: RootCauseInvestigation;

  loading?: boolean;

  selectedCandidateId?: string;

  onCandidateSelect?: (
    candidate: RootCauseCandidate,
  ) => void;

  className?: string;
}


/* =========================================================
   Options
   ========================================================= */

const STATE_OPTIONS = [
  {
    value: "all",
    label: "All candidate states",
  },

  {
    value: "candidate",
    label: "Candidate",
  },

  {
    value: "investigating",
    label: "Investigating",
  },

  {
    value: "confirmed",
    label: "Confirmed",
  },

  {
    value: "rejected",
    label: "Rejected",
  },

  {
    value: "resolved",
    label: "Resolved",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


const EVIDENCE_OPTIONS = [
  {
    value: "all",
    label: "All evidence",
  },

  {
    value: "supporting",
    label: "Has supporting evidence",
  },

  {
    value: "contradicting",
    label: "Has contradicting evidence",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function severityStatus(
  severity?: RootCauseSeverity,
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
  severity?: RootCauseSeverity,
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
  state?: RootCauseState,
): string {
  switch (state) {
    case "analyzing":
      return "Analyzing";

    case "candidate":
      return "Candidate";

    case "investigating":
      return "Investigating";

    case "confirmed":
      return "Confirmed";

    case "rejected":
      return "Rejected";

    case "resolved":
      return "Resolved";

    default:
      return "Unknown";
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


function formatNumber(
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
    {
      maximumFractionDigits: 2,
    },
  ).format(value);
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


function evidenceIcon(
  type: RootCauseEvidenceType,
) {
  switch (type) {
    case "metric":
      return Activity;

    case "anomaly":
      return BrainCircuit;

    case "event":
    case "change":
      return Clock3;

    case "topology":
      return GitBranch;

    case "incident":
      return ShieldAlert;

    case "log":
    case "trace":
    case "configuration":
    case "other":
    default:
      return Search;
  }
}


/* =========================================================
   Skeleton
   ========================================================= */

function CandidateSkeleton() {
  return (
    <div
      className="root-cause-analysis__candidate root-cause-analysis__candidate--loading"
      aria-hidden="true"
    >
      <div className="root-cause-analysis__skeleton root-cause-analysis__skeleton--rank" />

      <div className="root-cause-analysis__skeleton-content">
        <div className="root-cause-analysis__skeleton root-cause-analysis__skeleton--title" />

        <div className="root-cause-analysis__skeleton root-cause-analysis__skeleton--description" />

        <div className="root-cause-analysis__skeleton root-cause-analysis__skeleton--metadata" />
      </div>
    </div>
  );
}


/* =========================================================
   RootCauseAnalysis
   ========================================================= */

export function RootCauseAnalysis({
  investigation,
  loading = false,
  selectedCandidateId,
  onCandidateSelect,
  className,
}: RootCauseAnalysisProps) {
  const [
    internalSelectedId,
    setInternalSelectedId,
  ] = useState<string | null>(
    selectedCandidateId ??
    null,
  );

  const [
    stateFilter,
    setStateFilter,
  ] = useState("all");

  const [
    evidenceFilter,
    setEvidenceFilter,
  ] = useState("all");


  const candidates =
    investigation?.candidates ??
    [];


  const visibleCandidates =
    useMemo(() => {
      return [...candidates]
        .filter((candidate) => {
          const state =
            candidate.state ??
            "unknown";


          const matchesState =
            stateFilter === "all" ||
            state === stateFilter;


          const matchesEvidence =
            evidenceFilter === "all" ||
            (
              evidenceFilter ===
                "supporting" &&
              (
                candidate.supportingEvidence ??
                0
              ) > 0
            ) ||
            (
              evidenceFilter ===
                "contradicting" &&
              (
                candidate.contradictingEvidence ??
                0
              ) > 0
            );


          return (
            matchesState &&
            matchesEvidence
          );
        })
        .sort(
          (left, right) =>
            (
              left.rank ??
              Number.MAX_SAFE_INTEGER
            ) -
            (
              right.rank ??
              Number.MAX_SAFE_INTEGER
            ),
        );
    }, [
      candidates,
      stateFilter,
      evidenceFilter,
    ]);


  const activeCandidateId =
    selectedCandidateId ??
    internalSelectedId ??
    visibleCandidates[0]?.id ??
    null;


  const activeCandidate =
    candidates.find(
      (candidate) =>
        candidate.id ===
        activeCandidateId,
    ) ??
    null;


  function selectCandidate(
    candidate: RootCauseCandidate,
  ) {
    setInternalSelectedId(
      candidate.id,
    );

    onCandidateSelect?.(
      candidate,
    );
  }


  const classes = [
    "root-cause-analysis",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <Card className={classes.join(" ")}>

      {/* ---------------------------------------------------
          Header
          --------------------------------------------------- */}

      <CardHeader
        title={
          investigation?.title ??
          "Root Cause Analysis"
        }
        description={
          investigation?.description ??
          "Ranked causal hypotheses, supporting evidence, contradictions, and recommended investigation steps."
        }
        icon={
          <Crosshair
            size={16}
            strokeWidth={1.8}
          />
        }
        action={
          <StatusBadge
            status={
              investigation?.status ??
              "unknown"
            }
            label={
              investigation
                ? stateLabel(
                    investigation.state,
                  )
                : "No data"
            }
            size="sm"
          />
        }
      />


      <CardContent>

        {/* -------------------------------------------------
            Investigation Context
            ------------------------------------------------- */}

        <div className="root-cause-analysis__context">
          <div>
            <span>
              Investigation
            </span>

            <strong>
              {investigation?.id ??
                "--"}
            </strong>
          </div>

          <div>
            <span>
              Incident
            </span>

            <strong>
              {investigation?.incidentTitle ??
                investigation?.incidentId ??
                "--"}
            </strong>
          </div>

          <div>
            <span>
              Candidates
            </span>

            <strong>
              {investigation
                ? candidates.length
                : "--"}
            </strong>
          </div>

          <div>
            <span>
              Model
            </span>

            <strong>
              {investigation?.model ??
                "--"}
            </strong>
          </div>

          <div>
            <span>
              Updated
            </span>

            <strong>
              {formatTimestamp(
                investigation?.updatedAt,
              )}
            </strong>
          </div>
        </div>


        {/* -------------------------------------------------
            Filters
            ------------------------------------------------- */}

        <div className="root-cause-analysis__controls">
          <Select
            aria-label="Root cause candidate state"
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
            aria-label="Root cause evidence filter"
            value={evidenceFilter}
            onChange={(event) =>
              setEvidenceFilter(
                event.target.value,
              )
            }
            options={EVIDENCE_OPTIONS}
            selectSize="sm"
          />

          <div className="root-cause-analysis__control-count">
            <Crosshair
              size={14}
              strokeWidth={1.8}
              aria-hidden="true"
            />

            <span>
              {candidates.length === 0
                ? "--"
                : visibleCandidates.length}
            </span>
          </div>
        </div>


        {/* -------------------------------------------------
            Workspace
            ------------------------------------------------- */}

        {loading ? (
          <div className="root-cause-analysis__workspace">
            <div className="root-cause-analysis__candidates">
              {Array.from({
                length: 5,
              }).map((_, index) => (
                <CandidateSkeleton
                  key={index}
                />
              ))}
            </div>

            <div className="root-cause-analysis__detail-skeleton" />
          </div>
        ) : !investigation ? (
          <EmptyState
            title="Root cause analysis unavailable"
            description="Causal hypotheses and supporting evidence will appear here when intelligence analysis is connected."
            icon={
              <Crosshair
                size={26}
                strokeWidth={1.8}
              />
            }
            bordered
            size="lg"
          />
        ) : visibleCandidates.length ===
          0 ? (
          <EmptyState
            title="No matching root cause candidates"
            description="No causal hypotheses match the current state and evidence filters."
            icon={
              <CircleHelp
                size={26}
                strokeWidth={1.8}
              />
            }
            bordered
          />
        ) : (
          <div className="root-cause-analysis__workspace">

            {/* ---------------------------------------------
                Candidate List
                --------------------------------------------- */}

            <div className="root-cause-analysis__candidate-panel">
              <div className="root-cause-analysis__panel-heading">
                <div>
                  <h4>
                    Ranked Candidates
                  </h4>

                </div>

                <GitBranch
                  size={16}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div className="root-cause-analysis__candidates">
                {visibleCandidates.map(
                  (
                    candidate,
                    index,
                  ) => {
                    const isActive =
                      candidate.id ===
                      activeCandidate?.id;

                    const severity =
                      candidate.severity ??
                      "unknown";


                    return (
                      <button
                        key={candidate.id}
                        type="button"
                        className={[
                          "root-cause-analysis__candidate",
                          isActive
                            ? "root-cause-analysis__candidate--active"
                            : "",
                        ]
                          .filter(Boolean)
                          .join(" ")}
                        onClick={() =>
                          selectCandidate(
                            candidate,
                          )
                        }
                      >
                        <span className="root-cause-analysis__rank">
                          {candidate.rank ??
                            index + 1}
                        </span>

                        <div className="root-cause-analysis__candidate-copy">
                          <div className="root-cause-analysis__candidate-heading">
                            <strong>
                              {candidate.title}
                            </strong>

                            <StatusBadge
                              status={
                                candidate.operationalStatus ??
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
                          </div>

                          <p>
                            {candidate.description ??
                              "No hypothesis description available."}
                          </p>

                          <div className="root-cause-analysis__candidate-meta">
                            <span>
                              Confidence{" "}
                              {formatPercent(
                                candidate.confidence,
                              )}
                            </span>

                            <span>
                              Evidence{" "}
                              {candidate.evidenceScore !==
                                undefined &&
                              candidate.evidenceScore !==
                                null
                                ? formatNumber(
                                    candidate.evidenceScore,
                                  )
                                : "--"}
                            </span>

                            <span>
                              {stateLabel(
                                candidate.state,
                              )}
                            </span>
                          </div>
                        </div>

                        <ChevronRight
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      </button>
                    );
                  },
                )}
              </div>
            </div>


            {/* ---------------------------------------------
                Candidate Detail
                --------------------------------------------- */}

            <div className="root-cause-analysis__detail-panel">
              {activeCandidate ? (
                <>
                  <div className="root-cause-analysis__detail-header">
                    <div>
                      <span className="root-cause-analysis__eyebrow">
                        Candidate{" "}
                        {activeCandidate.rank ??
                          "--"}
                      </span>

                      <h3>
                        {activeCandidate.title}
                      </h3>

                      {activeCandidate.description && (
                        <p>
                          {activeCandidate.description}
                        </p>
                      )}
                    </div>

                    <StatusBadge
                      status={
                        activeCandidate.operationalStatus ??
                        severityStatus(
                          activeCandidate.severity,
                        )
                      }
                      label={
                        stateLabel(
                          activeCandidate.state,
                        )
                      }
                      size="sm"
                    />
                  </div>


                  {/* ---------------------------------------
                      Scores
                      --------------------------------------- */}

                  <div className="root-cause-analysis__scores">
                    <div>
                      <span>
                        Confidence
                      </span>

                      <strong>
                        {formatPercent(
                          activeCandidate.confidence,
                        )}
                      </strong>
                    </div>

                    <div>
                      <span>
                        Causal Score
                      </span>

                      <strong>
                        {formatNumber(
                          activeCandidate.causalScore,
                        )}
                      </strong>
                    </div>

                    <div>
                      <span>
                        Evidence Score
                      </span>

                      <strong>
                        {formatNumber(
                          activeCandidate.evidenceScore,
                        )}
                      </strong>
                    </div>
                  </div>


                  {/* ---------------------------------------
                      Resource
                      --------------------------------------- */}

                  <div className="root-cause-analysis__section">
                    <h4>
                      Candidate Resource
                    </h4>

                    <div className="root-cause-analysis__resource">
                      <div className="root-cause-analysis__resource-icon">
                        <Server
                          size={18}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      </div>

                      <div>
                        <strong>
                          {activeCandidate.resourceName ??
                            activeCandidate.resourceId ??
                            "Unknown resource"}
                        </strong>

                        <span>
                          {[
                            activeCandidate.resourceType,
                            activeCandidate.source,
                            activeCandidate.environment,
                          ]
                            .filter(Boolean)
                            .join(" · ") ||
                            "Resource details unavailable"}
                        </span>
                      </div>
                    </div>
                  </div>


                  {/* ---------------------------------------
                      Evidence Summary
                      --------------------------------------- */}

                  <div className="root-cause-analysis__section">
                    <h4>
                      Evidence Summary
                    </h4>

                    <div className="root-cause-analysis__evidence-summary">
                      <div className="root-cause-analysis__evidence-summary-item root-cause-analysis__evidence-summary-item--supporting">
                        <CheckCircle2
                          size={16}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          Supporting
                        </span>

                        <strong>
                          {activeCandidate.supportingEvidence ??
                            "--"}
                        </strong>
                      </div>

                      <div className="root-cause-analysis__evidence-summary-item root-cause-analysis__evidence-summary-item--contradicting">
                        <XCircle
                          size={16}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          Contradicting
                        </span>

                        <strong>
                          {activeCandidate.contradictingEvidence ??
                            "--"}
                        </strong>
                      </div>

                      <div className="root-cause-analysis__evidence-summary-item">
                        <Activity
                          size={16}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          Signals
                        </span>

                        <strong>
                          {activeCandidate.correlatedSignals ??
                            "--"}
                        </strong>
                      </div>

                      <div className="root-cause-analysis__evidence-summary-item">
                        <Server
                          size={16}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        <span>
                          Affected
                        </span>

                        <strong>
                          {activeCandidate.affectedResources ??
                            "--"}
                        </strong>
                      </div>
                    </div>
                  </div>


                  {/* ---------------------------------------
                      Evidence List
                      --------------------------------------- */}

                  <div className="root-cause-analysis__section">
                    <h4>
                      Evidence
                    </h4>

                    {activeCandidate.evidence &&
                    activeCandidate.evidence.length >
                      0 ? (
                      <div className="root-cause-analysis__evidence-list">
                        {activeCandidate.evidence.map(
                          (evidence) => {
                            const EvidenceIcon =
                              evidenceIcon(
                                evidence.type,
                              );

                            const direction =
                              evidence.direction ??
                              "neutral";

                            return (
                              <div
                                key={evidence.id}
                                className={[
                                  "root-cause-analysis__evidence",
                                  `root-cause-analysis__evidence--${direction}`,
                                ].join(" ")}
                              >
                                <div className="root-cause-analysis__evidence-icon">
                                  <EvidenceIcon
                                    size={15}
                                    strokeWidth={1.8}
                                    aria-hidden="true"
                                  />
                                </div>

                                <div className="root-cause-analysis__evidence-copy">
                                  <div className="root-cause-analysis__evidence-heading">
                                    <strong>
                                      {evidence.title}
                                    </strong>

                                    <span>
                                      {formatPercent(
                                        evidence.strength,
                                      )}
                                    </span>
                                  </div>

                                  {evidence.description && (
                                    <p>
                                      {evidence.description}
                                    </p>
                                  )}

                                  <div className="root-cause-analysis__evidence-meta">
                                    <span>
                                      {evidence.type}
                                    </span>

                                    <span>
                                      {evidence.source ??
                                        "--"}
                                    </span>

                                    <span>
                                      {formatTimestamp(
                                        evidence.timestamp,
                                      )}
                                    </span>
                                  </div>
                                </div>
                              </div>
                            );
                          },
                        )}
                      </div>
                    ) : (
                      <EmptyState
                        title="No evidence details"
                        description="Supporting and contradicting evidence will appear here when root-cause analysis data is available."
                        compact
                      />
                    )}
                  </div>


                  {/* ---------------------------------------
                      Recommended Checks
                      --------------------------------------- */}

                  <div className="root-cause-analysis__section">
                    <h4>
                      Recommended Checks
                    </h4>

                    {activeCandidate.recommendedChecks &&
                    activeCandidate.recommendedChecks.length >
                      0 ? (
                      <ol className="root-cause-analysis__checks">
                        {activeCandidate.recommendedChecks.map(
                          (
                            check,
                            index,
                          ) => (
                            <li key={`${index}-${check}`}>
                              <span>
                                {index + 1}
                              </span>

                              <p>
                                {check}
                              </p>
                            </li>
                          ),
                        )}
                      </ol>
                    ) : (
                      <EmptyState
                        title="No recommended checks"
                        description="Investigation steps will appear here when analysis guidance is available."
                        compact
                      />
                    )}
                  </div>


                  {/* ---------------------------------------
                      Analysis Warning
                      --------------------------------------- */}

                  <div className="root-cause-analysis__warning">
                    <TriangleAlert
                      size={17}
                      strokeWidth={1.8}
                      aria-hidden="true"
                    />

                    <div>
                      <strong>
                        Causal hypothesis, not verified fact
                      </strong>

                      <span>
                        Confirm the hypothesis against telemetry, topology, logs, traces, events, configuration changes, and operator evidence before remediation.
                      </span>
                    </div>
                  </div>
                </>
              ) : (
                <EmptyState
                  title="Select a root cause candidate"
                  description="Choose a ranked candidate to inspect confidence, evidence, affected resources, and recommended checks."
                  icon={
                    <Crosshair
                      size={24}
                      strokeWidth={1.8}
                    />
                  }
                  compact
                />
              )}
            </div>

          </div>
        )}

      </CardContent>
    </Card>
  );
}


export default RootCauseAnalysis;
