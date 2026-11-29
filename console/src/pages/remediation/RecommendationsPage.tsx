import {
  Activity,
  CheckCircle2,
  Clock3,
  RefreshCw,
  Server,
  ShieldCheck,
  Sparkles,
  TriangleAlert,
  Wrench,
} from "lucide-react";

import {
  useMemo,
  useState,
} from "react";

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
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import StatusCard from "@/features/dashboard/components/StatusCard";

import RemediationNavigation from "@/features/remediation/components/RemediationNavigation";

import RecommendationExplorer from "@/features/remediation/recommendations/components/RecommendationExplorer";

import type {
  RemediationRecommendation,
  RemediationRisk,
} from "@/features/remediation/recommendations/components/RecommendationExplorer";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./RecommendationsPage.css";


/* =========================================================
   OSHA Console
   Remediation Recommendations
   ========================================================= */


/*
 * Recommendations remain empty until OSHA's remediation
 * service and policy evaluation API are connected.
 *
 * No remediation action is executed from this page.
 */
const RECOMMENDATIONS:
  RemediationRecommendation[] = [];


/* =========================================================
   Scope Options
   ========================================================= */

const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


const RESOURCE_OPTIONS = [
  {
    value: "all",
    label: "All resources",
  },
];


const POLICY_OPTIONS = [
  {
    value: "all",
    label: "All policies",
  },
];


const MODEL_OPTIONS = [
  {
    value: "all",
    label: "All models",
  },
];


/* =========================================================
   Helpers
   ========================================================= */

function riskStatus(
  risk?: RemediationRisk,
): OperationalStatus {
  switch (risk) {
    case "critical":
    case "high":
      return "critical";

    case "medium":
      return "warning";

    case "low":
    case "minimal":
      return "info";

    default:
      return "unknown";
  }
}


function riskLabel(
  risk?: RemediationRisk,
): string {
  switch (risk) {
    case "critical":
      return "Critical";

    case "high":
      return "High";

    case "medium":
      return "Medium";

    case "low":
      return "Low";

    case "minimal":
      return "Minimal";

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
  ).format(value);
}


/* =========================================================
   RecommendationsPage
   ========================================================= */

export function RecommendationsPage() {
  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    policyFilter,
    setPolicyFilter,
  ] = useState("all");

  const [
    modelFilter,
    setModelFilter,
  ] = useState("all");

  const [
    selectedRecommendation,
    setSelectedRecommendation,
  ] = useState<RemediationRecommendation | null>(
    null,
  );


  /* -------------------------------------------------------
     Summary
     ------------------------------------------------------- */

  const summary =
    useMemo(() => {
      return RECOMMENDATIONS.reduce(
        (
          result,
          recommendation,
        ) => {
          result.total += 1;

          if (
            recommendation.state ===
            "proposed"
          ) {
            result.proposed += 1;
          }

          if (
            recommendation.approvalRequirement ===
            "required"
          ) {
            result.approvalRequired += 1;
          }

          if (
            recommendation.risk ===
              "critical" ||
            recommendation.risk ===
              "high"
          ) {
            result.highRisk += 1;
          }

          if (
            recommendation.rollbackAvailable
          ) {
            result.rollbackReady += 1;
          }

          return result;
        },
        {
          total: 0,
          proposed: 0,
          approvalRequired: 0,
          highRisk: 0,
          rollbackReady: 0,
        },
      );
    }, []);


  return (
    <ContentArea
      size="wide"
      className="recommendations-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Remediation"
        title="Recommendations"
        description="Review proposed remediation actions, operational risk, approval requirements, affected resources, model confidence, and rollback availability."
        status={
          <div className="recommendations-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last recommendation --
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled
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

      <RemediationNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="recommendations-page__scope">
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
          options={
            ENVIRONMENT_OPTIONS
          }
          selectSize="sm"
        />

        <Select
          label="Resource"
          value={resourceFilter}
          onChange={(event) =>
            setResourceFilter(
              event.target.value,
            )
          }
          options={RESOURCE_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Policy"
          value={policyFilter}
          onChange={(event) =>
            setPolicyFilter(
              event.target.value,
            )
          }
          options={POLICY_OPTIONS}
          selectSize="sm"
        />

        <Select
          label="Model"
          value={modelFilter}
          onChange={(event) =>
            setModelFilter(
              event.target.value,
            )
          }
          options={MODEL_OPTIONS}
          selectSize="sm"
        />

        <div className="recommendations-page__scope-count">
          <Wrench
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Recommendations
          </span>

          <strong>
            {RECOMMENDATIONS.length ===
            0
              ? "--"
              : summary.total}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Recommendation Summary
          =================================================== */}

      <ContentSection
        title="Recommendation Summary"
        description="Current remediation workload, risk, and approval requirements."
      >
        <ContentGrid columns={4}>
          <StatusCard
            title="Proposed"
            value={
              RECOMMENDATIONS.length ===
              0
                ? "--"
                : summary.proposed
            }
            label="Awaiting review"
            icon={
              <Wrench
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Approval Required"
            value={
              RECOMMENDATIONS.length ===
              0
                ? "--"
                : summary.approvalRequired
            }
            label="Require operator approval"
            icon={
              <ShieldCheck
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="High Risk"
            value={
              RECOMMENDATIONS.length ===
              0
                ? "--"
                : summary.highRisk
            }
            label="Critical or high risk"
            icon={
              <TriangleAlert
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />

          <StatusCard
            title="Rollback Ready"
            value={
              RECOMMENDATIONS.length ===
              0
                ? "--"
                : summary.rollbackReady
            }
            label="Rollback path available"
            icon={
              <CheckCircle2
                size={16}
                strokeWidth={1.8}
              />
            }
            status="unknown"
            statusLabel="No data"
          />
        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Recommendation Explorer
          =================================================== */}

      <ContentSection
        title="Recommended Actions"
        description="Search, filter, and review remediation actions generated from incidents and operational intelligence."
      >
        <RecommendationExplorer
          recommendations={
            RECOMMENDATIONS
          }
          onRecommendationSelect={
            setSelectedRecommendation
          }
        />
      </ContentSection>


      {/* ===================================================
          Coverage + Policy State
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Recommendation Coverage"
              description="Operational scope represented by current remediation recommendations."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="recommendations-page__coverage">
                <div>
                  <span>
                    Incidents
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Environments
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Policies
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Models
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Evidence Items
                  </span>

                  <strong>
                    --
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Policy Evaluation"
              description="Remediation policy and authorization state."
              icon={
                <ShieldCheck
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="recommendations-page__policy-state">
                <div>
                  <span>
                    Active Policies
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Evaluations
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Last Evaluation
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Policy Status
                  </span>

                  <StatusBadge
                    status="unknown"
                    label="Unknown"
                    size="sm"
                  />
                </div>
              </div>
            </CardContent>
          </Card>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Recommendation Activity
          =================================================== */}

      <ContentSection
        title="Recommendation Activity"
        description="Recent recommendation generation, review, approval, rejection, expiration, and policy changes."
      >
        <EmptyState
          title="No recommendation activity"
          description="Remediation recommendation activity will appear here when workflow data is connected."
          icon={
            <Clock3
              size={25}
              strokeWidth={1.8}
            />
          }
          bordered
        />
      </ContentSection>


      {/* ===================================================
          Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedRecommendation !==
          null
        }
        title={
          selectedRecommendation?.title ??
          "Remediation Recommendation"
        }
        description={
          selectedRecommendation?.description
        }
        eyebrow={
          selectedRecommendation?.id ??
          "Recommendation"
        }
        status={
          selectedRecommendation ? (
            <StatusBadge
              status={
                selectedRecommendation.operationalStatus ??
                riskStatus(
                  selectedRecommendation.risk,
                )
              }
              label={
                riskLabel(
                  selectedRecommendation.risk,
                )
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedRecommendation(
            null,
          )
        }
      >
        {selectedRecommendation && (
          <div className="recommendations-page__detail">

            {/* ---------------------------------------------
                Summary
                --------------------------------------------- */}

            <div className="recommendations-page__detail-summary">
              <div>
                <span>
                  Confidence
                </span>

                <strong>
                  {formatPercent(
                    selectedRecommendation.confidence,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Expected Benefit
                </span>

                <strong>
                  {formatPercent(
                    selectedRecommendation.expectedBenefit,
                  )}
                </strong>
              </div>

              <div>
                <span>
                  Duration
                </span>

                <strong>
                  {selectedRecommendation.estimatedDuration ??
                    "--"}
                </strong>
              </div>
            </div>


            {/* ---------------------------------------------
                Recommendation
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Recommendation
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  State
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRecommendation.state ??
                    "Unknown"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRecommendation.type ??
                    "Other"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Incident
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecommendation.incidentId ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Created
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecommendation.createdAt}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Updated
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecommendation.updatedAt ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Expires
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecommendation.expiresAt ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Target Resource
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Target Resource
              </h3>

              <div className="recommendations-page__resource">
                <div className="recommendations-page__resource-icon">
                  <Server
                    size={18}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />
                </div>

                <div>
                  <strong>
                    {selectedRecommendation.resourceName ??
                      selectedRecommendation.resourceId ??
                      "Unknown resource"}
                  </strong>

                  <span>
                    {selectedRecommendation.resourceType ??
                      "Resource"}
                  </span>

                  <small>
                    {selectedRecommendation.environment ??
                      "--"}
                  </small>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Safety Controls
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Safety Controls
              </h3>

              <div className="recommendations-page__safety">
                <div>
                  <ShieldCheck
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Approval
                  </span>

                  <strong>
                    {selectedRecommendation.approvalRequirement ??
                      "Unknown"}
                  </strong>
                </div>

                <div>
                  <CheckCircle2
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Rollback
                  </span>

                  <strong>
                    {selectedRecommendation.rollbackAvailable
                      ? "Available"
                      : "Unavailable"}
                  </strong>
                </div>

                <div>
                  <Activity
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Affected Resources
                  </span>

                  <strong>
                    {formatNumber(
                      selectedRecommendation.affectedResources,
                    )}
                  </strong>
                </div>

                <div>
                  <Sparkles
                    size={15}
                    strokeWidth={1.8}
                    aria-hidden="true"
                  />

                  <span>
                    Evidence
                  </span>

                  <strong>
                    {formatNumber(
                      selectedRecommendation.evidenceCount,
                    )}
                  </strong>
                </div>
              </div>
            </div>


            {/* ---------------------------------------------
                Model / Policy
                --------------------------------------------- */}

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Decision Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Model
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecommendation.model ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Policy
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedRecommendation.policy ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedRecommendation.source ??
                    "--"}
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Safety Notice
                --------------------------------------------- */}

            <div className="recommendations-page__warning">
              <TriangleAlert
                size={17}
                strokeWidth={1.8}
                aria-hidden="true"
              />

              <div>
                <strong>
                  Recommendation is not execution
                </strong>

                <span>
                  Review risk, evidence, authorization policy, affected scope, rollback availability, and approval requirements before allowing an action to execute.
                </span>
              </div>
            </div>


            {/* ---------------------------------------------
                Metadata
                --------------------------------------------- */}

            {selectedRecommendation.metadata &&
              Object.keys(
                selectedRecommendation.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedRecommendation.metadata,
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


export default RecommendationsPage;
