import {
  Boxes,
  BrainCircuit,
  ChevronRight,
  Siren,
  Sparkles,
  Waypoints,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import {
  ROUTES,
} from "@/app/routes";

import DistributionChart from "@/components/charts/DistributionChart";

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

import StatusBadge from "@/components/ui/StatusBadge";

import ActiveIncidents from "@/features/dashboard/components/ActiveIncidents";

import HealthScore from "@/features/dashboard/components/HealthScore";

import RecentActivity from "@/features/dashboard/components/RecentActivity";

import ResourceSummary from "@/features/dashboard/components/ResourceSummary";

import StatusCard from "@/features/dashboard/components/StatusCard";


/* =========================================================
   OSHA Console
   Overview Page
   ========================================================= */


/*
 * The Overview page is intentionally composed without fake
 * operational telemetry.
 *
 * Until the OSHA API is connected:
 *
 * - health score is unavailable
 * - resource counts are unavailable
 * - incidents are empty
 * - anomaly counts are unavailable
 * - forecasts are unavailable
 * - topology is unavailable
 * - activity is unavailable
 *
 * The page structure is production-oriented and ready for
 * real data to be supplied later.
 */

export function OverviewPage() {
  return (
    <ContentArea size="wide">

      {/* ===================================================
          Page Header
          =================================================== */}

      <PageHeader
        title="Overview"
        description="Infrastructure health, operational intelligence, incidents, forecasts, and recent system activity."
        showBreadcrumbs={false}
        status={
          <StatusBadge
            status="unknown"
            label="Awaiting data"
            size="sm"
          />
        }
        actions={
          <>
            <Link
              to={
                ROUTES.infrastructure.topology
              }
            >
              <Button
                variant="secondary"
                size="sm"
                leftIcon={
                  <Waypoints
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                View Topology
              </Button>
            </Link>

            <Link
              to={
                ROUTES.incidents.root
              }
            >
              <Button
                variant="primary"
                size="sm"
                leftIcon={
                  <Siren
                    size={15}
                    strokeWidth={1.8}
                  />
                }
              >
                Incidents
              </Button>
            </Link>
          </>
        }
      />


      {/* ===================================================
          Operational Summary
          =================================================== */}

      <ContentSection
        title="Operational Summary"
        description="Current infrastructure health and operational workload."
      >
        <ContentGrid columns={12}>

          <div className="content-span-6">
            <HealthScore
              score={null}
              status="unknown"
              compact
            />
          </div>

          <div className="content-span-6">
            <ContentGrid columns={2}>

              <StatusCard
                title="Resources"
                value="--"
                label="Discovered resources"
                icon={
                  <Boxes
                    size={16}
                    strokeWidth={1.8}
                  />
                }
                status="unknown"
                statusLabel="No data"
                href={
                  ROUTES.infrastructure.resources
                }
                linkLabel="View resources"
              />

              <StatusCard
                title="Incidents"
                value="--"
                label="Active incidents"
                icon={
                  <Siren
                    size={16}
                    strokeWidth={1.8}
                  />
                }
                status="unknown"
                statusLabel="No data"
                href={
                  ROUTES.incidents.root
                }
                linkLabel="Open incidents"
              />

              <StatusCard
                title="Anomalies"
                value="--"
                label="Active detections"
                icon={
                  <BrainCircuit
                    size={16}
                    strokeWidth={1.8}
                  />
                }
                status="unknown"
                statusLabel="No data"
                href={
                  ROUTES.intelligence.anomalies
                }
                linkLabel="View anomalies"
              />

              <StatusCard
                title="Forecasts"
                value="--"
                label="Active forecasts"
                icon={
                  <Sparkles
                    size={16}
                    strokeWidth={1.8}
                  />
                }
                status="unknown"
                statusLabel="No data"
                href={
                  ROUTES.intelligence.forecasting
                }
                linkLabel="View forecasts"
              />

            </ContentGrid>
          </div>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Resource Health
          =================================================== */}

      <ContentSection>
        <ResourceSummary />
      </ContentSection>


      {/* ===================================================
          Infrastructure + Active Incidents
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          {/* ------------------------------------------------
              Infrastructure Status
              ------------------------------------------------ */}

          <Card className="content-span-7">
            <CardHeader
              title="Infrastructure Status"
              description="Resource state distribution across the selected environment."
              icon={
                <Boxes
                  size={16}
                  strokeWidth={1.8}
                />
              }
              action={
                <Link
                  to={
                    ROUTES.infrastructure.root
                  }
                >
                  <Button
                    variant="ghost"
                    size="sm"
                  >
                    Infrastructure
                  </Button>
                </Link>
              }
            />

            <CardContent>
              <DistributionChart
                data={[]}
                height={280}
                valueLabel="Resources"
                emptyState={
                  <EmptyState
                    title="No infrastructure data"
                    description="Resource health distribution will appear here after OSHA data is connected."
                    compact
                  />
                }
              />
            </CardContent>
          </Card>


          {/* ------------------------------------------------
              Incidents
              ------------------------------------------------ */}

          <div className="content-span-5">
            <ActiveIncidents
              incidents={[]}
              maxItems={5}
            />
          </div>

        </ContentGrid>
      </ContentSection>


      {/* ===================================================
          Intelligence + Forecasting
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          {/* ------------------------------------------------
              Intelligence
              ------------------------------------------------ */}

          <Card className="content-span-6">
            <CardHeader
              title="Intelligence"
              description="Anomalies, correlations, predictions, and root-cause evidence."
              icon={
                <BrainCircuit
                  size={16}
                  strokeWidth={1.8}
                />
              }
              action={
                <Link
                  to={
                    ROUTES.intelligence.anomalies
                  }
                >
                  <Button
                    variant="ghost"
                    size="sm"
                    rightIcon={
                      <ChevronRight
                        size={13}
                      />
                    }
                  >
                    Intelligence
                  </Button>
                </Link>
              }
            />

            <CardContent>
              <div className="overview-intelligence-grid">

                <StatusCard
                  title="Anomalies"
                  value="--"
                  label="Active"
                  status="unknown"
                  statusLabel="No data"
                  href={
                    ROUTES.intelligence.anomalies
                  }
                />

                <StatusCard
                  title="Correlations"
                  value="--"
                  label="Current findings"
                  status="unknown"
                  statusLabel="No data"
                  href={
                    ROUTES.intelligence.correlations
                  }
                />

                <StatusCard
                  title="Predictions"
                  value="--"
                  label="Active"
                  status="unknown"
                  statusLabel="No data"
                  href={
                    ROUTES.intelligence.predictions
                  }
                />

              </div>
            </CardContent>
          </Card>


          {/* ------------------------------------------------
              Forecasts
              ------------------------------------------------ */}

          <Card className="content-span-6">
            <CardHeader
              title="Forecasting"
              description="Capacity and infrastructure trends requiring future attention."
              icon={
                <Sparkles
                  size={16}
                  strokeWidth={1.8}
                />
              }
              action={
                <Link
                  to={
                    ROUTES.intelligence.forecasting
                  }
                >
                  <Button
                    variant="ghost"
                    size="sm"
                    rightIcon={
                      <ChevronRight
                        size={13}
                      />
                    }
                  >
                    Forecasting
                  </Button>
                </Link>
              }
            />

            <CardContent>
              <EmptyState
                title="No forecast data"
                description="Capacity and resource forecasts will appear here when forecasting data is connected."
                icon={
                  <Sparkles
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
          Infrastructure Topology
          =================================================== */}

      <ContentSection
        title="Infrastructure Topology"
        description="Relationships between infrastructure resources and services."
        actions={
          <Link
            to={
              ROUTES.infrastructure.topology
            }
          >
            <Button
              variant="secondary"
              size="sm"
              rightIcon={
                <ChevronRight
                  size={14}
                  strokeWidth={1.8}
                />
              }
            >
              Open Topology
            </Button>
          </Link>
        }
      >
        <Card>
          <CardContent>
            <EmptyState
              title="Topology data not connected"
              description="OSHA resource relationships will appear here after topology data is connected."
              icon={
                <Waypoints
                  size={26}
                  strokeWidth={1.8}
                />
              }
              size="lg"
            />
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Recent Activity
          =================================================== */}

      <ContentSection>
        <RecentActivity
          activities={[]}
          maxItems={8}
        />
      </ContentSection>

    </ContentArea>
  );
}


export default OverviewPage;
