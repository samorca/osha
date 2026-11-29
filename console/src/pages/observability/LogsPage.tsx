import {
  FileText,
  RefreshCw,
  Server,
} from "lucide-react";

import {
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

import LogExplorer from "@/features/observability/logs/components/LogExplorer";

import ObservabilityNavigation from "@/features/observability/components/ObservabilityNavigation";

import type {
  ObservabilityLog,
} from "@/features/observability/logs/components/LogExplorer";

import "./LogsPage.css";


/* =========================================================
   OSHA Console
   Logs Workspace
   ========================================================= */

const LOGS: ObservabilityLog[] = [];


const SOURCE_OPTIONS = [
  {
    value: "all",
    label: "All sources",
  },
];


const RESOURCE_OPTIONS = [
  {
    value: "all",
    label: "All resources",
  },
];


const ENVIRONMENT_OPTIONS = [
  {
    value: "all",
    label: "All environments",
  },
];


/* =========================================================
   LogsPage
   ========================================================= */

export function LogsPage() {
  const [
    sourceFilter,
    setSourceFilter,
  ] = useState("all");

  const [
    resourceFilter,
    setResourceFilter,
  ] = useState("all");

  const [
    environmentFilter,
    setEnvironmentFilter,
  ] = useState("all");

  const [
    selectedLog,
    setSelectedLog,
  ] = useState<ObservabilityLog | null>(
    null,
  );


  return (
    <ContentArea
      size="wide"
      className="logs-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Observability"
        title="Logs"
        description="Search and inspect infrastructure, system, service, container, collector, and application log records."
        status={
          <div className="logs-page__header-status">
            <StatusBadge
              status="unknown"
              label="Awaiting data"
              size="sm"
            />

            <span>
              Last log --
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

      <ObservabilityNavigation />


      {/* ===================================================
          Scope
          =================================================== */}

      <div className="logs-page__scope">
        <Select
          label="Source"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(
              event.target.value,
            )
          }
          options={SOURCE_OPTIONS}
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

        <div className="logs-page__scope-summary">
          <FileText
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Logs
          </span>

          <strong>
            {LOGS.length === 0
              ? "--"
              : LOGS.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Log Explorer
          =================================================== */}

      <ContentSection
        title="Log Stream"
        description="Search, filter, and inspect collected log records."
      >
        <Card>
          <CardContent>
            <LogExplorer
              logs={LOGS}
              onLogSelect={
                setSelectedLog
              }
            />
          </CardContent>
        </Card>
      </ContentSection>


      {/* ===================================================
          Coverage
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Log Coverage"
              description="Log collection visibility across monitored sources."
              icon={
                <FileText
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="logs-page__coverage">
                <div>
                  <span>
                    Sources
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
                    Services
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Records
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Oldest Record
                  </span>

                  <strong>
                    --
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Record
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
              title="Saved Log Queries"
              description="Reusable log searches and investigation views."
              icon={
                <Server
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="No saved log queries"
                description="Saved searches will appear here when query persistence is connected."
                icon={
                  <FileText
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
          Detail Drawer
          =================================================== */}

      <DetailDrawer
        open={
          selectedLog !== null
        }
        title={
          selectedLog
            ? selectedLog.message
            : "Log Record"
        }
        description={
          selectedLog?.source ??
          selectedLog?.service ??
          selectedLog?.resource
        }
        eyebrow="Log Record"
        size="lg"
        onClose={() =>
          setSelectedLog(null)
        }
      >
        {selectedLog && (
          <div className="logs-page__detail">

            <div className="logs-page__detail-message">
              {selectedLog.message}
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Context
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Timestamp
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedLog.timestamp}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Level
                </span>

                <span className="detail-drawer__field-value">
                  {selectedLog.level ??
                    "Unknown"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedLog.source ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedLog.resource ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Service
                </span>

                <span className="detail-drawer__field-value">
                  {selectedLog.service ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Trace ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedLog.traceId ??
                    "--"}
                </span>
              </div>
            </div>


            {selectedLog.metadata &&
              Object.keys(
                selectedLog.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedLog.metadata,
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


export default LogsPage;
