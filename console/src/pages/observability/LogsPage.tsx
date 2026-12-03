import {
  FileText,
  RefreshCw,
  Server,
} from "lucide-react";

import {
  useState,
} from "react";
import { useQuery } from "@tanstack/react-query";
import { getObservabilityFeed } from "@/services/api/endpoints";
import { filterScope, formatFeedTime, scopeOptions, uniqueCount } from "@/features/observability/feed";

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

/* =========================================================
   LogsPage
   ========================================================= */

export function LogsPage() {
  const feedQuery = useQuery({
    queryKey: ["observability", "logs"],
    queryFn: () => getObservabilityFeed("logs"),
    refetchInterval: 15_000,
    refetchIntervalInBackground: true,
  });
  const allLogs = (feedQuery.data?.items ?? []).filter((item) => item.kind === "log");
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

  const logs = filterScope(allLogs, sourceFilter, resourceFilter, environmentFilter);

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
        metadata="Live OSHA API access logs and collector log records when available. External system and application logs require an accessible log source."
        status={
          <div className="logs-page__header-status">
            <StatusBadge
              status={feedQuery.isError ? "warning" : feedQuery.data ? "healthy" : "unknown"}
              label={feedQuery.isError ? "Refresh failed" : feedQuery.isFetching ? "Refreshing" : "Polling / 15s"}
              size="sm"
            />

            <span>
              Last log {formatFeedTime(logs[0]?.timestamp)}
            </span>
          </div>
        }
        actions={
          <Button
            variant="secondary"
            size="sm"
            disabled={feedQuery.isFetching}
            onClick={() => void feedQuery.refetch()}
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

      {feedQuery.isError && (
        <p role="alert">
          Could not refresh logs. {feedQuery.data ? "Showing previously fetched records. " : ""}
          {feedQuery.error.message}
        </p>
      )}
      <p role="status">
        Last 24 hours; refreshes every 15 seconds. Scope and search apply to the loaded window.
        {feedQuery.data?.pagination.has_more ? " Showing the newest 500 records." : ` ${allLogs.length} records loaded.`}
      </p>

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
          options={scopeOptions(allLogs.map((log) => log.source), "All sources")}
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
          options={scopeOptions(allLogs.map((log) => log.resource), "All resources")}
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
            scopeOptions(allLogs.map((log) => log.environment), "All environments")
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
            {logs.length}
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
              logs={logs}
              loading={feedQuery.isPending}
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
              description="Coverage of the scoped, loaded records; not total infrastructure coverage."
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
                    {uniqueCount(logs.map((log) => log.source))}
                  </strong>
                </div>

                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    {uniqueCount(logs.map((log) => log.resource))}
                  </strong>
                </div>

                <div>
                  <span>
                    Services
                  </span>

                  <strong>
                    {uniqueCount(logs.map((log) => log.service))}
                  </strong>
                </div>

                <div>
                  <span>
                    Records
                  </span>

                  <strong>
                    {logs.length}
                  </strong>
                </div>

                <div>
                  <span>
                    Oldest Record
                  </span>

                  <strong>
                    {formatFeedTime(logs.at(-1)?.timestamp)}
                  </strong>
                </div>

                <div>
                  <span>
                    Latest Record
                  </span>

                  <strong>
                    {formatFeedTime(logs[0]?.timestamp)}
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
