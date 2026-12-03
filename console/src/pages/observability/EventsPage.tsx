import {
  Activity,
  CircleAlert,
  Radio,
  RefreshCw,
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

import EventStream from "@/features/observability/events/components/EventStream";

import ObservabilityNavigation from "@/features/observability/components/ObservabilityNavigation";

import type {
  ObservabilityEvent,
} from "@/features/observability/events/components/EventStream";

import "./EventsPage.css";


/* =========================================================
   OSHA Console
   Events Workspace
   ========================================================= */

/* =========================================================
   EventsPage
   ========================================================= */

export function EventsPage() {
  const feedQuery = useQuery({
    queryKey: ["observability", "events"],
    queryFn: () => getObservabilityFeed("events"),
    refetchInterval: 15_000,
    refetchIntervalInBackground: true,
  });
  const allEvents = (feedQuery.data?.items ?? []).filter((item) => item.kind === "event");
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
    selectedEvent,
    setSelectedEvent,
  ] = useState<ObservabilityEvent | null>(
    null,
  );

  const events = filterScope(allEvents, sourceFilter, resourceFilter, environmentFilter);

  return (
    <ContentArea
      size="wide"
      className="events-page"
    >

      {/* ===================================================
          Header
          =================================================== */}

      <PageHeader
        eyebrow="Observability"
        title="Events"
        metadata="Live collector issues, collected events, security observations, and OSHA framework stage completions. No synthetic events."
        status={
          <div className="events-page__header-status">
            <StatusBadge
              status={feedQuery.isError ? "warning" : feedQuery.data ? "healthy" : "unknown"}
              label={feedQuery.isError ? "Refresh failed" : feedQuery.isFetching ? "Refreshing" : "Polling / 15s"}
              size="sm"
            />

            <span>
              Last event {formatFeedTime(events[0]?.timestamp)}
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
          Could not refresh events. {feedQuery.data ? "Showing previously fetched records. " : ""}
          {feedQuery.error.message}
        </p>
      )}
      <p role="status">
        Last 24 hours; refreshes every 15 seconds. Scope and search apply to the loaded window.
        {feedQuery.data?.pagination.has_more ? " Showing the newest 500 records." : ` ${allEvents.length} records loaded.`}
      </p>

      {/* ===================================================
          Scope
          =================================================== */}

      <div className="events-page__scope">
        <Select
          label="Source"
          value={sourceFilter}
          onChange={(event) =>
            setSourceFilter(
              event.target.value,
            )
          }
          options={scopeOptions(allEvents.map((event) => event.source), "All sources")}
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
          options={scopeOptions(allEvents.map((event) => event.resource), "All resources")}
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
            scopeOptions(allEvents.map((event) => event.environment), "All environments")
          }
          selectSize="sm"
        />

        <div className="events-page__scope-count">
          <Radio
            size={14}
            strokeWidth={1.8}
            aria-hidden="true"
          />

          <span>
            Events
          </span>

          <strong>
            {events.length}
          </strong>
        </div>
      </div>


      {/* ===================================================
          Event Stream
          =================================================== */}

      <ContentSection
        title="Event Stream"
        description="Operational events ordered by occurrence time."
      >
        <EventStream
          events={events}
          loading={feedQuery.isPending}
          onEventSelect={
            setSelectedEvent
          }
        />
      </ContentSection>


      {/* ===================================================
          Event Summary
          =================================================== */}

      <ContentSection>
        <ContentGrid columns={12}>

          <Card className="content-span-7">
            <CardHeader
              title="Event Coverage"
              description="Coverage of the scoped, loaded records; not total infrastructure coverage."
              icon={
                <Activity
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <div className="events-page__coverage">
                <div>
                  <span>
                    Events
                  </span>

                  <strong>
                    {events.length}
                  </strong>
                </div>

                <div>
                  <span>
                    Resources
                  </span>

                  <strong>
                    {uniqueCount(events.map((event) => event.resource))}
                  </strong>
                </div>

                <div>
                  <span>
                    Sources
                  </span>

                  <strong>
                    {uniqueCount(events.map((event) => event.source))}
                  </strong>
                </div>

                <div>
                  <span>
                    Critical
                  </span>

                  <strong>
                    {events.filter((event) => event.severity === "critical").length}
                  </strong>
                </div>

                <div>
                  <span>
                    Warnings
                  </span>

                  <strong>
                    {events.filter((event) => event.severity === "warning").length}
                  </strong>
                </div>

                <div>
                  <span>
                    Last Event
                  </span>

                  <strong>
                    {formatFeedTime(events[0]?.timestamp)}
                  </strong>
                </div>
              </div>
            </CardContent>
          </Card>


          <Card className="content-span-5">
            <CardHeader
              title="Event Correlation"
              description="Events associated with incidents and operational findings."
              icon={
                <CircleAlert
                  size={16}
                  strokeWidth={1.8}
                />
              }
            />

            <CardContent>
              <EmptyState
                title="Correlation data not connected"
                description="Incident, anomaly, and resource correlations will appear here when event intelligence is available."
                icon={
                  <CircleAlert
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
          Event Detail
          =================================================== */}

      <DetailDrawer
        open={
          selectedEvent !== null
        }
        title={
          selectedEvent?.title ??
          "Event"
        }
        description={
          selectedEvent?.description
        }
        eyebrow="Observability Event"
        status={
          selectedEvent ? (
            <StatusBadge
              status={
                selectedEvent.status ??
                (
                  selectedEvent.severity ===
                    "critical"
                    ? "critical"
                    : selectedEvent.severity ===
                        "warning"
                      ? "warning"
                      : selectedEvent.severity ===
                          "info"
                        ? "info"
                        : "unknown"
                )
              }
              label={
                selectedEvent.severity
              }
              size="sm"
            />
          ) : undefined
        }
        size="lg"
        onClose={() =>
          setSelectedEvent(
            null,
          )
        }
      >
        {selectedEvent && (
          <div className="events-page__detail">

            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Event
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Timestamp
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedEvent.timestamp}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.type ??
                    "Other"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Reason
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.reason ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Resource
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.resource ??
                    "--"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Source
                </span>

                <span className="detail-drawer__field-value">
                  {selectedEvent.source ??
                    "--"}
                </span>
              </div>
            </div>


            {selectedEvent.metadata &&
              Object.keys(
                selectedEvent.metadata,
              ).length > 0 && (
              <div className="detail-drawer__section">
                <h3 className="detail-drawer__section-title">
                  Metadata
                </h3>

                {Object.entries(
                  selectedEvent.metadata,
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


export default EventsPage;
