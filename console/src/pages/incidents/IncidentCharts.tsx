import { useState } from "react";
import { Activity, BrainCircuit, Siren } from "lucide-react";
import { Link } from "react-router-dom";

import DistributionChart from "@/components/charts/DistributionChart";
import GaugeChart from "@/components/charts/GaugeChart";
import TimeSeriesChart from "@/components/charts/TimeSeriesChart";
import { ContentGrid, ContentSection } from "@/components/layout/ContentArea";
import Card, { CardContent, CardHeader } from "@/components/ui/Card";
import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import type { IncidentSummary } from "@/features/incidents/explorer/components/IncidentExplorer";
import type { Model } from "@/types/api";

import { incidentReadings, type IncidentChartHours } from "./metrics";

interface IncidentChartsProps {
  incidents?: IncidentSummary[];
  models?: Model[];
  observedAt: number;
  incidentError: boolean;
  modelError: boolean;
  truncated: boolean;
}

export default function IncidentCharts({
  incidents,
  models,
  observedAt,
  incidentError,
  modelError,
  truncated,
}: IncidentChartsProps) {
  const [hours, setHours] = useState<IncidentChartHours>(24);
  const readings = incidents ? incidentReadings(incidents, hours, observedAt) : undefined;
  const readyModels = models?.filter((model) => model.loaded && model.ready).length ?? 0;
  const families = Array.from(new Set(models?.map((model) => model.family))).sort();
  const severity = readings ? [
    { label: "Critical", value: readings.severity.critical, color: "var(--color-critical)" },
    { label: "High", value: readings.severity.high, color: "var(--color-warning)" },
    { label: "Medium", value: readings.severity.medium, color: "var(--color-info)" },
    { label: "Low", value: readings.severity.low, color: "var(--color-success)" },
    { label: "Info / unknown", value: readings.severity.info + readings.severity.unknown, color: "var(--color-unknown)" },
  ] : [];

  return (
    <ContentSection title="Live incident readings">
      <div className="incidents-page__chart-toolbar">
        <p role="status">
          {incidentError
            ? readings ? "Incident refresh failed; showing cached readings." : "Incident readings unavailable."
            : readings
              ? `${readings.total} arrivals in the last ${hours}h. Refreshes every 30 seconds.`
              : "Loading incident readings..."}
          {" "}Environment and service scope apply; queue filters are independent.
        </p>
        <Select
          label="Incident chart range"
          value={String(hours)}
          onChange={(event) => {
            const value = Number(event.target.value);
            if (value === 1 || value === 6 || value === 24) setHours(value);
          }}
          options={[
            { value: "1", label: "Last hour" },
            { value: "6", label: "Last 6 hours" },
            { value: "24", label: "Last 24 hours" },
          ]}
          selectSize="sm"
        />
      </div>
      {truncated && <p role="status">A feed is truncated. Charts and readiness cover only returned records; counts may be incomplete.</p>}
      <ContentGrid columns={12}>
        <Card className="content-span-6">
          <CardHeader title="Incident arrivals" icon={<Activity size={17} aria-hidden="true" />} />
          <CardContent>
            <p className="incidents-page__chart-note">
              New incidents per {hours === 1 ? "5 minutes" : hours === 6 ? "30 minutes" : "hour"}.
              {" "}This is arrival history, not historical active-incident counts.
            </p>
            <TimeSeriesChart
              data={readings?.arrivals ?? []}
              series={[{ key: "created", name: "New incidents", color: "var(--chart-primary)" }]}
              yDomain={[0, "auto"]}
              height={235}
              emptyState={<EmptyState title={incidentError ? "Incident readings unavailable" : "Loading incident readings"} compact />}
            />
          </CardContent>
        </Card>
        <Card className="content-span-3">
          <CardHeader title="Arrival severity" icon={<Siren size={17} aria-hidden="true" />} />
          <CardContent>
            <DistributionChart
              data={severity}
              valueLabel="Incidents"
              emptyState={<EmptyState title={!readings ? incidentError ? "Incident readings unavailable" : "Loading incidents" : "0 incidents in this range"} compact />}
            />
          </CardContent>
        </Card>
        <Card className="content-span-3">
          <CardHeader title="Model readiness" icon={<BrainCircuit size={17} aria-hidden="true" />} />
          <CardContent>
            <GaugeChart
              value={models ? readyModels : null}
              max={Math.max(1, models?.length ?? 0)}
              label="Loaded and ready"
              description={models ? `${readyModels} of ${models.length} registered versions` : "Model inventory unavailable"}
              status={modelError ? "warning" : !models?.length ? "unknown" : readyModels === models.length ? "normal" : "warning"}
              size="sm"
            />
            {modelError && <p role="status">Model inventory refresh failed{models ? "; showing cached readiness" : ""}.</p>}
            <ul className="incidents-page__model-families">
              {families.map((family) => {
                const versions = (models ?? []).filter((model) => model.family === family);
                return (
                  <li key={family}>
                    <span>{family.replaceAll("_", " ")}</span>
                    <strong>{versions.filter((model) => model.loaded && model.ready).length}/{versions.length}</strong>
                  </li>
                );
              })}
            </ul>
            <p className="incidents-page__chart-note">Readiness is not model accuracy.</p>
            <Link to="/models">Open model inventory</Link>
          </CardContent>
        </Card>
      </ContentGrid>
    </ContentSection>
  );
}
