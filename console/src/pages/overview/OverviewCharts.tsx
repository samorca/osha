import { useMemo } from "react";
import { Activity, BrainCircuit, Network, Siren, Wrench } from "lucide-react";

import DistributionChart from "@/components/charts/DistributionChart";
import GaugeChart from "@/components/charts/GaugeChart";
import TimeSeriesChart from "@/components/charts/TimeSeriesChart";
import { ContentGrid, ContentSection } from "@/components/layout/ContentArea";
import Card, { CardContent, CardHeader } from "@/components/ui/Card";
import EmptyState from "@/components/ui/EmptyState";
import type { Incident, Model, RemediationPlan, TelemetryRecord } from "@/types/api";

import { metricHistory, type MetricSeriesDefinition } from "./metrics";

const UTILIZATION: MetricSeriesDefinition[] = [
  { key: "cpu", metric: "system.cpu.utilization", aggregate: "mean" },
  { key: "memory", metric: "system.memory.utilization", aggregate: "mean" },
  { key: "storage", metric: "system.filesystem.utilization", aggregate: "mean" },
];
const NETWORK: MetricSeriesDefinition[] = [
  { key: "receive", metric: "system.network.io.receive.rate", aggregate: "sum", divisor: 1024 ** 2 },
  { key: "transmit", metric: "system.network.io.transmit.rate", aggregate: "sum", divisor: 1024 ** 2 },
];
const FAMILIES = [
  ["event", "Event classification"],
  ["anomaly", "Anomaly detection"],
  ["incident_root_cause", "Root-cause analysis"],
  ["decision_policy_risk", "Decision risk"],
  ["remediation_recommendation", "Remediation"],
  ["capacity_forecasting", "Capacity forecasting"],
] as const;
const ACTIVE_STATUSES = new Set(["open", "investigating", "mitigated"]);

interface OverviewChartsProps {
  records: TelemetryRecord[];
  models?: Model[];
  incidents?: Incident[];
  plans?: RemediationPlan[];
  telemetryLoading: boolean;
  telemetryError: boolean;
  modelError: boolean;
  incidentError: boolean;
  remediationError: boolean;
}

export default function OverviewCharts({
  records,
  models,
  incidents,
  plans,
  telemetryLoading,
  telemetryError,
  modelError,
  incidentError,
  remediationError,
}: OverviewChartsProps) {
  const utilization = useMemo(() => metricHistory(records, UTILIZATION), [records]);
  const network = useMemo(() => metricHistory(records, NETWORK), [records]);
  const families = FAMILIES.map(([family, label]) => ({
    label,
    count: models?.filter((model) => model.family === family).length ?? 0,
  }));
  const coveredFamilies = families.filter((family) => family.count > 0).length;
  const maximumFamilyCount = Math.max(1, ...families.map((family) => family.count));
  const severity = [
    { label: "Critical", color: "var(--color-critical)" },
    { label: "High", color: "var(--color-warning)" },
    { label: "Medium", color: "var(--color-info)" },
    { label: "Low", color: "var(--color-success)" },
    { label: "Info / other", color: "var(--color-unknown)" },
  ].map((item) => ({
    ...item,
    value: (incidents ?? []).filter((incident) => {
      const level = incident.severity.toLowerCase();
      return ACTIVE_STATUSES.has(incident.status.toLowerCase()) && (
        item.label === "Info / other"
          ? !["critical", "high", "medium", "low"].includes(level)
          : level === item.label.toLowerCase()
      );
    }).length,
  }));
  const planStates = [
    { label: "Awaiting approval", statuses: ["pending_approval"], color: "var(--color-warning)" },
    { label: "Executing", statuses: ["executing"], color: "var(--color-info)" },
    { label: "Completed", statuses: ["completed"], color: "var(--color-success)" },
    { label: "Failed", statuses: ["failed"], color: "var(--color-critical)" },
    { label: "Other states", statuses: [], color: "var(--color-unknown)" },
  ].map((item) => ({
    ...item,
    value: (plans ?? []).filter((plan) =>
      item.statuses.length
        ? item.statuses.includes(plan.status)
        : !["pending_approval", "executing", "completed", "failed"].includes(plan.status),
    ).length,
  }));
  const telemetryEmpty = (
    <EmptyState
      title={telemetryError ? "Telemetry unavailable" : telemetryLoading ? "Loading samples" : "No samples in this range"}
      description="Charts use persisted Linux collector samples; missing readings are not replaced with zeros."
      compact
    />
  );

  return (
    <>
      <ContentSection title="Telemetry trends">
        <ContentGrid columns={12}>
          <Card className="content-span-7 overview-page__chart-card">
            <CardHeader
              title="CPU, memory & storage"
              description="Per-minute host averages from returned collector samples."
              icon={<Activity size={17} aria-hidden="true" />}
            />
            <CardContent>
              <p className="overview-page__chart-description">Per-minute host averages of returned CPU, memory and filesystem samples.</p>
              <div className="overview-page__chart-legend">
                <span style={{ color: "var(--chart-primary)" }}>CPU</span>
                <span style={{ color: "var(--color-success)" }}>Memory</span>
                <span style={{ color: "var(--color-warning)" }}>Storage</span>
              </div>
              <TimeSeriesChart
                data={utilization}
                height={235}
                yDomain={[0, 100]}
                yUnit="%"
                series={[
                  { key: "cpu", name: "CPU", unit: "%", color: "var(--chart-primary)" },
                  { key: "memory", name: "Memory", unit: "%", color: "var(--color-success)" },
                  { key: "storage", name: "Storage", unit: "%", color: "var(--color-warning)" },
                ]}
                emptyState={telemetryEmpty}
              />
            </CardContent>
          </Card>
          <Card className="content-span-5 overview-page__chart-card">
            <CardHeader
              title="Network throughput"
              description="Combined interface rates across reporting hosts."
              icon={<Network size={17} aria-hidden="true" />}
            />
            <CardContent>
              <p className="overview-page__chart-description">Interface rates combined across hosts, in MiB per second.</p>
              <div className="overview-page__chart-legend">
                <span style={{ color: "var(--chart-primary)" }}>Receive</span>
                <span style={{ color: "var(--color-success)" }}>Transmit</span>
              </div>
              <TimeSeriesChart
                data={network}
                height={235}
                yDomain={[0, "auto"]}
                yUnit=" MiB/s"
                series={[
                  { key: "receive", name: "Receive", unit: "MiB/s", color: "var(--chart-primary)" },
                  { key: "transmit", name: "Transmit", unit: "MiB/s", color: "var(--color-success)" },
                ]}
                emptyState={telemetryEmpty}
              />
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>
      <ContentSection title="Models, incidents & response">
        <ContentGrid columns={12}>
          <Card className="content-span-4">
            <CardHeader
              title="Model family coverage"
              description="Registered families, not model accuracy or evaluation results."
              icon={<BrainCircuit size={17} aria-hidden="true" />}
            />
            <CardContent>
              <p className="overview-page__chart-description">Registered model versions by family. Coverage is not an accuracy score.</p>
              {models ? (
                <>
                  <GaugeChart
                    value={coveredFamilies}
                    max={FAMILIES.length}
                    label="Discovered model families"
                    description={`${coveredFamilies} of ${FAMILIES.length} families represented${modelError ? " (cached inventory)" : ""}`}
                    status={modelError ? "warning" : coveredFamilies === FAMILIES.length ? "normal" : "warning"}
                    size="sm"
                  />
                  <ul className="overview-page__family-list">
                    {families.map((family) => (
                      <li key={family.label}>
                        <span>{family.label}</span>
                        <div className="overview-page__family-track" aria-hidden="true">
                          <span style={{ width: `${family.count / maximumFamilyCount * 100}%` }} />
                        </div>
                        <strong>{family.count}</strong>
                      </li>
                    ))}
                  </ul>
                </>
              ) : <EmptyState title={modelError ? "Model inventory unavailable" : "Loading model inventory"} compact />}
            </CardContent>
          </Card>
          <Card className="content-span-4">
            <CardHeader
              title="Active incident severity"
              description="Open, investigating and mitigated incidents in the loaded feed."
              icon={<Siren size={17} aria-hidden="true" />}
            />
            <CardContent>
              <p className="overview-page__chart-description">Open, investigating and mitigated incidents in the loaded feed.</p>
              <DistributionChart
                data={incidents ? severity : []}
                height={260}
                valueLabel="Active incidents"
                emptyState={<EmptyState title={incidents ? "No active incidents reported" : incidentError ? "Incident feed unavailable" : "Loading incidents"} compact />}
              />
            </CardContent>
          </Card>
          <Card className="content-span-4">
            <CardHeader
              title="Remediation pipeline"
              description="Reported plan states; completion does not prove a successful live action."
              icon={<Wrench size={17} aria-hidden="true" />}
            />
            <CardContent>
              <p className="overview-page__chart-description">Plan states only. Completion does not prove a successful live action.</p>
              <DistributionChart
                data={plans ? planStates : []}
                height={260}
                valueLabel="Plans"
                emptyState={<EmptyState title={plans ? "No remediation plans reported" : remediationError ? "Remediation feed unavailable" : "Loading remediation"} compact />}
              />
            </CardContent>
          </Card>
        </ContentGrid>
      </ContentSection>
    </>
  );
}
