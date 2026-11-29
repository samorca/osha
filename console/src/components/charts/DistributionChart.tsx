import type {
  ReactNode,
} from "react";

export interface DistributionDatum {
  label: string;
  value: number;
  color?: string;
}

export interface DistributionChartProps {
  data: DistributionDatum[];
  height?: number;
  valueLabel?: string;
  showYAxis?: boolean;
  emptyState?: ReactNode;
}

export function DistributionChart({
  data,
  height = 220,
  valueLabel = "Items",
  emptyState,
}: DistributionChartProps) {
  const visibleData = data.filter(
    (item) => Number.isFinite(item.value) && item.value > 0,
  );
  const total = visibleData.reduce((sum, item) => sum + item.value, 0);
  const categoryLabel =
    visibleData.length === 1 ? "category" : "categories";

  if (total === 0) {
    return <>{emptyState}</>;
  }

  return (
    <div
      className="distribution-chart"
      style={{ minHeight: height }}
      role="img"
      aria-label={`${total} ${valueLabel.toLowerCase()} across ${visibleData.length} ${categoryLabel}`}
    >
      <div className="distribution-chart__summary">
        <strong>{total}</strong>
        <span>{valueLabel}</span>
      </div>

      <div className="distribution-chart__bar" aria-hidden="true">
        {visibleData.map((item) => (
          <div
            key={item.label}
            className="distribution-chart__segment"
            style={{
              backgroundColor: item.color ?? "var(--color-info)",
              flexGrow: item.value,
            }}
            title={`${item.label}: ${item.value}`}
          />
        ))}
      </div>

      <ul className="distribution-chart__legend">
        {visibleData.map((item) => (
          <li key={item.label} className="distribution-chart__legend-item">
            <span
              className="distribution-chart__legend-marker"
              style={{ backgroundColor: item.color ?? "var(--color-info)" }}
              aria-hidden="true"
            />
            <span className="distribution-chart__legend-label">{item.label}</span>
            <strong className="distribution-chart__legend-value">{item.value}</strong>
          </li>
        ))}
      </ul>
    </div>
  );
}

export default DistributionChart;
