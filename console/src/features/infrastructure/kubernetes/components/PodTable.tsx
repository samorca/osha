import {
  Box,
  ChevronRight,
  Cpu,
  MemoryStick,
  RotateCcw,
  Server,
} from "lucide-react";

import EmptyState from "@/components/ui/EmptyState";

import StatusBadge, {
  normalizeOperationalStatus,
} from "@/components/ui/StatusBadge";

import {
  Table,
  TableBody,
  TableCell,
  TableEmpty,
  TableHead,
  TableHeaderCell,
  TableRow,
} from "@/components/ui/Table";

import type {
  OperationalStatus,
} from "@/components/ui/StatusBadge";

import "./PodTable.css";


export interface KubernetesPod {
  id: string;

  name: string;

  namespace?: string;

  status?: string;

  operationalStatus?: OperationalStatus;

  nodeName?: string | null;

  restarts?: number | null;

  cpuPercent?: number | null;

  memoryPercent?: number | null;

  age?: string;

  updatedAt?: string;

  relativeTime?: string;
}


export interface PodTableProps {
  pods?: KubernetesPod[];

  loading?: boolean;

  compact?: boolean;

  onPodSelect?: (
    pod: KubernetesPod,
  ) => void;

  className?: string;
}


function numberValue(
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
      maximumFractionDigits: 1,
    },
  ).format(value);
}


function percentageValue(
  value?: number | null,
): string {
  const formatted = numberValue(value);
  return formatted === "--"
    ? formatted
    : `${formatted}%`;
}


function PodSkeletonRow() {
  return (
    <TableRow>
      {Array.from({ length: 9 }).map((_, index) => (
        <TableCell key={index}>
          <div
            className={[
              "pod-table__skeleton",
              index === 0
                ? "pod-table__skeleton--name"
                : "pod-table__skeleton--cell",
            ].join(" ")}
            aria-hidden="true"
          />
        </TableCell>
      ))}
    </TableRow>
  );
}


export function PodTable({
  pods = [],
  loading = false,
  compact = false,
  onPodSelect,
  className,
}: PodTableProps) {
  const classes = ["pod-table"];

  if (className) {
    classes.push(className);
  }

  return (
    <div className={classes.join(" ")}>
      <Table
        density={compact ? "compact" : "default"}
        hoverable
        aria-label="Kubernetes pods"
      >
        <TableHead>
          <TableRow>
            <TableHeaderCell>Pod</TableHeaderCell>
            <TableHeaderCell>Namespace</TableHeaderCell>
            <TableHeaderCell>Status</TableHeaderCell>
            <TableHeaderCell>Node</TableHeaderCell>
            <TableHeaderCell align="right">Restarts</TableHeaderCell>
            <TableHeaderCell align="right">CPU</TableHeaderCell>
            <TableHeaderCell align="right">Memory</TableHeaderCell>
            <TableHeaderCell>Age</TableHeaderCell>
            <TableHeaderCell
              aria-label="Open pod"
              className="pod-table__open-header"
            >
              <span className="sr-only">Open pod</span>
            </TableHeaderCell>
          </TableRow>
        </TableHead>

        <TableBody>
          {loading ? (
            Array.from({ length: 6 }).map((_, index) => (
              <PodSkeletonRow key={index} />
            ))
          ) : pods.length === 0 ? (
            <TableEmpty
              colSpan={9}
              title="No Kubernetes pods"
              description="Pods will appear here when Kubernetes inventory is available."
            />
          ) : (
            pods.map((pod) => {
              const status =
                pod.operationalStatus ??
                normalizeOperationalStatus(pod.status);
              const hasRestarts =
                typeof pod.restarts === "number" &&
                Number.isFinite(pod.restarts);
              const hasRestartActivity =
                typeof pod.restarts === "number" &&
                Number.isFinite(pod.restarts) &&
                pod.restarts > 0;

              return (
                <TableRow
                  key={pod.id}
                  clickable={Boolean(onPodSelect)}
                  className="pod-table__row"
                  onClick={() => onPodSelect?.(pod)}
                >
                  <TableCell>
                    <div className="pod-table__pod">
                      <div
                        className="pod-table__pod-icon"
                        aria-hidden="true"
                      >
                        <Box size={15} strokeWidth={1.8} />
                      </div>
                      <div className="pod-table__pod-copy">
                        <span className="pod-table__pod-name">
                          {pod.name}
                        </span>
                        <span className="pod-table__pod-id">
                          {pod.id}
                        </span>
                      </div>
                    </div>
                  </TableCell>

                  <TableCell>
                    {pod.namespace ? (
                      <span className="pod-table__namespace">
                        {pod.namespace}
                      </span>
                    ) : (
                      <span className="pod-table__muted">--</span>
                    )}
                  </TableCell>

                  <TableCell>
                    <StatusBadge
                      status={status}
                      label={pod.status ?? undefined}
                      size="sm"
                    />
                  </TableCell>

                  <TableCell>
                    {pod.nodeName ? (
                      <span className="pod-table__node">
                        <Server
                          size={12}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                        {pod.nodeName}
                      </span>
                    ) : (
                      <span className="pod-table__muted">--</span>
                    )}
                  </TableCell>

                  <TableCell align="right" mono>
                    <span
                      className={[
                        "pod-table__restarts",
                        hasRestartActivity
                          ? "pod-table__restarts--present"
                          : "",
                      ].filter(Boolean).join(" ")}
                    >
                      <RotateCcw
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                      {hasRestarts ? numberValue(pod.restarts) : "--"}
                    </span>
                  </TableCell>

                  <TableCell align="right" mono>
                    <span className="pod-table__metric">
                      <Cpu
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                      {percentageValue(pod.cpuPercent)}
                    </span>
                  </TableCell>

                  <TableCell align="right" mono>
                    <span className="pod-table__metric">
                      <MemoryStick
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                      {percentageValue(pod.memoryPercent)}
                    </span>
                  </TableCell>

                  <TableCell muted>
                    {pod.age ?? pod.relativeTime ?? pod.updatedAt ?? "--"}
                  </TableCell>

                  <TableCell
                    align="right"
                    className="pod-table__open-cell"
                  >
                    {onPodSelect && (
                      <button
                        type="button"
                        className="pod-table__open"
                        aria-label={`Open ${pod.name}`}
                        onClick={(event) => {
                          event.stopPropagation();
                          onPodSelect(pod);
                        }}
                      >
                        <ChevronRight
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      </button>
                    )}
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>

      {!loading && pods.length === 0 && (
        <div className="pod-table__mobile-empty">
          <EmptyState
            title="No Kubernetes pods"
            description="Pods will appear here when Kubernetes inventory is available."
            icon={<Box size={24} strokeWidth={1.8} />}
            compact
          />
        </div>
      )}
    </div>
  );
}


export default PodTable;