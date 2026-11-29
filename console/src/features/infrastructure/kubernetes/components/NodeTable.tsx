import {
  ChevronRight,
  Cpu,
  HardDrive,
  MemoryStick,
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

import "./NodeTable.css";


/* =========================================================
   OSHA Console
   Kubernetes Node Table
   ========================================================= */

export interface KubernetesNode {
  id: string;

  name: string;

  status?: string;

  operationalStatus?: OperationalStatus;

  roles?: string[];

  version?: string;

  cpuPercent?: number | null;

  memoryPercent?: number | null;

  storagePercent?: number | null;

  pods?: number | null;

  podCapacity?: number | null;

  age?: string;

  updatedAt?: string;

  relativeTime?: string;
}


export interface NodeTableProps {
  nodes?: KubernetesNode[];

  loading?: boolean;

  compact?: boolean;

  onNodeSelect?: (
    node: KubernetesNode,
  ) => void;

  className?: string;
}


/* =========================================================
   Helpers
   ========================================================= */

function percentageValue(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null ||
    !Number.isFinite(value)
  ) {
    return "--";
  }

  return `${new Intl.NumberFormat(
    undefined,
    {
      maximumFractionDigits: 1,
    },
  ).format(value)}%`;
}


function numberValue(
  value?: number | null,
): string {
  if (
    value === undefined ||
    value === null
  ) {
    return "--";
  }

  return new Intl.NumberFormat(
    undefined,
  ).format(value);
}


function podValue(
  current?: number | null,
  capacity?: number | null,
): string {
  if (
    current === undefined ||
    current === null
  ) {
    return "--";
  }

  if (
    capacity === undefined ||
    capacity === null
  ) {
    return numberValue(
      current,
    );
  }

  return `${numberValue(
    current,
  )}/${numberValue(
    capacity,
  )}`;
}


/* =========================================================
   Skeleton Row
   ========================================================= */

function NodeSkeletonRow() {
  return (
    <TableRow>
      {Array.from({
        length: 10,
      }).map((_, index) => (
        <TableCell
          key={index}
        >
          <div
            className={[
              "node-table__skeleton",
              index === 0
                ? "node-table__skeleton--name"
                : "node-table__skeleton--cell",
            ].join(" ")}
            aria-hidden="true"
          />
        </TableCell>
      ))}
    </TableRow>
  );
}


/* =========================================================
   NodeTable
   ========================================================= */

export function NodeTable({
  nodes = [],
  loading = false,
  compact = false,
  onNodeSelect,
  className,
}: NodeTableProps) {
  const classes = [
    "node-table",
  ];

  if (className) {
    classes.push(className);
  }


  return (
    <div className={classes.join(" ")}>
      <Table
        density={
          compact
            ? "compact"
            : "default"
        }
        hoverable
      >
        <TableHead>
          <TableRow>
            <TableHeaderCell>
              Node
            </TableHeaderCell>

            <TableHeaderCell>
              Status
            </TableHeaderCell>

            <TableHeaderCell>
              Roles
            </TableHeaderCell>

            <TableHeaderCell>
              Version
            </TableHeaderCell>

            <TableHeaderCell align="right">
              CPU
            </TableHeaderCell>

            <TableHeaderCell align="right">
              Memory
            </TableHeaderCell>

            <TableHeaderCell align="right">
              Storage
            </TableHeaderCell>

            <TableHeaderCell align="right">
              Pods
            </TableHeaderCell>

            <TableHeaderCell>
              Age
            </TableHeaderCell>

            <TableHeaderCell
              aria-label="Open node"
              className="node-table__open-header"
            >
              <span className="sr-only">
                Open node
              </span>
            </TableHeaderCell>
          </TableRow>
        </TableHead>


        <TableBody>
          {loading ? (
            Array.from({
              length: 6,
            }).map((_, index) => (
              <NodeSkeletonRow
                key={index}
              />
            ))
          ) : nodes.length === 0 ? (
            <TableEmpty
              colSpan={10}
              title="No Kubernetes nodes"
              description="Cluster nodes will appear here when Kubernetes data is available."
            />
          ) : (
            nodes.map((node) => {
              const status =
                node.operationalStatus ??
                normalizeOperationalStatus(
                  node.status,
                );


              return (
                <TableRow
                  key={node.id}
                  clickable={
                    Boolean(
                      onNodeSelect,
                    )
                  }
                  className="node-table__row"
                  onClick={() =>
                    onNodeSelect?.(
                      node,
                    )
                  }
                >

                  {/* ----------------------------------------
                      Node
                      ---------------------------------------- */}

                  <TableCell>
                    <div className="node-table__node">
                      <div
                        className="node-table__node-icon"
                        aria-hidden="true"
                      >
                        <Server
                          size={15}
                          strokeWidth={1.8}
                        />
                      </div>

                      <div className="node-table__node-copy">
                        <span className="node-table__node-name">
                          {node.name}
                        </span>

                        <span className="node-table__node-id">
                          {node.id}
                        </span>
                      </div>
                    </div>
                  </TableCell>


                  {/* ----------------------------------------
                      Status
                      ---------------------------------------- */}

                  <TableCell>
                    <StatusBadge
                      status={status}
                      label={
                        node.status ??
                        undefined
                      }
                      size="sm"
                    />
                  </TableCell>


                  {/* ----------------------------------------
                      Roles
                      ---------------------------------------- */}

                  <TableCell>
                    <div className="node-table__roles">
                      {node.roles &&
                      node.roles.length > 0 ? (
                        node.roles.map(
                          (role) => (
                            <span
                              key={role}
                              className="node-table__role"
                            >
                              {role}
                            </span>
                          ),
                        )
                      ) : (
                        <span className="node-table__muted">
                          --
                        </span>
                      )}
                    </div>
                  </TableCell>


                  {/* ----------------------------------------
                      Kubernetes Version
                      ---------------------------------------- */}

                  <TableCell mono>
                    {node.version ??
                      "--"}
                  </TableCell>


                  {/* ----------------------------------------
                      CPU
                      ---------------------------------------- */}

                  <TableCell
                    align="right"
                    mono
                  >
                    <span className="node-table__metric">
                      <Cpu
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      {percentageValue(
                        node.cpuPercent,
                      )}
                    </span>
                  </TableCell>


                  {/* ----------------------------------------
                      Memory
                      ---------------------------------------- */}

                  <TableCell
                    align="right"
                    mono
                  >
                    <span className="node-table__metric">
                      <MemoryStick
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      {percentageValue(
                        node.memoryPercent,
                      )}
                    </span>
                  </TableCell>


                  {/* ----------------------------------------
                      Storage
                      ---------------------------------------- */}

                  <TableCell
                    align="right"
                    mono
                  >
                    <span className="node-table__metric">
                      <HardDrive
                        size={12}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />

                      {percentageValue(
                        node.storagePercent,
                      )}
                    </span>
                  </TableCell>


                  {/* ----------------------------------------
                      Pods
                      ---------------------------------------- */}

                  <TableCell
                    align="right"
                    mono
                  >
                    {podValue(
                      node.pods,
                      node.podCapacity,
                    )}
                  </TableCell>


                  {/* ----------------------------------------
                      Age
                      ---------------------------------------- */}

                  <TableCell muted>
                    {node.age ??
                      node.relativeTime ??
                      node.updatedAt ??
                      "--"}
                  </TableCell>


                  {/* ----------------------------------------
                      Open
                      ---------------------------------------- */}

                  <TableCell
                    align="right"
                    className="node-table__open-cell"
                  >
                    {onNodeSelect && (
                      <button
                        type="button"
                        className="node-table__open"
                        aria-label={
                          `Open ${node.name}`
                        }
                        onClick={(
                          event,
                        ) => {
                          event.stopPropagation();

                          onNodeSelect(
                            node,
                          );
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


      {!loading &&
        nodes.length === 0 && (
          <div className="node-table__mobile-empty">
            <EmptyState
              title="No Kubernetes nodes"
              description="Cluster nodes will appear here when Kubernetes data is available."
              icon={
                <Server
                  size={24}
                  strokeWidth={1.8}
                />
              }
              compact
            />
          </div>
        )}
    </div>
  );
}


export default NodeTable;
