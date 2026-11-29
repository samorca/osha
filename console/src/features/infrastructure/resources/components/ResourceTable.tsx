import {
  ChevronRight,
  Cpu,
  HardDrive,
  MemoryStick,
  Network,
  Server,
} from "lucide-react";

import {
  Link,
} from "react-router-dom";

import {
  resourceRoute,
} from "@/app/routes";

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

import "./ResourceTable.css";


/* =========================================================
   OSHA Console
   Infrastructure Resource Table
   ========================================================= */

export interface InfrastructureResource {
  id: string;

  name: string;

  type: string;

  source?: string;

  namespace?: string;

  environment?: string;

  status?: string;

  operationalStatus?: OperationalStatus;

  cpuPercent?: number | null;

  memoryPercent?: number | null;

  storagePercent?: number | null;

  network?: string | null;

  updatedAt?: string;

  relativeTime?: string;
}


export interface ResourceTableProps {
  resources?: InfrastructureResource[];

  loading?: boolean;

  compact?: boolean;

  showEnvironment?: boolean;

  environmentLabel?: string;

  showSource?: boolean;

  showMetrics?: boolean;

  emptyTitle?: string;

  emptyDescription?: string;

  className?: string;
}


/* =========================================================
   Value Helpers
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


/* =========================================================
   Loading Row
   ========================================================= */

function ResourceSkeletonRow({
  columns,
}: {
  columns: number;
}) {
  return (
    <TableRow>
      {Array.from({
        length: columns,
      }).map((_, index) => (
        <TableCell
          key={index}
        >
          <div
            className={[
              "resource-table__skeleton",
              index === 0
                ? "resource-table__skeleton--name"
                : "resource-table__skeleton--cell",
            ].join(" ")}
            aria-hidden="true"
          />
        </TableCell>
      ))}
    </TableRow>
  );
}


/* =========================================================
   Resource Table
   ========================================================= */

export function ResourceTable({
  resources = [],
  loading = false,
  compact = false,
  showEnvironment = true,
  environmentLabel = "Environment",
  showSource = true,
  showMetrics = true,
  emptyTitle = "No infrastructure resources",
  emptyDescription = "Discovered resources will appear here when infrastructure data is available.",
  className,
}: ResourceTableProps) {
  const classes = [
    "resource-table",
  ];

  if (className) {
    classes.push(className);
  }


  const visibleColumnCount =
    4 +
    (showMetrics ? 3 : 0) +
    (showSource ? 1 : 0) +
    (showEnvironment ? 1 : 0);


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
              Resource
            </TableHeaderCell>

            <TableHeaderCell>
              Type
            </TableHeaderCell>

            {showSource && (
              <TableHeaderCell>
                Source
              </TableHeaderCell>
            )}

            {showEnvironment && (
              <TableHeaderCell>
                {environmentLabel}
              </TableHeaderCell>
            )}

            <TableHeaderCell>
              Status
            </TableHeaderCell>

            {showMetrics && (
              <TableHeaderCell align="right">
                CPU
              </TableHeaderCell>
            )}

            {showMetrics && (
              <TableHeaderCell align="right">
                Memory
              </TableHeaderCell>
            )}

            {showMetrics && (
              <TableHeaderCell align="right">
                Storage
              </TableHeaderCell>
            )}

            <TableHeaderCell>
              Updated
            </TableHeaderCell>

            <TableHeaderCell
              aria-label="Open"
              className="resource-table__open-header"
            >
              <span className="sr-only">
                Open resource
              </span>
            </TableHeaderCell>
          </TableRow>
        </TableHead>


        <TableBody>
          {loading ? (
            Array.from({
              length: 6,
            }).map((_, index) => (
              <ResourceSkeletonRow
                key={index}
                columns={
                  visibleColumnCount + 1
                }
              />
            ))
          ) : resources.length === 0 ? (
            <TableEmpty
              colSpan={
                visibleColumnCount + 1
              }
              title={emptyTitle}
              description={emptyDescription}
            />
          ) : (
            resources.map((resource) => {
              const status =
                resource.operationalStatus ??
                normalizeOperationalStatus(
                  resource.status,
                );


              return (
                <TableRow
                  key={resource.id}
                  className="resource-table__row"
                >
                  {/* ----------------------------------------
                      Resource
                      ---------------------------------------- */}

                  <TableCell>
                    <Link
                      to={
                        resourceRoute(
                          resource.id,
                        )
                      }
                      className="resource-table__resource"
                    >
                      <div className="resource-table__resource-icon">
                        <Server
                          size={15}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />
                      </div>

                      <div className="resource-table__resource-copy">
                        <span className="resource-table__resource-name">
                          {resource.name}
                        </span>

                        <span className="resource-table__resource-id">
                          {resource.id}
                        </span>
                      </div>
                    </Link>
                  </TableCell>


                  {/* ----------------------------------------
                      Type
                      ---------------------------------------- */}

                  <TableCell>
                    <span className="resource-table__type">
                      {resource.type}
                    </span>
                  </TableCell>


                  {/* ----------------------------------------
                      Source
                      ---------------------------------------- */}

                  {showSource && (
                    <TableCell muted>
                      {resource.source ??
                        "--"}
                    </TableCell>
                  )}


                  {/* ----------------------------------------
                      Environment
                      ---------------------------------------- */}

                  {showEnvironment && (
                    <TableCell muted>
                      {resource.namespace ??
                        resource.environment ??
                        "--"}
                    </TableCell>
                  )}


                  {/* ----------------------------------------
                      Status
                      ---------------------------------------- */}

                  <TableCell>
                    <StatusBadge
                      status={status}
                      label={
                        resource.status ??
                        undefined
                      }
                      size="sm"
                    />
                  </TableCell>


                  {/* ----------------------------------------
                      CPU
                      ---------------------------------------- */}

                  {showMetrics && (
                    <TableCell
                      align="right"
                      mono
                    >
                      <span className="resource-table__metric">
                        <Cpu
                          size={12}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        {percentageValue(
                          resource.cpuPercent,
                        )}
                      </span>
                    </TableCell>
                  )}


                  {/* ----------------------------------------
                      Memory
                      ---------------------------------------- */}

                  {showMetrics && (
                    <TableCell
                      align="right"
                      mono
                    >
                      <span className="resource-table__metric">
                        <MemoryStick
                          size={12}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        {percentageValue(
                          resource.memoryPercent,
                        )}
                      </span>
                    </TableCell>
                  )}


                  {/* ----------------------------------------
                      Storage
                      ---------------------------------------- */}

                  {showMetrics && (
                    <TableCell
                      align="right"
                      mono
                    >
                      <span className="resource-table__metric">
                        <HardDrive
                          size={12}
                          strokeWidth={1.8}
                          aria-hidden="true"
                        />

                        {percentageValue(
                          resource.storagePercent,
                        )}
                      </span>
                    </TableCell>
                  )}


                  {/* ----------------------------------------
                      Updated
                      ---------------------------------------- */}

                  <TableCell muted>
                    {resource.relativeTime ??
                      resource.updatedAt ??
                      "--"}
                  </TableCell>


                  {/* ----------------------------------------
                      Open
                      ---------------------------------------- */}

                  <TableCell
                    align="right"
                    className="resource-table__open-cell"
                  >
                    <Link
                      to={
                        resourceRoute(
                          resource.id,
                        )
                      }
                      className="resource-table__open"
                      aria-label={
                        `Open ${resource.name}`
                      }
                    >
                      <ChevronRight
                        size={15}
                        strokeWidth={1.8}
                        aria-hidden="true"
                      />
                    </Link>
                  </TableCell>
                </TableRow>
              );
            })
          )}
        </TableBody>
      </Table>


      {!loading &&
        resources.length === 0 && (
          <div className="resource-table__mobile-empty">
            <EmptyState
              title={emptyTitle}
              description={
                emptyDescription
              }
              icon={
                <Network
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


export default ResourceTable;
