import {
  Box,
  Boxes,
  Cloud,
  Cpu,
  Database,
  HardDrive,
  Network,
  RotateCcw,
  Server,
  Waypoints,
} from "lucide-react";

import {
  useEffect,
  useMemo,
  useState,
} from "react";

import TopologyGraph from "@/components/charts/TopologyGraph";

import DetailDrawer from "@/components/layout/DetailDrawer";

import Button from "@/components/ui/Button";
import EmptyState from "@/components/ui/EmptyState";
import Select from "@/components/ui/Select";
import StatusBadge from "@/components/ui/StatusBadge";

import type {
  TopologyEdge,
  TopologyNode,
  TopologyResourceType,
  TopologyStatus,
} from "@/components/charts/TopologyGraph";

import "./InfrastructureTopology.css";


/* =========================================================
   OSHA Console
   Infrastructure Topology
   ========================================================= */

export interface InfrastructureTopologyProps {
  nodes?: TopologyNode[];

  edges?: TopologyEdge[];

  initialTypeFilter?: string;

  loading?: boolean;

  height?: number | string;

  showToolbar?: boolean;

  showSummary?: boolean;

  className?: string;
}


/* =========================================================
   Filter Options
   ========================================================= */

const TYPE_OPTIONS = [
  {
    value: "all",
    label: "All resource types",
  },

  {
    value: "cloud",
    label: "Cloud",
  },

  {
    value: "cluster",
    label: "Cluster",
  },

  {
    value: "namespace",
    label: "Namespace",
  },

  {
    value: "node",
    label: "Node",
  },

  {
    value: "deployment",
    label: "Deployment",
  },

  {
    value: "host",
    label: "Host",
  },

  {
    value: "pod",
    label: "Pod",
  },

  {
    value: "container",
    label: "Container",
  },

  {
    value: "service",
    label: "Service",
  },

  {
    value: "ingress",
    label: "Ingress",
  },

  {
    value: "network",
    label: "Network",
  },

  {
    value: "storage",
    label: "Storage",
  },

  {
    value: "database",
    label: "Database",
  },

  {
    value: "gpu",
    label: "GPU",
  },
];


const STATUS_OPTIONS = [
  {
    value: "all",
    label: "All statuses",
  },

  {
    value: "healthy",
    label: "Healthy",
  },

  {
    value: "warning",
    label: "Warning",
  },

  {
    value: "critical",
    label: "Critical",
  },

  {
    value: "offline",
    label: "Offline",
  },

  {
    value: "unknown",
    label: "Unknown",
  },
];


/* =========================================================
   Resource Icon
   ========================================================= */

function getResourceIcon(
  type?: TopologyResourceType,
) {
  switch (type) {
    case "cloud":
      return Cloud;

    case "cluster":
      return Boxes;

    case "namespace":
    case "deployment":
      return Boxes;

    case "node":
    case "host":
      return Server;

    case "pod":
    case "container":
      return Box;

    case "network":
    case "ingress":
      return Network;

    case "storage":
      return HardDrive;

    case "database":
      return Database;

    case "gpu":
      return Cpu;

    case "service":
    case "resource":
    default:
      return Waypoints;
  }
}


/* =========================================================
   Status Mapping
   ========================================================= */

function mapTopologyStatus(
  status?: TopologyStatus,
) {
  switch (status) {
    case "healthy":
      return "healthy" as const;

    case "warning":
      return "warning" as const;

    case "critical":
      return "critical" as const;

    case "offline":
      return "offline" as const;

    case "unknown":
    default:
      return "unknown" as const;
  }
}


/* =========================================================
   InfrastructureTopology
   ========================================================= */

export function InfrastructureTopology({
  nodes = [],
  edges = [],
  initialTypeFilter = "all",
  loading = false,
  height = 620,
  showToolbar = true,
  showSummary = true,
  className,
}: InfrastructureTopologyProps) {
  const [typeFilter, setTypeFilter] =
    useState(() =>
      TYPE_OPTIONS.some(
        (option) => option.value === initialTypeFilter,
      )
        ? initialTypeFilter
        : "all",
    );

  const [statusFilter, setStatusFilter] =
    useState("all");

  const [
    selectedResource,
    setSelectedResource,
  ] = useState<TopologyNode | null>(
    null,
  );


  /* -------------------------------------------------------
     Filtering
     ------------------------------------------------------- */

  const filteredNodes =
    useMemo(() => {
      return nodes.filter(
        (node) => {
          const nodeType =
            node.data.resourceType ??
            "resource";

          const nodeStatus =
            node.data.status ??
            "unknown";


          const matchesType =
            typeFilter === "all" ||
            nodeType === typeFilter;


          const matchesStatus =
            statusFilter === "all" ||
            nodeStatus ===
              statusFilter;


          return (
            matchesType &&
            matchesStatus
          );
        },
      );
    }, [
      nodes,
      typeFilter,
      statusFilter,
    ]);


  const visibleNodeIds =
    useMemo(
      () =>
        new Set(
          filteredNodes.map(
            (node) =>
              node.id,
          ),
        ),
      [filteredNodes],
    );


  const filteredEdges =
    useMemo(
      () =>
        edges.filter(
          (edge) =>
            visibleNodeIds.has(
              edge.source,
            ) &&
            visibleNodeIds.has(
              edge.target,
            ),
        ),
      [
        edges,
        visibleNodeIds,
      ],
    );


  /* -------------------------------------------------------
     Counts
     ------------------------------------------------------- */

  const counts =
    useMemo(() => {
      const result = {
        total:
          filteredNodes.length,

        healthy: 0,

        warning: 0,

        critical: 0,

        offline: 0,

        unknown: 0,
      };


      for (
        const node
        of filteredNodes
      ) {
        const status =
          node.data.status ??
          "unknown";

        result[status] += 1;
      }


      return result;
    }, [filteredNodes]);


  const hasFilters =
    typeFilter !== "all" ||
    statusFilter !== "all";


  function clearFilters() {
    setTypeFilter("all");
    setStatusFilter("all");
  }


  /* -------------------------------------------------------
     Selected Resource
     ------------------------------------------------------- */

  const selectedData =
    selectedResource?.data;

  const SelectedIcon =
    getResourceIcon(
      selectedData?.resourceType,
    );

  useEffect(() => {
    setTypeFilter(
      TYPE_OPTIONS.some(
        (option) => option.value === initialTypeFilter,
      )
        ? initialTypeFilter
        : "all",
    );
  }, [initialTypeFilter]);


  /* -------------------------------------------------------
     Classes
     ------------------------------------------------------- */

  const classes = [
    "infrastructure-topology",
  ];

  if (className) {
    classes.push(className);
  }


  /* -------------------------------------------------------
     Render
     ------------------------------------------------------- */

  return (
    <section
      className={classes.join(" ")}
    >

      {/* ---------------------------------------------------
          Toolbar
          --------------------------------------------------- */}

      {showToolbar && (
        <div className="infrastructure-topology__toolbar">
          <div className="infrastructure-topology__toolbar-left">
            <Select
              aria-label="Topology resource type"
              value={typeFilter}
              onChange={(event) =>
                setTypeFilter(
                  event.target.value,
                )
              }
              options={
                TYPE_OPTIONS
              }
              selectSize="sm"
            />

            <Select
              aria-label="Topology resource status"
              value={statusFilter}
              onChange={(event) =>
                setStatusFilter(
                  event.target.value,
                )
              }
              options={
                STATUS_OPTIONS
              }
              selectSize="sm"
            />

            {hasFilters && (
              <Button
                variant="ghost"
                size="sm"
                leftIcon={
                  <RotateCcw
                    size={14}
                    strokeWidth={1.8}
                  />
                }
                onClick={
                  clearFilters
                }
              >
                Reset
              </Button>
            )}
          </div>

          <div className="infrastructure-topology__toolbar-right">
            <span>
              {nodes.length === 0
                ? "--"
                : `${filteredNodes.length} resources`}
            </span>

            <span>
              {edges.length === 0
                ? "--"
                : `${filteredEdges.length} relationships`}
            </span>
          </div>
        </div>
      )}


      {/* ---------------------------------------------------
          Summary
          --------------------------------------------------- */}

      {showSummary && (
        <div className="infrastructure-topology__summary">
          <div className="infrastructure-topology__summary-item">
            <span className="infrastructure-topology__summary-value">
              {nodes.length === 0
                ? "--"
                : counts.total}
            </span>

            <span className="infrastructure-topology__summary-label">
              Visible
            </span>
          </div>

          <div className="infrastructure-topology__summary-item infrastructure-topology__summary-item--healthy">
            <span className="infrastructure-topology__summary-value">
              {nodes.length === 0
                ? "--"
                : counts.healthy}
            </span>

            <span className="infrastructure-topology__summary-label">
              Healthy
            </span>
          </div>

          <div className="infrastructure-topology__summary-item infrastructure-topology__summary-item--warning">
            <span className="infrastructure-topology__summary-value">
              {nodes.length === 0
                ? "--"
                : counts.warning}
            </span>

            <span className="infrastructure-topology__summary-label">
              Warning
            </span>
          </div>

          <div className="infrastructure-topology__summary-item infrastructure-topology__summary-item--critical">
            <span className="infrastructure-topology__summary-value">
              {nodes.length === 0
                ? "--"
                : counts.critical}
            </span>

            <span className="infrastructure-topology__summary-label">
              Critical
            </span>
          </div>

          <div className="infrastructure-topology__summary-item infrastructure-topology__summary-item--offline">
            <span className="infrastructure-topology__summary-value">
              {nodes.length === 0
                ? "--"
                : counts.offline}
            </span>

            <span className="infrastructure-topology__summary-label">
              Offline
            </span>
          </div>

          <div className="infrastructure-topology__summary-item infrastructure-topology__summary-item--unknown">
            <span className="infrastructure-topology__summary-value">
              {nodes.length === 0
                ? "--"
                : counts.unknown}
            </span>

            <span className="infrastructure-topology__summary-label">
              Unknown
            </span>
          </div>
        </div>
      )}


      {/* ---------------------------------------------------
          Graph
          --------------------------------------------------- */}

      <div className="infrastructure-topology__graph">
        {loading ? (
          <div
            className="infrastructure-topology__loading"
            style={{
              height:
                typeof height === "number"
                  ? `${height}px`
                  : height,
            }}
            aria-hidden="true"
          >
            <div className="infrastructure-topology__loading-node infrastructure-topology__loading-node--one" />

            <div className="infrastructure-topology__loading-node infrastructure-topology__loading-node--two" />

            <div className="infrastructure-topology__loading-node infrastructure-topology__loading-node--three" />
          </div>
        ) : (
          <TopologyGraph
            nodes={
              filteredNodes
            }
            edges={
              filteredEdges
            }
            height={height}
            showMiniMap={false}
            onNodeClick={
              setSelectedResource
            }
            emptyState={
              <EmptyState
                title={
                  hasFilters
                    ? "No matching topology resources"
                    : "Topology data not connected"
                }
                description={
                  hasFilters
                    ? "No infrastructure resources match the current topology filters."
                    : "Discovered resource relationships will appear here when topology data is available."
                }
                icon={
                  <Waypoints
                    size={26}
                    strokeWidth={1.8}
                  />
                }
                size="lg"
              />
            }
          />
        )}
      </div>


      {/* ---------------------------------------------------
          Resource Detail
          --------------------------------------------------- */}

      <DetailDrawer
        open={
          selectedResource !== null
        }
        title={
          selectedData?.label ??
          "Infrastructure Resource"
        }
        description={
          selectedData?.subtitle
        }
        eyebrow="Topology Resource"
        status={
          selectedData ? (
            <StatusBadge
              status={
                mapTopologyStatus(
                  selectedData.status,
                )
              }
              label={
                selectedData.status
              }
              size="sm"
            />
          ) : undefined
        }
        size="md"
        onClose={() =>
          setSelectedResource(
            null,
          )
        }
      >
        {selectedData && (
          <div className="infrastructure-topology__details">

            <div className="infrastructure-topology__detail-hero">
              <div className="infrastructure-topology__detail-icon">
                <SelectedIcon
                  size={22}
                  strokeWidth={1.8}
                  aria-hidden="true"
                />
              </div>

              <div>
                <div className="infrastructure-topology__detail-name">
                  {selectedData.label}
                </div>

                <div className="infrastructure-topology__detail-type">
                  {selectedData.resourceType ??
                    "resource"}
                </div>
              </div>
            </div>


            <div className="detail-drawer__section">
              <h3 className="detail-drawer__section-title">
                Resource
              </h3>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  ID
                </span>

                <span className="detail-drawer__field-value monospace">
                  {selectedResource?.id}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Type
                </span>

                <span className="detail-drawer__field-value">
                  {selectedData.resourceType ??
                    "Resource"}
                </span>
              </div>

              <div className="detail-drawer__field">
                <span className="detail-drawer__field-label">
                  Status
                </span>

                <span className="detail-drawer__field-value">
                  {selectedData.status ??
                    "Unknown"}
                </span>
              </div>

              {selectedData.metadata && (
                <div className="detail-drawer__field">
                  <span className="detail-drawer__field-label">
                    Metadata
                  </span>

                  <span className="detail-drawer__field-value">
                    {selectedData.metadata}
                  </span>
                </div>
              )}
            </div>


            <div className="infrastructure-topology__detail-note">
              Metrics, incidents, anomalies, evidence, and relationship details will appear here when infrastructure data is connected.
            </div>
          </div>
        )}
      </DetailDrawer>

    </section>
  );
}


export default InfrastructureTopology;
