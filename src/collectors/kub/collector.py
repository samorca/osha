"""
Top-level Kubernetes collector orchestration.

Collection order:

1. Cluster identity and API discovery
2. Nodes
3. Namespaces and namespace policy
4. Workloads
5. Pods
6. Container enrichment
7. Services and EndpointSlices
8. Ingresses and NetworkPolicies
9. Storage and CSI resources
10. RBAC
11. Events
12. Metrics Server usage
13. Security posture consolidation
14. Relationship canonicalization and external correlation

Design goals:

- perform cluster discovery once
- reuse one Kubernetes API client
- avoid listing Pods twice
- preserve successful domain results when another domain fails
- distinguish required and optional domains
- provide deterministic consolidated resources and relationships
- support Linux-host and runtime-container correlation
- never retain Kubernetes authentication credentials
- close only clients created by this collector

Cluster identity is the only required domain. If cluster identity cannot be
established, collection cannot safely continue because every resource ID
depends on the stable cluster ID.

All later domains are fault-isolated. Unexpected exceptions become collector
issues unless strict mode is enabled.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any, TypeVar

from .client import (
    KubernetesAPIClient,
    KubernetesClientConfig,
)
from .cluster import (
    KubernetesClusterCollection,
    collect_cluster_domain,
)
from .containers import (
    KubernetesContainersCollection,
    collect_containers_domain,
)
from .events import (
    KubernetesEventsCollection,
    collect_events_domain,
)
from .metrics import (
    KubernetesMetricsCollection,
    collect_metrics_domain,
)
from .namespaces import (
    KubernetesNamespacesCollection,
    collect_namespaces_domain,
)
from .networking import (
    KubernetesNetworkingCollection,
    collect_networking_domain,
)
from .nodes import (
    KubernetesNodesCollection,
    collect_nodes_domain,
)
from .pods import (
    KubernetesPodsCollection,
    collect_pods_domain,
)
from .rbac import (
    KubernetesRBACCollection,
    collect_rbac_domain,
)
from .relationships import (
    ExternalResource,
    KubernetesRelationshipConfig,
    KubernetesRelationshipsCollection,
    collect_relationships_domain,
)
from .schema import (
    KubernetesAPIObservation,
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesEventRecord,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesRelationship,
    KubernetesResource,
    KubernetesSecurityObservation,
    cluster_resource_id,
    utc_now,
)
from .security import (
    KubernetesSecurityCollection,
    KubernetesSecurityConfig,
    collect_security_domain,
)
from .services import (
    KubernetesServicesCollection,
    collect_services_domain,
)
from .storage import (
    KubernetesStorageCollection,
    collect_storage_domain,
)
from .workloads import (
    KubernetesWorkloadsCollection,
    collect_workloads_domain,
)


# ---------------------------------------------------------------------------
# Domain names
# ---------------------------------------------------------------------------

DOMAIN_CLUSTER = "cluster"
DOMAIN_NODES = "nodes"
DOMAIN_NAMESPACES = "namespaces"
DOMAIN_WORKLOADS = "workloads"
DOMAIN_PODS = "pods"
DOMAIN_CONTAINERS = "containers"
DOMAIN_SERVICES = "services"
DOMAIN_NETWORKING = "networking"
DOMAIN_STORAGE = "storage"
DOMAIN_RBAC = "rbac"
DOMAIN_EVENTS = "events"
DOMAIN_METRICS = "metrics"
DOMAIN_SECURITY = "security"
DOMAIN_RELATIONSHIPS = "relationships"

API_DOMAINS = frozenset(
    {
        DOMAIN_CLUSTER,
        DOMAIN_NODES,
        DOMAIN_NAMESPACES,
        DOMAIN_WORKLOADS,
        DOMAIN_PODS,
        DOMAIN_SERVICES,
        DOMAIN_NETWORKING,
        DOMAIN_STORAGE,
        DOMAIN_RBAC,
        DOMAIN_EVENTS,
        DOMAIN_METRICS,
    }
)

DERIVED_DOMAINS = frozenset(
    {
        DOMAIN_CONTAINERS,
        DOMAIN_SECURITY,
        DOMAIN_RELATIONSHIPS,
    }
)

ALL_DOMAINS = frozenset(
    API_DOMAINS
    | DERIVED_DOMAINS
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCollectorConfig:
    """Top-level Kubernetes collector configuration."""

    client: KubernetesClientConfig = field(
        default_factory=KubernetesClientConfig
    )

    enabled_domains: frozenset[str] = field(
        default_factory=lambda: frozenset(
            ALL_DOMAINS
        )
    )

    strict: bool = False

    security: KubernetesSecurityConfig = field(
        default_factory=KubernetesSecurityConfig
    )

    relationships: KubernetesRelationshipConfig = field(
        default_factory=KubernetesRelationshipConfig
    )

    linux_hosts: tuple[
        ExternalResource,
        ...
    ] = ()

    runtime_containers: tuple[
        ExternalResource,
        ...
    ] = ()

    def __post_init__(self) -> None:
        enabled = frozenset(
            self.enabled_domains
        )

        unknown = (
            enabled
            - ALL_DOMAINS
        )

        if unknown:
            raise ValueError(
                "Unknown Kubernetes collector "
                "domain(s): "
                + ", ".join(
                    sorted(unknown)
                )
            )

        # Cluster identity is always required even if a caller accidentally
        # removes it from enabled_domains.
        enabled = (
            enabled
            | {
                DOMAIN_CLUSTER,
            }
        )

        object.__setattr__(
            self,
            "enabled_domains",
            enabled,
        )

        object.__setattr__(
            self,
            "linux_hosts",
            tuple(
                self.linux_hosts
            ),
        )

        object.__setattr__(
            self,
            "runtime_containers",
            tuple(
                self.runtime_containers
            ),
        )

    def enabled(
        self,
        domain: str,
    ) -> bool:
        """Return whether a domain is enabled."""

        return (
            domain
            in self.enabled_domains
        )


# ---------------------------------------------------------------------------
# Execution status
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesDomainStatus:
    """Execution status for one collector domain."""

    domain: str

    enabled: bool
    attempted: bool
    succeeded: bool

    started_at: Any | None = None
    finished_at: Any | None = None

    duration_seconds: float | None = None

    resource_count: int = 0
    relationship_count: int = 0
    metric_count: int = 0
    issue_count: int = 0
    event_count: int = 0
    security_count: int = 0

    error_type: str | None = None
    error_message: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Final result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCollectorResult:
    """Complete Kubernetes collector output."""

    cluster: KubernetesClusterIdentity

    resources: tuple[
        KubernetesResource,
        ...
    ] = ()

    relationships: tuple[
        KubernetesRelationship,
        ...
    ] = ()

    metrics: tuple[
        KubernetesMetric,
        ...
    ] = ()

    events: tuple[
        KubernetesEventRecord,
        ...
    ] = ()

    security: tuple[
        KubernetesSecurityObservation,
        ...
    ] = ()

    issues: tuple[
        KubernetesCollectorIssue,
        ...
    ] = ()

    api_observations: tuple[
        KubernetesAPIObservation,
        ...
    ] = ()

    domain_statuses: Mapping[
        str,
        KubernetesDomainStatus,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    domain_results: Mapping[
        str,
        Any,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    started_at: Any = field(
        default_factory=utc_now
    )

    finished_at: Any = field(
        default_factory=utc_now
    )

    duration_seconds: float = 0.0

    complete: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resources",
            "relationships",
            "metrics",
            "events",
            "security",
            "issues",
            "api_observations",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "domain_statuses",
            MappingProxyType(
                dict(
                    self.domain_statuses
                )
            ),
        )

        object.__setattr__(
            self,
            "domain_results",
            MappingProxyType(
                dict(
                    self.domain_results
                )
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )

    def as_collection_result(
        self,
    ) -> KubernetesCollectionResult:
        """Convert to the common result contract."""

        return KubernetesCollectionResult(
            domain=KubernetesDomain.CLUSTER,
            cluster=self.cluster,
            resources=self.resources,
            relationships=(
                self.relationships
            ),
            metrics=self.metrics,
            events=self.events,
            security=self.security,
            issues=self.issues,
            api_observations=(
                self.api_observations
            ),
            attributes={
                **dict(
                    self.attributes
                ),
                "complete": self.complete,
                "started_at": (
                    self.started_at
                ),
                "finished_at": (
                    self.finished_at
                ),
                "duration_seconds": (
                    self.duration_seconds
                ),
                "domain_statuses": {
                    name: {
                        "enabled": (
                            status.enabled
                        ),
                        "attempted": (
                            status.attempted
                        ),
                        "succeeded": (
                            status.succeeded
                        ),
                        "duration_seconds": (
                            status.duration_seconds
                        ),
                        "resource_count": (
                            status.resource_count
                        ),
                        "relationship_count": (
                            status.relationship_count
                        ),
                        "metric_count": (
                            status.metric_count
                        ),
                        "issue_count": (
                            status.issue_count
                        ),
                        "event_count": (
                            status.event_count
                        ),
                        "security_count": (
                            status.security_count
                        ),
                        "error_type": (
                            status.error_type
                        ),
                    }
                    for name, status
                    in self.domain_statuses.items()
                },
            },
            observed_at=self.finished_at,
        )


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

T = TypeVar("T")


def _safe_error_text(
    error: Exception,
) -> str:
    """
    Return bounded non-credential error text.

    Exception messages are useful operational evidence, but they should not
    be allowed to make final output unbounded.
    """

    selected = str(error).strip()

    if not selected:
        selected = (
            type(error).__name__
        )

    return selected[:16_384]


def _domain_result_counts(
    result: Any,
) -> Mapping[str, int]:
    """Return common collection counts."""

    return MappingProxyType(
        {
            "resource_count": len(
                getattr(
                    result,
                    "resources",
                    (),
                )
            ),
            "relationship_count": len(
                getattr(
                    result,
                    "relationships",
                    (),
                )
            ),
            "metric_count": len(
                getattr(
                    result,
                    "metrics",
                    (),
                )
            ),
            "issue_count": len(
                getattr(
                    result,
                    "issues",
                    (),
                )
            ),
            "event_count": len(
                getattr(
                    result,
                    "events",
                    (),
                )
            ),
            "security_count": len(
                getattr(
                    result,
                    "security",
                    (),
                )
            ),
        }
    )


def _domain_issue(
    *,
    domain_name: str,
    error: Exception,
) -> KubernetesCollectorIssue:
    """Convert an unexpected domain failure to a collector issue."""

    return KubernetesCollectorIssue(
        domain=KubernetesDomain.CLUSTER,
        code=(
            "domain_collection_failed"
        ),
        message=(
            "Kubernetes domain "
            f"{domain_name!r} failed with "
            f"{type(error).__name__}."
        ),
        severity=(
            KubernetesIssueSeverity.ERROR
        ),
        observed_at=utc_now(),
        retryable=False,
        attributes={
            "domain": domain_name,
            "error_type": (
                type(error).__name__
            ),
            "error_message": (
                _safe_error_text(
                    error
                )
            ),
        },
    )


def _disabled_status(
    domain: str,
) -> KubernetesDomainStatus:
    """Build status for a disabled domain."""

    return KubernetesDomainStatus(
        domain=domain,
        enabled=False,
        attempted=False,
        succeeded=False,
    )


def _execute_domain(
    *,
    domain: str,
    enabled: bool,
    strict: bool,
    callback: Callable[[], T],
) -> tuple[
    T | None,
    KubernetesDomainStatus,
    KubernetesCollectorIssue | None,
]:
    """Execute one fault-isolated collector domain."""

    if not enabled:
        return (
            None,
            _disabled_status(
                domain
            ),
            None,
        )

    started_at = utc_now()
    monotonic_start = (
        time.monotonic()
    )

    try:
        result = callback()

        finished_at = utc_now()

        counts = _domain_result_counts(
            result
        )

        status = KubernetesDomainStatus(
            domain=domain,
            enabled=True,
            attempted=True,
            succeeded=True,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=(
                time.monotonic()
                - monotonic_start
            ),
            resource_count=counts[
                "resource_count"
            ],
            relationship_count=counts[
                "relationship_count"
            ],
            metric_count=counts[
                "metric_count"
            ],
            issue_count=counts[
                "issue_count"
            ],
            event_count=counts[
                "event_count"
            ],
            security_count=counts[
                "security_count"
            ],
            attributes=dict(
                getattr(
                    result,
                    "attributes",
                    {},
                )
            ),
        )

        return (
            result,
            status,
            None,
        )

    except Exception as error:
        if strict:
            raise

        finished_at = utc_now()

        issue = _domain_issue(
            domain_name=domain,
            error=error,
        )

        status = KubernetesDomainStatus(
            domain=domain,
            enabled=True,
            attempted=True,
            succeeded=False,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=(
                time.monotonic()
                - monotonic_start
            ),
            error_type=(
                type(error).__name__
            ),
            error_message=(
                _safe_error_text(
                    error
                )
            ),
        )

        return (
            None,
            status,
            issue,
        )


def _extend_common(
    *,
    result: Any | None,
    resources: list[
        KubernetesResource
    ],
    relationships: list[
        KubernetesRelationship
    ],
    metrics: list[
        KubernetesMetric
    ],
    events: list[
        KubernetesEventRecord
    ],
    security: list[
        KubernetesSecurityObservation
    ],
    issues: list[
        KubernetesCollectorIssue
    ],
    observations: list[
        KubernetesAPIObservation
    ],
) -> None:
    """Extend consolidated lists from a domain result."""

    if result is None:
        return

    resources.extend(
        getattr(
            result,
            "resources",
            (),
        )
    )

    relationships.extend(
        getattr(
            result,
            "relationships",
            (),
        )
    )

    metrics.extend(
        getattr(
            result,
            "metrics",
            (),
        )
    )

    events.extend(
        getattr(
            result,
            "events",
            (),
        )
    )

    security.extend(
        getattr(
            result,
            "security",
            (),
        )
    )

    issues.extend(
        getattr(
            result,
            "issues",
            (),
        )
    )

    observations.extend(
        getattr(
            result,
            "api_observations",
            (),
        )
    )


def _deduplicate_metrics(
    metrics: Sequence[
        KubernetesMetric
    ],
) -> tuple[
    KubernetesMetric,
    ...
]:
    """
    Deduplicate exact metric samples.

    Metric identity includes resource, metric name, timestamp, and dimensions.
    Different collectors may intentionally emit the same health metric.
    """

    selected: dict[
        tuple[
            str,
            str,
            Any,
            tuple[
                tuple[str, str],
                ...
            ],
        ],
        KubernetesMetric,
    ] = {}

    for metric in metrics:
        key = (
            metric.resource_id,
            metric.name,
            metric.timestamp,
            tuple(
                sorted(
                    (
                        str(name),
                        str(value),
                    )
                    for name, value
                    in metric.dimensions.items()
                )
            ),
        )

        selected[key] = metric

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.resource_id,
                item.name,
                item.timestamp,
                tuple(
                    sorted(
                        item.dimensions.items()
                    )
                ),
            ),
        )
    )


def _deduplicate_issues(
    issues: Sequence[
        KubernetesCollectorIssue
    ],
) -> tuple[
    KubernetesCollectorIssue,
    ...
]:
    """Deduplicate collector issues."""

    selected: dict[
        tuple[
            Any,
            str,
            str,
        ],
        KubernetesCollectorIssue,
    ] = {}

    for issue in issues:
        key = (
            issue.domain,
            issue.code,
            issue.message,
        )

        previous = selected.get(
            key
        )

        if (
            previous is None
            or issue.severity.value
            > previous.severity.value
        ):
            selected[key] = issue

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.severity.value,
                item.domain.value,
                item.code,
                item.message,
            ),
        )
    )


def _deduplicate_events(
    events: Sequence[
        KubernetesEventRecord
    ],
) -> tuple[
    KubernetesEventRecord,
    ...
]:
    """Deduplicate event records by stable event ID."""

    selected = {
        event.event_id:
            event
        for event in events
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.timestamp,
                item.event_id,
            ),
        )
    )


def _deduplicate_security(
    security: Sequence[
        KubernetesSecurityObservation
    ],
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Deduplicate security observations."""

    selected = {
        observation.observation_id:
            observation
        for observation
        in security
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.severity.value,
                item.control or "",
                item.resource_id or "",
                item.observation_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Collector class
# ---------------------------------------------------------------------------

class KubernetesCollector:
    """
    Stateful top-level Kubernetes collection orchestrator.

    A collector instance can be reused for sequential collection runs. Do not
    invoke collect() concurrently on the same KubernetesAPIClient unless the
    client explicitly guarantees concurrency safety.
    """

    def __init__(
        self,
        *,
        config: KubernetesCollectorConfig | None = None,
        client: KubernetesAPIClient | None = None,
    ) -> None:
        self.config = (
            config
            or KubernetesCollectorConfig()
        )

        self._client = client

    def collect(
        self,
    ) -> KubernetesCollectorResult:
        """Run the complete Kubernetes collection."""

        started_at = utc_now()
        monotonic_start = (
            time.monotonic()
        )

        owns_client = (
            self._client is None
        )

        client = (
            self._client
            or KubernetesAPIClient(
                config=(
                    self.config.client
                )
            )
        )

        if owns_client:
            try:
                client.__enter__()
            except Exception:
                # The client may initialize entirely in __init__. If __enter__
                # is unavailable or fails, propagate because cluster identity
                # cannot be established reliably.
                raise

        try:
            return self._collect_with_client(
                client=client,
                started_at=started_at,
                monotonic_start=(
                    monotonic_start
                ),
            )

        finally:
            if owns_client:
                client.__exit__(
                    None,
                    None,
                    None,
                )

    def _collect_with_client(
        self,
        *,
        client: KubernetesAPIClient,
        started_at: Any,
        monotonic_start: float,
    ) -> KubernetesCollectorResult:
        """Run collection using an initialized client."""

        statuses: dict[
            str,
            KubernetesDomainStatus
        ] = {}

        domain_results: dict[
            str,
            Any
        ] = {}

        resources: list[
            KubernetesResource
        ] = []

        relationships: list[
            KubernetesRelationship
        ] = []

        metrics: list[
            KubernetesMetric
        ] = []

        events: list[
            KubernetesEventRecord
        ] = []

        security_observations: list[
            KubernetesSecurityObservation
        ] = []

        issues: list[
            KubernetesCollectorIssue
        ] = []

        api_observations: list[
            KubernetesAPIObservation
        ] = []

        # ---------------------------------------------------------------
        # Required cluster identity and discovery
        # ---------------------------------------------------------------

        cluster_started_at = utc_now()
        cluster_monotonic = (
            time.monotonic()
        )

        try:
            cluster_result = (
                collect_cluster_domain(
                    client=client
                )
            )

        except Exception:
            # Cluster identity is a hard prerequisite. Never synthesize a
            # cluster ID because doing so breaks cross-run resource identity.
            raise

        cluster_finished_at = utc_now()

        cluster_counts = (
            _domain_result_counts(
                cluster_result
            )
        )

        statuses[
            DOMAIN_CLUSTER
        ] = KubernetesDomainStatus(
            domain=DOMAIN_CLUSTER,
            enabled=True,
            attempted=True,
            succeeded=True,
            started_at=(
                cluster_started_at
            ),
            finished_at=(
                cluster_finished_at
            ),
            duration_seconds=(
                time.monotonic()
                - cluster_monotonic
            ),
            resource_count=(
                cluster_counts[
                    "resource_count"
                ]
            ),
            relationship_count=(
                cluster_counts[
                    "relationship_count"
                ]
            ),
            metric_count=(
                cluster_counts[
                    "metric_count"
                ]
            ),
            issue_count=(
                cluster_counts[
                    "issue_count"
                ]
            ),
            attributes=dict(
                cluster_result.attributes
            ),
        )

        domain_results[
            DOMAIN_CLUSTER
        ] = cluster_result

        _extend_common(
            result=cluster_result,
            resources=resources,
            relationships=(
                relationships
            ),
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        cluster = cluster_result.cluster
        discovery = (
            cluster_result.discovery
        )

        # ---------------------------------------------------------------
        # API inventory domains
        # ---------------------------------------------------------------

        nodes, status, failure = (
            _execute_domain(
                domain=DOMAIN_NODES,
                enabled=(
                    self.config.enabled(
                        DOMAIN_NODES
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_nodes_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                    ),
            )
        )

        statuses[
            DOMAIN_NODES
        ] = status

        if nodes is not None:
            domain_results[
                DOMAIN_NODES
            ] = nodes

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=nodes,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        namespaces, status, failure = (
            _execute_domain(
                domain=DOMAIN_NAMESPACES,
                enabled=(
                    self.config.enabled(
                        DOMAIN_NAMESPACES
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_namespaces_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                    ),
            )
        )

        statuses[
            DOMAIN_NAMESPACES
        ] = status

        if namespaces is not None:
            domain_results[
                DOMAIN_NAMESPACES
            ] = namespaces

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=namespaces,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        workloads, status, failure = (
            _execute_domain(
                domain=DOMAIN_WORKLOADS,
                enabled=(
                    self.config.enabled(
                        DOMAIN_WORKLOADS
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_workloads_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                    ),
            )
        )

        statuses[
            DOMAIN_WORKLOADS
        ] = status

        if workloads is not None:
            domain_results[
                DOMAIN_WORKLOADS
            ] = workloads

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=workloads,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        pods, status, failure = (
            _execute_domain(
                domain=DOMAIN_PODS,
                enabled=(
                    self.config.enabled(
                        DOMAIN_PODS
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_pods_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                    ),
            )
        )

        statuses[
            DOMAIN_PODS
        ] = status

        if pods is not None:
            domain_results[
                DOMAIN_PODS
            ] = pods

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=pods,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        # ---------------------------------------------------------------
        # Container enrichment
        # ---------------------------------------------------------------

        container_enabled = (
            self.config.enabled(
                DOMAIN_CONTAINERS
            )
            and pods is not None
        )

        containers, status, failure = (
            _execute_domain(
                domain=DOMAIN_CONTAINERS,
                enabled=container_enabled,
                strict=self.config.strict,
                callback=lambda:
                    collect_containers_domain(
                        cluster=cluster,
                        pods=pods.pods,
                        pod_objects=(
                            pods.pod_objects
                        ),
                    ),
            )
        )

        if (
            self.config.enabled(
                DOMAIN_CONTAINERS
            )
            and pods is None
        ):
            status = (
                KubernetesDomainStatus(
                    domain=(
                        DOMAIN_CONTAINERS
                    ),
                    enabled=True,
                    attempted=False,
                    succeeded=False,
                    error_type=(
                        "DependencyUnavailable"
                    ),
                    error_message=(
                        "Pod collection was unavailable."
                    ),
                    attributes={
                        "dependency": (
                            DOMAIN_PODS
                        ),
                    },
                )
            )

            failure = (
                KubernetesCollectorIssue(
                    domain=(
                        KubernetesDomain.CONTAINER
                    ),
                    code=(
                        "container_collection_dependency_unavailable"
                    ),
                    message=(
                        "Container enrichment was skipped because "
                        "Pod collection was unavailable."
                    ),
                    severity=(
                        KubernetesIssueSeverity.INFO
                    ),
                    observed_at=utc_now(),
                    attributes={
                        "dependency": (
                            DOMAIN_PODS
                        ),
                    },
                )
            )

        statuses[
            DOMAIN_CONTAINERS
        ] = status

        if containers is not None:
            domain_results[
                DOMAIN_CONTAINERS
            ] = containers

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=containers,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        services, status, failure = (
            _execute_domain(
                domain=DOMAIN_SERVICES,
                enabled=(
                    self.config.enabled(
                        DOMAIN_SERVICES
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_services_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                        pods=(
                            pods.pods
                            if pods
                            is not None
                            else ()
                        ),
                    ),
            )
        )

        statuses[
            DOMAIN_SERVICES
        ] = status

        if services is not None:
            domain_results[
                DOMAIN_SERVICES
            ] = services

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=services,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        networking, status, failure = (
            _execute_domain(
                domain=DOMAIN_NETWORKING,
                enabled=(
                    self.config.enabled(
                        DOMAIN_NETWORKING
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_networking_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                        pods=(
                            pods.pods
                            if pods
                            is not None
                            else ()
                        ),
                    ),
            )
        )

        statuses[
            DOMAIN_NETWORKING
        ] = status

        if networking is not None:
            domain_results[
                DOMAIN_NETWORKING
            ] = networking

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=networking,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        storage, status, failure = (
            _execute_domain(
                domain=DOMAIN_STORAGE,
                enabled=(
                    self.config.enabled(
                        DOMAIN_STORAGE
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_storage_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                        pods=(
                            pods.pods
                            if pods
                            is not None
                            else ()
                        ),
                    ),
            )
        )

        statuses[
            DOMAIN_STORAGE
        ] = status

        if storage is not None:
            domain_results[
                DOMAIN_STORAGE
            ] = storage

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=storage,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        rbac, status, failure = (
            _execute_domain(
                domain=DOMAIN_RBAC,
                enabled=(
                    self.config.enabled(
                        DOMAIN_RBAC
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_rbac_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                    ),
            )
        )

        statuses[
            DOMAIN_RBAC
        ] = status

        if rbac is not None:
            domain_results[
                DOMAIN_RBAC
            ] = rbac

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=rbac,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        event_result, status, failure = (
            _execute_domain(
                domain=DOMAIN_EVENTS,
                enabled=(
                    self.config.enabled(
                        DOMAIN_EVENTS
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_events_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                    ),
            )
        )

        statuses[
            DOMAIN_EVENTS
        ] = status

        if event_result is not None:
            domain_results[
                DOMAIN_EVENTS
            ] = event_result

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=event_result,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        usage_metrics, status, failure = (
            _execute_domain(
                domain=DOMAIN_METRICS,
                enabled=(
                    self.config.enabled(
                        DOMAIN_METRICS
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_metrics_domain(
                        client=client,
                        cluster=cluster,
                        discovery=discovery,
                        nodes=(
                            nodes.nodes
                            if nodes
                            is not None
                            else ()
                        ),
                        pods=(
                            pods.pods
                            if pods
                            is not None
                            else ()
                        ),
                        containers=(
                            containers.containers
                            if containers
                            is not None
                            else ()
                        ),
                    ),
            )
        )

        statuses[
            DOMAIN_METRICS
        ] = status

        if usage_metrics is not None:
            domain_results[
                DOMAIN_METRICS
            ] = usage_metrics

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=usage_metrics,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        # ---------------------------------------------------------------
        # Security consolidation
        # ---------------------------------------------------------------

        security_result, status, failure = (
            _execute_domain(
                domain=DOMAIN_SECURITY,
                enabled=(
                    self.config.enabled(
                        DOMAIN_SECURITY
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_security_domain(
                        cluster=cluster,
                        namespaces=(
                            namespaces.namespaces
                            if namespaces
                            is not None
                            else ()
                        ),
                        pods=(
                            pods.pods
                            if pods
                            is not None
                            else ()
                        ),
                        containers=(
                            containers.containers
                            if containers
                            is not None
                            else ()
                        ),
                        services=(
                            services.services
                            if services
                            is not None
                            else ()
                        ),
                        ingresses=(
                            networking.ingresses
                            if networking
                            is not None
                            else ()
                        ),
                        network_policies=(
                            networking.network_policies
                            if networking
                            is not None
                            else ()
                        ),
                        roles=(
                            rbac.roles
                            if rbac
                            is not None
                            else ()
                        ),
                        cluster_roles=(
                            rbac.cluster_roles
                            if rbac
                            is not None
                            else ()
                        ),
                        role_bindings=(
                            rbac.role_bindings
                            if rbac
                            is not None
                            else ()
                        ),
                        cluster_role_bindings=(
                            rbac.cluster_role_bindings
                            if rbac
                            is not None
                            else ()
                        ),
                        persistent_volumes=(
                            storage.persistent_volumes
                            if storage
                            is not None
                            else ()
                        ),
                        storage_classes=(
                            storage.storage_classes
                            if storage
                            is not None
                            else ()
                        ),
                        config=(
                            self.config.security
                        ),
                    ),
            )
        )

        statuses[
            DOMAIN_SECURITY
        ] = status

        if security_result is not None:
            domain_results[
                DOMAIN_SECURITY
            ] = security_result

        if failure is not None:
            issues.append(failure)

        _extend_common(
            result=security_result,
            resources=resources,
            relationships=relationships,
            metrics=metrics,
            events=events,
            security=(
                security_observations
            ),
            issues=issues,
            observations=(
                api_observations
            ),
        )

        # ---------------------------------------------------------------
        # Final topology canonicalization
        # ---------------------------------------------------------------

        topology, status, failure = (
            _execute_domain(
                domain=DOMAIN_RELATIONSHIPS,
                enabled=(
                    self.config.enabled(
                        DOMAIN_RELATIONSHIPS
                    )
                ),
                strict=self.config.strict,
                callback=lambda:
                    collect_relationships_domain(
                        cluster=cluster,
                        resources=resources,
                        relationships=(
                            relationships
                        ),
                        linux_hosts=(
                            self.config.linux_hosts
                        ),
                        runtime_containers=(
                            self.config.runtime_containers
                        ),
                        config=(
                            self.config.relationships
                        ),
                    ),
            )
        )

        statuses[
            DOMAIN_RELATIONSHIPS
        ] = status

        if topology is not None:
            domain_results[
                DOMAIN_RELATIONSHIPS
            ] = topology

        if failure is not None:
            issues.append(failure)

        if topology is not None:
            # The topology domain returns the final canonical resource and
            # relationship sets. Its metrics and issues are appended.
            resources = list(
                topology.resources
            )

            relationships = list(
                topology.relationships
            )

            metrics.extend(
                topology.metrics
            )

            issues.extend(
                topology.issues
            )

        # ---------------------------------------------------------------
        # Final normalization
        # ---------------------------------------------------------------

        final_metrics = (
            _deduplicate_metrics(
                metrics
            )
        )

        final_events = (
            _deduplicate_events(
                events
            )
        )

        final_security = (
            _deduplicate_security(
                security_observations
            )
        )

        final_issues = (
            _deduplicate_issues(
                issues
            )
        )

        finished_at = utc_now()

        failed_domains = tuple(
            name
            for name, status
            in statuses.items()
            if (
                status.enabled
                and not status.succeeded
            )
        )

        attempted_domains = tuple(
            name
            for name, status
            in statuses.items()
            if status.attempted
        )

        successful_domains = tuple(
            name
            for name, status
            in statuses.items()
            if status.succeeded
        )

        disabled_domains = tuple(
            name
            for name, status
            in statuses.items()
            if not status.enabled
        )

        complete = (
            not failed_domains
            and all(
                bool(
                    getattr(
                        result,
                        "attributes",
                        {},
                    ).get(
                        "collection_complete",
                        True,
                    )
                )
                for name, result
                in domain_results.items()
                if name in API_DOMAINS
            )
        )

        resource_kind_counts = Counter(
            resource.kind.value
            for resource
            in resources
        )

        relationship_type_counts = (
            Counter(
                relationship.relationship.value
                for relationship
                in relationships
            )
        )

        metric_name_counts = Counter(
            metric.name
            for metric
            in final_metrics
        )

        issue_severity_counts = (
            Counter(
                issue.severity.value
                for issue
                in final_issues
            )
        )

        return KubernetesCollectorResult(
            cluster=cluster,
            resources=tuple(
                resources
            ),
            relationships=tuple(
                relationships
            ),
            metrics=final_metrics,
            events=final_events,
            security=final_security,
            issues=final_issues,
            api_observations=tuple(
                api_observations
            ),
            domain_statuses=statuses,
            domain_results=(
                domain_results
            ),
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=(
                time.monotonic()
                - monotonic_start
            ),
            complete=complete,
            attributes={
                "cluster_id": (
                    cluster.cluster_id
                ),
                "cluster_name": (
                    cluster.name
                ),
                "complete": complete,
                "resource_count": len(
                    resources
                ),
                "relationship_count": (
                    len(relationships)
                ),
                "metric_count": len(
                    final_metrics
                ),
                "event_count": len(
                    final_events
                ),
                "security_observation_count": (
                    len(
                        final_security
                    )
                ),
                "issue_count": len(
                    final_issues
                ),
                "api_observation_count": (
                    len(
                        api_observations
                    )
                ),
                "enabled_domains": tuple(
                    sorted(
                        self.config.enabled_domains
                    )
                ),
                "attempted_domains": (
                    attempted_domains
                ),
                "successful_domains": (
                    successful_domains
                ),
                "failed_domains": (
                    failed_domains
                ),
                "disabled_domains": (
                    disabled_domains
                ),
                "resource_kind_counts": dict(
                    sorted(
                        resource_kind_counts.items()
                    )
                ),
                "relationship_type_counts": dict(
                    sorted(
                        relationship_type_counts.items()
                    )
                ),
                "metric_name_counts": dict(
                    sorted(
                        metric_name_counts.items()
                    )
                ),
                "issue_severity_counts": dict(
                    sorted(
                        issue_severity_counts.items()
                    )
                ),
            },
        )


# ---------------------------------------------------------------------------
# Functional API
# ---------------------------------------------------------------------------

def collect_kubernetes(
    *,
    config: KubernetesCollectorConfig | None = None,
    client: KubernetesAPIClient | None = None,
) -> KubernetesCollectorResult:
    """Run the complete Kubernetes collector."""

    return KubernetesCollector(
        config=config,
        client=client,
    ).collect()


def collect_kubernetes_result(
    *,
    config: KubernetesCollectorConfig | None = None,
    client: KubernetesAPIClient | None = None,
) -> KubernetesCollectionResult:
    """Run collection and return the common collection-result contract."""

    return collect_kubernetes(
        config=config,
        client=client,
    ).as_collection_result()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ALL_DOMAINS",
    "API_DOMAINS",
    "DERIVED_DOMAINS",
    "DOMAIN_CLUSTER",
    "DOMAIN_CONTAINERS",
    "DOMAIN_EVENTS",
    "DOMAIN_METRICS",
    "DOMAIN_NAMESPACES",
    "DOMAIN_NETWORKING",
    "DOMAIN_NODES",
    "DOMAIN_PODS",
    "DOMAIN_RBAC",
    "DOMAIN_RELATIONSHIPS",
    "DOMAIN_SECURITY",
    "DOMAIN_SERVICES",
    "DOMAIN_STORAGE",
    "DOMAIN_WORKLOADS",
    "KubernetesCollector",
    "KubernetesCollectorConfig",
    "KubernetesCollectorResult",
    "KubernetesDomainStatus",
    "collect_kubernetes",
    "collect_kubernetes_result",
]
