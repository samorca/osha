"""
Kubernetes resource-usage metrics collector.

Primary source:

- metrics.k8s.io/v1beta1 NodeMetrics
- metrics.k8s.io/v1beta1 PodMetrics

Coverage:

- Node CPU usage
- Node memory working-set usage
- Pod aggregate CPU and memory usage
- per-container CPU and memory usage
- Node allocatable utilization
- container request utilization
- container limit utilization
- collection timestamp and sample window
- Metrics Server availability and API access diagnostics
- RBAC-aware partial collection

Design:

- use the Kubernetes aggregated Metrics API when discovered
- never scrape kubelet, cAdvisor, or API-server proxy endpoints directly
- reuse existing Node, Pod, and container inventory for canonical IDs
- preserve metrics even when matching inventory is incomplete
- avoid inferring missing usage as zero
- avoid dividing by absent or zero requests, limits, or allocatable values
- report Metrics Server absence as an informational availability issue
- retain raw Kubernetes quantity text in metric attributes

Units:

- CPU is normalized to CPU cores
- memory is normalized to bytes
- utilization ratios are percentages

The metrics.k8s.io API is intended for autoscaling and recent resource usage.
It is not a durable monitoring backend and does not provide historical data,
filesystem usage, network traffic, throttling, or restart data.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .client import (
    KubernetesAPIClient,
    KubernetesDiscoveryResult,
    KubernetesListResult,
)
from .containers import (
    KubernetesContainer,
    kubernetes_container_resource_id,
)
from .nodes import (
    KubernetesNode,
    byte_quantity,
    cpu_quantity_cores,
)
from .pods import (
    KubernetesPod,
)
from .schema import (
    KubernetesAPIObservation,
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesMetricType,
    cluster_resource_id,
    node_resource_id,
    parse_kubernetes_timestamp,
    pod_resource_id,
    utc_now,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

METRICS_API_GROUP = "metrics.k8s.io"

SUPPORTED_METRICS_VERSIONS = (
    "v1",
    "v1beta1",
)

CPU_RESOURCE_NAME = "cpu"
MEMORY_RESOURCE_NAME = "memory"


# ---------------------------------------------------------------------------
# Source models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerUsage:
    """One container usage sample."""

    name: str

    cpu: str | None = None
    memory: str | None = None

    cpu_cores: float | None = None
    memory_bytes: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodUsage:
    """One PodMetrics sample."""

    name: str
    namespace: str

    timestamp: Any
    window: str | None = None

    containers: tuple[
        KubernetesContainerUsage,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "containers",
            tuple(self.containers),
        )

    @property
    def cpu_cores(
        self,
    ) -> float | None:
        """Return aggregate Pod CPU usage."""

        values = tuple(
            container.cpu_cores
            for container
            in self.containers
            if container.cpu_cores
            is not None
        )

        if not values:
            return None

        return sum(values)

    @property
    def memory_bytes(
        self,
    ) -> int | None:
        """Return aggregate Pod memory usage."""

        values = tuple(
            container.memory_bytes
            for container
            in self.containers
            if container.memory_bytes
            is not None
        )

        if not values:
            return None

        return sum(values)


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNodeUsage:
    """One NodeMetrics sample."""

    name: str

    timestamp: Any
    window: str | None = None

    cpu: str | None = None
    memory: str | None = None

    cpu_cores: float | None = None
    memory_bytes: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesMetricsCollection:
    """Detailed metrics-domain collection."""

    cluster: KubernetesClusterIdentity

    node_usage: tuple[
        KubernetesNodeUsage,
        ...
    ] = ()

    pod_usage: tuple[
        KubernetesPodUsage,
        ...
    ] = ()

    metrics: tuple[
        KubernetesMetric,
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

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "node_usage",
            "pod_usage",
            "metrics",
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
            "attributes",
            MappingProxyType(
                dict(self.attributes)
            ),
        )


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _mapping(
    value: Any,
) -> Mapping[str, Any]:
    """Return a mapping or an empty mapping."""

    return (
        value
        if isinstance(
            value,
            Mapping,
        )
        else {}
    )


def _sequence(
    value: Any,
) -> tuple[Any, ...]:
    """Return a list or tuple as a tuple."""

    if isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return tuple(value)

    return ()


def _text(
    value: Any,
) -> str | None:
    """Return normalized optional text."""

    if value is None:
        return None

    selected = str(value).strip()

    return selected if selected else None


def _sample_timestamp(
    value: Any,
) -> Any:
    """Parse a Metrics API timestamp with a collection-time fallback."""

    return (
        parse_kubernetes_timestamp(
            value
        )
        or utc_now()
    )


def _percent(
    numerator: float | int | None,
    denominator: float | int | None,
) -> float | None:
    """Safely calculate a percentage."""

    if (
        numerator is None
        or denominator is None
        or denominator <= 0
    ):
        return None

    return (
        float(numerator)
        / float(denominator)
        * 100.0
    )


# ---------------------------------------------------------------------------
# Metrics API parsing
# ---------------------------------------------------------------------------

def container_usage_from_object(
    value: Mapping[str, Any],
) -> KubernetesContainerUsage | None:
    """Parse one PodMetrics container entry."""

    name = _text(
        value.get("name")
    )

    if name is None:
        return None

    usage = _mapping(
        value.get("usage")
    )

    cpu = _text(
        usage.get(
            CPU_RESOURCE_NAME
        )
    )

    memory = _text(
        usage.get(
            MEMORY_RESOURCE_NAME
        )
    )

    return KubernetesContainerUsage(
        name=name,
        cpu=cpu,
        memory=memory,
        cpu_cores=(
            cpu_quantity_cores(cpu)
            if cpu is not None
            else None
        ),
        memory_bytes=(
            byte_quantity(memory)
            if memory is not None
            else None
        ),
    )


def pod_usage_from_object(
    value: Mapping[str, Any],
) -> KubernetesPodUsage | None:
    """Parse one PodMetrics object."""

    metadata = _mapping(
        value.get("metadata")
    )

    name = _text(
        metadata.get("name")
    )

    namespace = _text(
        metadata.get(
            "namespace"
        )
    )

    if (
        name is None
        or namespace is None
    ):
        return None

    containers: list[
        KubernetesContainerUsage
    ] = []

    for item in _sequence(
        value.get("containers")
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        selected = (
            container_usage_from_object(
                item
            )
        )

        if selected is not None:
            containers.append(selected)

    return KubernetesPodUsage(
        name=name,
        namespace=namespace,
        timestamp=_sample_timestamp(
            value.get("timestamp")
        ),
        window=_text(
            value.get("window")
        ),
        containers=tuple(containers),
    )


def node_usage_from_object(
    value: Mapping[str, Any],
) -> KubernetesNodeUsage | None:
    """Parse one NodeMetrics object."""

    metadata = _mapping(
        value.get("metadata")
    )

    name = _text(
        metadata.get("name")
    )

    if name is None:
        return None

    usage = _mapping(
        value.get("usage")
    )

    cpu = _text(
        usage.get(
            CPU_RESOURCE_NAME
        )
    )

    memory = _text(
        usage.get(
            MEMORY_RESOURCE_NAME
        )
    )

    return KubernetesNodeUsage(
        name=name,
        timestamp=_sample_timestamp(
            value.get("timestamp")
        ),
        window=_text(
            value.get("window")
        ),
        cpu=cpu,
        memory=memory,
        cpu_cores=(
            cpu_quantity_cores(cpu)
            if cpu is not None
            else None
        ),
        memory_bytes=(
            byte_quantity(memory)
            if memory is not None
            else None
        ),
    )


# ---------------------------------------------------------------------------
# Inventory indexes
# ---------------------------------------------------------------------------

def _node_index(
    nodes: Sequence[
        KubernetesNode
    ],
) -> Mapping[str, KubernetesNode]:
    """Build Node name index."""

    return MappingProxyType(
        {
            node.name: node
            for node in nodes
        }
    )


def _pod_index(
    pods: Sequence[
        KubernetesPod
    ],
) -> Mapping[
    tuple[str, str],
    KubernetesPod,
]:
    """Build namespace/name Pod index."""

    return MappingProxyType(
        {
            (
                pod.namespace,
                pod.name,
            ): pod
            for pod in pods
        }
    )


def _container_index(
    containers: Sequence[
        KubernetesContainer
    ],
) -> Mapping[
    tuple[str, str, str],
    KubernetesContainer,
]:
    """Build namespace/Pod/container index."""

    return MappingProxyType(
        {
            (
                container.namespace,
                container.pod_name,
                container.name,
            ): container
            for container
            in containers
        }
    )


# ---------------------------------------------------------------------------
# Metric creation
# ---------------------------------------------------------------------------

def _usage_metric(
    *,
    cluster: KubernetesClusterIdentity,
    resource_id: str,
    name: str,
    value: float | int,
    unit: str,
    timestamp: Any,
    dimensions: Mapping[str, str],
    quantity: str | None,
    window: str | None,
) -> KubernetesMetric:
    """Build one usage metric."""

    return KubernetesMetric(
        resource_id=resource_id,
        cluster_id=cluster.cluster_id,
        name=name,
        value=float(value),
        unit=unit,
        metric_type=(
            KubernetesMetricType.GAUGE
        ),
        timestamp=timestamp,
        dimensions=dimensions,
        attributes={
            "source": (
                "metrics.k8s.io"
            ),
            "quantity": quantity,
            "window": window,
        },
    )


def _utilization_metric(
    *,
    cluster: KubernetesClusterIdentity,
    resource_id: str,
    name: str,
    value: float,
    timestamp: Any,
    dimensions: Mapping[str, str],
    denominator_type: str,
    usage: float | int,
    denominator: float | int,
    window: str | None,
) -> KubernetesMetric:
    """Build one utilization percentage."""

    return KubernetesMetric(
        resource_id=resource_id,
        cluster_id=cluster.cluster_id,
        name=name,
        value=value,
        unit="%",
        metric_type=(
            KubernetesMetricType.GAUGE
        ),
        timestamp=timestamp,
        dimensions=dimensions,
        attributes={
            "source": (
                "metrics.k8s.io"
            ),
            "denominator_type": (
                denominator_type
            ),
            "usage": usage,
            "denominator": denominator,
            "window": window,
        },
    )


def node_usage_metrics(
    cluster: KubernetesClusterIdentity,
    usage: KubernetesNodeUsage,
    *,
    node: KubernetesNode | None = None,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build Node usage and allocatable-utilization metrics."""

    resource_id = node_resource_id(
        cluster.cluster_id,
        usage.name,
        uid=(
            node.uid
            if node is not None
            else None
        ),
    )

    dimensions = {
        "kubernetes.node.name": (
            usage.name
        ),
    }

    output: list[
        KubernetesMetric
    ] = []

    if usage.cpu_cores is not None:
        output.append(
            _usage_metric(
                cluster=cluster,
                resource_id=resource_id,
                name=(
                    "kubernetes.node.cpu.usage"
                ),
                value=usage.cpu_cores,
                unit="{cpu}",
                timestamp=usage.timestamp,
                dimensions=dimensions,
                quantity=usage.cpu,
                window=usage.window,
            )
        )

        allocatable_cpu = (
            cpu_quantity_cores(
                node.allocatable.get("cpu")
            )
            if node is not None
            else None
        )

        utilization = _percent(
            usage.cpu_cores,
            allocatable_cpu,
        )

        if utilization is not None:
            output.append(
                _utilization_metric(
                    cluster=cluster,
                    resource_id=resource_id,
                    name=(
                        "kubernetes.node.cpu."
                        "allocatable_utilization"
                    ),
                    value=utilization,
                    timestamp=(
                        usage.timestamp
                    ),
                    dimensions=dimensions,
                    denominator_type=(
                        "allocatable"
                    ),
                    usage=(
                        usage.cpu_cores
                    ),
                    denominator=(
                        allocatable_cpu
                    ),
                    window=usage.window,
                )
            )

    if usage.memory_bytes is not None:
        output.append(
            _usage_metric(
                cluster=cluster,
                resource_id=resource_id,
                name=(
                    "kubernetes.node.memory.usage"
                ),
                value=(
                    usage.memory_bytes
                ),
                unit="By",
                timestamp=usage.timestamp,
                dimensions=dimensions,
                quantity=usage.memory,
                window=usage.window,
            )
        )

        allocatable_memory = (
            byte_quantity(
                node.allocatable.get(
                    "memory"
                )
            )
            if node is not None
            else None
        )

        utilization = _percent(
            usage.memory_bytes,
            allocatable_memory,
        )

        if utilization is not None:
            output.append(
                _utilization_metric(
                    cluster=cluster,
                    resource_id=resource_id,
                    name=(
                        "kubernetes.node.memory."
                        "allocatable_utilization"
                    ),
                    value=utilization,
                    timestamp=(
                        usage.timestamp
                    ),
                    dimensions=dimensions,
                    denominator_type=(
                        "allocatable"
                    ),
                    usage=(
                        usage.memory_bytes
                    ),
                    denominator=(
                        allocatable_memory
                    ),
                    window=usage.window,
                )
            )

    return tuple(output)


def pod_usage_metrics(
    cluster: KubernetesClusterIdentity,
    usage: KubernetesPodUsage,
    *,
    pod: KubernetesPod | None = None,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build aggregate Pod usage metrics."""

    resource_id = pod_resource_id(
        cluster.cluster_id,
        usage.namespace,
        usage.name,
        uid=(
            pod.uid
            if pod is not None
            else None
        ),
    )

    dimensions = {
        "kubernetes.namespace.name": (
            usage.namespace
        ),
        "kubernetes.pod.name": (
            usage.name
        ),
    }

    output: list[
        KubernetesMetric
    ] = []

    if usage.cpu_cores is not None:
        output.append(
            _usage_metric(
                cluster=cluster,
                resource_id=resource_id,
                name=(
                    "kubernetes.pod.cpu.usage"
                ),
                value=usage.cpu_cores,
                unit="{cpu}",
                timestamp=usage.timestamp,
                dimensions=dimensions,
                quantity=None,
                window=usage.window,
            )
        )

    if usage.memory_bytes is not None:
        output.append(
            _usage_metric(
                cluster=cluster,
                resource_id=resource_id,
                name=(
                    "kubernetes.pod.memory.usage"
                ),
                value=(
                    usage.memory_bytes
                ),
                unit="By",
                timestamp=usage.timestamp,
                dimensions=dimensions,
                quantity=None,
                window=usage.window,
            )
        )

    return tuple(output)


def container_usage_metrics(
    cluster: KubernetesClusterIdentity,
    pod_usage: KubernetesPodUsage,
    usage: KubernetesContainerUsage,
    *,
    pod: KubernetesPod | None = None,
    container: KubernetesContainer | None = None,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build container usage and request/limit utilization metrics."""

    if container is not None:
        resource_id = (
            kubernetes_container_resource_id(
                cluster,
                container,
            )
        )

    else:
        pod_id = pod_resource_id(
            cluster.cluster_id,
            pod_usage.namespace,
            pod_usage.name,
            uid=(
                pod.uid
                if pod is not None
                else None
            ),
        )

        from .schema import (
            KubernetesResourceKind,
            container_resource_id,
        )

        resource_id = (
            container_resource_id(
                cluster_id=(
                    cluster.cluster_id
                ),
                pod_resource_id_value=(
                    pod_id
                ),
                container_name=(
                    usage.name
                ),
                container_kind=(
                    KubernetesResourceKind.CONTAINER
                ),
            )
        )

    dimensions = {
        "kubernetes.namespace.name": (
            pod_usage.namespace
        ),
        "kubernetes.pod.name": (
            pod_usage.name
        ),
        "kubernetes.container.name": (
            usage.name
        ),
    }

    output: list[
        KubernetesMetric
    ] = []

    if usage.cpu_cores is not None:
        output.append(
            _usage_metric(
                cluster=cluster,
                resource_id=resource_id,
                name=(
                    "kubernetes.container.cpu.usage"
                ),
                value=usage.cpu_cores,
                unit="{cpu}",
                timestamp=(
                    pod_usage.timestamp
                ),
                dimensions=dimensions,
                quantity=usage.cpu,
                window=pod_usage.window,
            )
        )

        if container is not None:
            cpu_request = (
                cpu_quantity_cores(
                    container.resources.requests.get(
                        "cpu"
                    )
                )
            )

            cpu_limit = (
                cpu_quantity_cores(
                    container.resources.limits.get(
                        "cpu"
                    )
                )
            )

            request_ratio = _percent(
                usage.cpu_cores,
                cpu_request,
            )

            limit_ratio = _percent(
                usage.cpu_cores,
                cpu_limit,
            )

            if request_ratio is not None:
                output.append(
                    _utilization_metric(
                        cluster=cluster,
                        resource_id=(
                            resource_id
                        ),
                        name=(
                            "kubernetes.container.cpu."
                            "request_utilization"
                        ),
                        value=(
                            request_ratio
                        ),
                        timestamp=(
                            pod_usage.timestamp
                        ),
                        dimensions=dimensions,
                        denominator_type=(
                            "request"
                        ),
                        usage=(
                            usage.cpu_cores
                        ),
                        denominator=(
                            cpu_request
                        ),
                        window=(
                            pod_usage.window
                        ),
                    )
                )

            if limit_ratio is not None:
                output.append(
                    _utilization_metric(
                        cluster=cluster,
                        resource_id=(
                            resource_id
                        ),
                        name=(
                            "kubernetes.container.cpu."
                            "limit_utilization"
                        ),
                        value=(
                            limit_ratio
                        ),
                        timestamp=(
                            pod_usage.timestamp
                        ),
                        dimensions=dimensions,
                        denominator_type=(
                            "limit"
                        ),
                        usage=(
                            usage.cpu_cores
                        ),
                        denominator=(
                            cpu_limit
                        ),
                        window=(
                            pod_usage.window
                        ),
                    )
                )

    if usage.memory_bytes is not None:
        output.append(
            _usage_metric(
                cluster=cluster,
                resource_id=resource_id,
                name=(
                    "kubernetes.container.memory.usage"
                ),
                value=(
                    usage.memory_bytes
                ),
                unit="By",
                timestamp=(
                    pod_usage.timestamp
                ),
                dimensions=dimensions,
                quantity=usage.memory,
                window=pod_usage.window,
            )
        )

        if container is not None:
            memory_request = (
                byte_quantity(
                    container.resources.requests.get(
                        "memory"
                    )
                )
            )

            memory_limit = (
                byte_quantity(
                    container.resources.limits.get(
                        "memory"
                    )
                )
            )

            request_ratio = _percent(
                usage.memory_bytes,
                memory_request,
            )

            limit_ratio = _percent(
                usage.memory_bytes,
                memory_limit,
            )

            if request_ratio is not None:
                output.append(
                    _utilization_metric(
                        cluster=cluster,
                        resource_id=(
                            resource_id
                        ),
                        name=(
                            "kubernetes.container.memory."
                            "request_utilization"
                        ),
                        value=(
                            request_ratio
                        ),
                        timestamp=(
                            pod_usage.timestamp
                        ),
                        dimensions=dimensions,
                        denominator_type=(
                            "request"
                        ),
                        usage=(
                            usage.memory_bytes
                        ),
                        denominator=(
                            memory_request
                        ),
                        window=(
                            pod_usage.window
                        ),
                    )
                )

            if limit_ratio is not None:
                output.append(
                    _utilization_metric(
                        cluster=cluster,
                        resource_id=(
                            resource_id
                        ),
                        name=(
                            "kubernetes.container.memory."
                            "limit_utilization"
                        ),
                        value=(
                            limit_ratio
                        ),
                        timestamp=(
                            pod_usage.timestamp
                        ),
                        dimensions=dimensions,
                        denominator_type=(
                            "limit"
                        ),
                        usage=(
                            usage.memory_bytes
                        ),
                        denominator=(
                            memory_limit
                        ),
                        window=(
                            pod_usage.window
                        ),
                    )
                )

    return tuple(output)


# ---------------------------------------------------------------------------
# Discovery and collection
# ---------------------------------------------------------------------------

def _select_metrics_gvr(
    discovery: KubernetesDiscoveryResult,
    resource: str,
) -> Any | None:
    """Select the best discovered Metrics API resource."""

    preferred = discovery.preferred(
        group=METRICS_API_GROUP,
        resource=resource,
    )

    if preferred is not None:
        return preferred

    for version in (
        SUPPORTED_METRICS_VERSIONS
    ):
        selected = discovery.find(
            group=METRICS_API_GROUP,
            version=version,
            resource=resource,
        )

        if selected is not None:
            return selected

    return None


def _missing_api_issue(
    *,
    resource: str,
) -> KubernetesCollectorIssue:
    """Build an issue for an unavailable Metrics API."""

    return KubernetesCollectorIssue(
        domain=KubernetesDomain.METRIC,
        code=(
            "metrics_"
            + resource
            + "_api_not_discovered"
        ),
        message=(
            f"The {METRICS_API_GROUP} {resource} API "
            "was not present in discovery. Metrics Server "
            "may be absent or unavailable."
        ),
        severity=(
            KubernetesIssueSeverity.INFO
        ),
        observed_at=utc_now(),
        api_group=(
            METRICS_API_GROUP
        ),
        api_resource=resource,
        retryable=False,
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_metrics_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    nodes: Sequence[
        KubernetesNode
    ] = (),
    pods: Sequence[
        KubernetesPod
    ] = (),
    containers: Sequence[
        KubernetesContainer
    ] = (),
) -> KubernetesMetricsCollection:
    """Collect live Kubernetes resource usage."""

    observed_at = utc_now()

    node_gvr = _select_metrics_gvr(
        discovery,
        "nodes",
    )

    pod_gvr = _select_metrics_gvr(
        discovery,
        "pods",
    )

    issues: list[
        KubernetesCollectorIssue
    ] = []

    observations: list[
        KubernetesAPIObservation
    ] = []

    node_listing: (
        KubernetesListResult
        | None
    ) = None

    pod_listing: (
        KubernetesListResult
        | None
    ) = None

    if node_gvr is None:
        issues.append(
            _missing_api_issue(
                resource="nodes"
            )
        )

    else:
        node_listing = (
            client.list_resources(
                node_gvr,
                domain=(
                    KubernetesDomain.METRIC
                ),
            )
        )

        issues.extend(
            node_listing.issues
        )

        observations.extend(
            node_listing.observations
        )

    if pod_gvr is None:
        issues.append(
            _missing_api_issue(
                resource="pods"
            )
        )

    else:
        pod_listing = (
            client.list_resources(
                pod_gvr,
                domain=(
                    KubernetesDomain.METRIC
                ),
            )
        )

        issues.extend(
            pod_listing.issues
        )

        observations.extend(
            pod_listing.observations
        )

    node_usage: list[
        KubernetesNodeUsage
    ] = []

    if node_listing is not None:
        for item in node_listing.items:
            usage = (
                node_usage_from_object(
                    item
                )
            )

            if usage is not None:
                node_usage.append(
                    usage
                )

    pod_usage: list[
        KubernetesPodUsage
    ] = []

    if pod_listing is not None:
        for item in pod_listing.items:
            usage = (
                pod_usage_from_object(
                    item
                )
            )

            if usage is not None:
                pod_usage.append(
                    usage
                )

    nodes_by_name = _node_index(
        nodes
    )

    pods_by_name = _pod_index(
        pods
    )

    containers_by_name = (
        _container_index(
            containers
        )
    )

    metrics: list[
        KubernetesMetric
    ] = []

    matched_node_count = 0
    matched_pod_count = 0
    matched_container_count = 0

    for usage in node_usage:
        node = nodes_by_name.get(
            usage.name
        )

        if node is not None:
            matched_node_count += 1

        metrics.extend(
            node_usage_metrics(
                cluster,
                usage,
                node=node,
            )
        )

    for usage in pod_usage:
        pod = pods_by_name.get(
            (
                usage.namespace,
                usage.name,
            )
        )

        if pod is not None:
            matched_pod_count += 1

        metrics.extend(
            pod_usage_metrics(
                cluster,
                usage,
                pod=pod,
            )
        )

        for container_usage in (
            usage.containers
        ):
            container = (
                containers_by_name.get(
                    (
                        usage.namespace,
                        usage.name,
                        container_usage.name,
                    )
                )
            )

            if container is not None:
                matched_container_count += 1

            metrics.extend(
                container_usage_metrics(
                    cluster,
                    usage,
                    container_usage,
                    pod=pod,
                    container=container,
                )
            )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    metrics.extend(
        (
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.metrics.nodes"
                ),
                value=float(
                    len(node_usage)
                ),
                unit="{node}",
                timestamp=observed_at,
                attributes={
                    "source": (
                        METRICS_API_GROUP
                    ),
                },
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.metrics.pods"
                ),
                value=float(
                    len(pod_usage)
                ),
                unit="{pod}",
                timestamp=observed_at,
                attributes={
                    "source": (
                        METRICS_API_GROUP
                    ),
                },
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.metrics.containers"
                ),
                value=float(
                    sum(
                        len(
                            usage.containers
                        )
                        for usage
                        in pod_usage
                    )
                ),
                unit="{container}",
                timestamp=observed_at,
                attributes={
                    "source": (
                        METRICS_API_GROUP
                    ),
                },
            ),
        )
    )

    unmatched_nodes = (
        len(node_usage)
        - matched_node_count
    )

    unmatched_pods = (
        len(pod_usage)
        - matched_pod_count
    )

    total_container_samples = sum(
        len(usage.containers)
        for usage in pod_usage
    )

    unmatched_containers = (
        total_container_samples
        - matched_container_count
    )

    if (
        unmatched_nodes
        or unmatched_pods
        or unmatched_containers
    ):
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.METRIC
                ),
                code=(
                    "metrics_inventory_correlation_incomplete"
                ),
                message=(
                    "Some Metrics API samples could not be "
                    "correlated with the current inventory snapshot."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "unmatched_nodes": (
                        unmatched_nodes
                    ),
                    "unmatched_pods": (
                        unmatched_pods
                    ),
                    "unmatched_containers": (
                        unmatched_containers
                    ),
                    "possible_reason": (
                        "resource churn or partial inventory access"
                    ),
                },
            )
        )

    collection_available = (
        node_listing is not None
        or pod_listing is not None
    )

    collection_complete = (
        node_listing is not None
        and pod_listing is not None
        and node_listing.complete
        and pod_listing.complete
    )

    metric_name_counts = Counter(
        metric.name
        for metric in metrics
    )

    return KubernetesMetricsCollection(
        cluster=cluster,
        node_usage=tuple(
            node_usage
        ),
        pod_usage=tuple(
            pod_usage
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "metrics_api_available": (
                collection_available
            ),
            "collection_complete": (
                collection_complete
            ),
            "node_sample_count": (
                len(node_usage)
            ),
            "pod_sample_count": (
                len(pod_usage)
            ),
            "container_sample_count": (
                total_container_samples
            ),
            "matched_node_count": (
                matched_node_count
            ),
            "matched_pod_count": (
                matched_pod_count
            ),
            "matched_container_count": (
                matched_container_count
            ),
            "unmatched_node_count": (
                unmatched_nodes
            ),
            "unmatched_pod_count": (
                unmatched_pods
            ),
            "unmatched_container_count": (
                unmatched_containers
            ),
            "metric_count": len(
                metrics
            ),
            "metric_name_counts": dict(
                sorted(
                    metric_name_counts.items()
                )
            ),
            "node_api_version": (
                node_listing.gvr.version
                if node_listing
                is not None
                else None
            ),
            "pod_api_version": (
                pod_listing.gvr.version
                if pod_listing
                is not None
                else None
            ),
            "node_resource_version": (
                node_listing.metadata.resource_version
                if node_listing
                is not None
                else None
            ),
            "pod_resource_version": (
                pod_listing.metadata.resource_version
                if pod_listing
                is not None
                else None
            ),
        },
    )


def collect_metrics_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    nodes: Sequence[
        KubernetesNode
    ] = (),
    pods: Sequence[
        KubernetesPod
    ] = (),
    containers: Sequence[
        KubernetesContainer
    ] = (),
) -> KubernetesCollectionResult:
    """Collect usage metrics through the common result contract."""

    collected = collect_metrics_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
        nodes=nodes,
        pods=pods,
        containers=containers,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.METRIC,
        cluster=cluster,
        metrics=collected.metrics,
        issues=collected.issues,
        api_observations=(
            collected.api_observations
        ),
        attributes=(
            collected.attributes
        ),
        observed_at=utc_now(),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KubernetesContainerUsage",
    "KubernetesMetricsCollection",
    "KubernetesNodeUsage",
    "KubernetesPodUsage",
    "collect_metrics_domain",
    "collect_metrics_result",
    "container_usage_from_object",
    "container_usage_metrics",
    "node_usage_from_object",
    "node_usage_metrics",
    "pod_usage_from_object",
    "pod_usage_metrics",
]
