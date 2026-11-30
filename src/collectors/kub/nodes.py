"""
Kubernetes Node inventory and capacity collector.

Coverage:

- Node identity and UID
- Ready, pressure, network, and kubelet conditions
- capacity and allocatable resources
- CPU, memory, ephemeral storage, pods, and huge pages
- extended resources such as GPUs
- kubelet, kube-proxy, runtime, kernel, and OS versions
- provider ID
- machine, system, and boot identifiers
- internal/external IP addresses
- hostname
- pod CIDRs
- taints and unschedulable state
- topology, architecture, and OS labels
- Node lease references
- cluster-to-node relationships
- capacity, allocatable, reservation, and utilization metrics
- stable evidence for correlating Kubernetes Nodes with Linux hosts

Security boundary:

Node labels and annotations are filtered by kub/client.py. Credentials and
ServiceAccount token values are never collected.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal, InvalidOperation
from types import MappingProxyType
from typing import Any

from .client import (
    KubernetesAPIClient,
    KubernetesDiscoveryResult,
    KubernetesListResult,
    object_metadata,
)
from .schema import (
    KubernetesAPIObservation,
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesCondition,
    KubernetesDomain,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesObjectReference,
    KubernetesRelationship,
    KubernetesRelationshipType,
    KubernetesResource,
    KubernetesResourceKind,
    KubernetesResourceScope,
    KubernetesState,
    cluster_resource_id,
    node_resource_id,
    parse_kubernetes_timestamp,
    utc_now,
)


# ---------------------------------------------------------------------------
# Quantity parsing
# ---------------------------------------------------------------------------

_BINARY_SUFFIXES = MappingProxyType(
    {
        "Ki": Decimal(1024),
        "Mi": Decimal(1024) ** 2,
        "Gi": Decimal(1024) ** 3,
        "Ti": Decimal(1024) ** 4,
        "Pi": Decimal(1024) ** 5,
        "Ei": Decimal(1024) ** 6,
    }
)

_DECIMAL_SUFFIXES = MappingProxyType(
    {
        "n": Decimal("1e-9"),
        "u": Decimal("1e-6"),
        "m": Decimal("1e-3"),
        "": Decimal(1),
        "k": Decimal("1e3"),
        "K": Decimal("1e3"),
        "M": Decimal("1e6"),
        "G": Decimal("1e9"),
        "T": Decimal("1e12"),
        "P": Decimal("1e15"),
        "E": Decimal("1e18"),
    }
)

_QUANTITY = re.compile(
    r"""
    ^
    (?P<number>
        [+-]?
        (?:
            \d+(?:\.\d*)?
            |
            \.\d+
        )
        (?:[eE][+-]?\d+)?
    )
    (?P<suffix>
        Ki|Mi|Gi|Ti|Pi|Ei|
        n|u|m|k|K|M|G|T|P|E
    )?
    $
    """,
    re.VERBOSE,
)


def parse_quantity(
    value: Any,
) -> Decimal | None:
    """
    Parse a Kubernetes resource.Quantity value.

    Examples:

    - 250m -> 0.250
    - 4 -> 4
    - 8Gi -> 8589934592
    - 100M -> 100000000
    - 1e3 -> 1000
    """

    if value is None:
        return None

    text = str(value).strip()

    if not text:
        return None

    match = _QUANTITY.fullmatch(
        text
    )

    if match is None:
        return None

    try:
        number = Decimal(
            match.group("number")
        )
    except InvalidOperation:
        return None

    suffix = match.group(
        "suffix"
    ) or ""

    multiplier = (
        _BINARY_SUFFIXES.get(
            suffix
        )
    )

    if multiplier is None:
        multiplier = (
            _DECIMAL_SUFFIXES.get(
                suffix
            )
        )

    if multiplier is None:
        return None

    return number * multiplier


def quantity_float(
    value: Any,
) -> float | None:
    """Parse a Kubernetes quantity as a float."""

    selected = parse_quantity(
        value
    )

    return (
        float(selected)
        if selected is not None
        else None
    )


def quantity_integer(
    value: Any,
) -> int | None:
    """Parse a Kubernetes quantity as an integer."""

    selected = parse_quantity(
        value
    )

    return (
        int(selected)
        if selected is not None
        else None
    )


def cpu_quantity_cores(
    value: Any,
) -> float | None:
    """Parse CPU quantity into CPU cores."""

    return quantity_float(value)


def byte_quantity(
    value: Any,
) -> int | None:
    """Parse memory/storage quantity into bytes."""

    return quantity_integer(value)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNodeAddress:
    """One Node status address."""

    address_type: str
    address: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNodeTaint:
    """One Node taint."""

    key: str
    effect: str

    value: str | None = None

    time_added: Any | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNodeSystemInfo:
    """Node status.nodeInfo metadata."""

    machine_id: str | None = None
    system_uuid: str | None = None
    boot_id: str | None = None

    kernel_version: str | None = None
    os_image: str | None = None

    container_runtime_version: str | None = None
    kubelet_version: str | None = None
    kube_proxy_version: str | None = None

    operating_system: str | None = None
    architecture: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNode:
    """Detailed Kubernetes Node."""

    name: str
    uid: str | None

    state: KubernetesState

    provider_id: str | None = None

    pod_cidr: str | None = None
    pod_cidrs: tuple[str, ...] = ()

    unschedulable: bool = False

    addresses: tuple[
        KubernetesNodeAddress,
        ...
    ] = ()

    taints: tuple[
        KubernetesNodeTaint,
        ...
    ] = ()

    conditions: tuple[
        KubernetesCondition,
        ...
    ] = ()

    capacity: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    allocatable: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    system_info: KubernetesNodeSystemInfo = field(
        default_factory=KubernetesNodeSystemInfo
    )

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    creation_timestamp: Any | None = None
    deletion_timestamp: Any | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "pod_cidrs",
            "addresses",
            "taints",
            "conditions",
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
            "capacity",
            MappingProxyType(
                dict(self.capacity)
            ),
        )

        object.__setattr__(
            self,
            "allocatable",
            MappingProxyType(
                dict(self.allocatable)
            ),
        )

        object.__setattr__(
            self,
            "labels",
            MappingProxyType(
                dict(self.labels)
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            MappingProxyType(
                dict(self.annotations)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNodesCollection:
    """Detailed Node-domain result."""

    cluster: KubernetesClusterIdentity

    nodes: tuple[
        KubernetesNode,
        ...
    ] = ()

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
            "nodes",
            "resources",
            "relationships",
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
    """Normalize a sequence-like value."""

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
    """Normalize optional text."""

    if value is None:
        return None

    selected = str(
        value
    ).strip()

    return (
        selected
        if selected
        else None
    )


def _string_mapping(
    value: Any,
) -> Mapping[str, str]:
    """Normalize a Kubernetes quantity/string mapping."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    return MappingProxyType(
        {
            str(key): str(item)
            for key, item
            in value.items()
            if key is not None
            and item is not None
        }
    )


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_node_conditions(
    value: Any,
) -> tuple[
    KubernetesCondition,
    ...
]:
    """Parse Node status conditions."""

    output: list[
        KubernetesCondition
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        condition_type = _text(
            item.get("type")
        )

        status = _text(
            item.get("status")
        )

        if (
            condition_type is None
            or status is None
        ):
            continue

        output.append(
            KubernetesCondition(
                condition_type=(
                    condition_type
                ),
                status=status,
                reason=_text(
                    item.get("reason")
                ),
                message=_text(
                    item.get("message")
                ),
                last_transition_time=(
                    parse_kubernetes_timestamp(
                        item.get(
                            "lastTransitionTime"
                        )
                    )
                ),
                last_probe_time=(
                    parse_kubernetes_timestamp(
                        item.get(
                            "lastHeartbeatTime"
                        )
                        or item.get(
                            "lastProbeTime"
                        )
                    )
                ),
            )
        )

    return tuple(output)


def parse_node_addresses(
    value: Any,
) -> tuple[
    KubernetesNodeAddress,
    ...
]:
    """Parse Node addresses."""

    output: list[
        KubernetesNodeAddress
    ] = []

    seen: set[
        tuple[str, str]
    ] = set()

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        address_type = _text(
            item.get("type")
        )

        address = _text(
            item.get("address")
        )

        if (
            not address_type
            or not address
        ):
            continue

        identity = (
            address_type,
            address,
        )

        if identity in seen:
            continue

        seen.add(identity)

        output.append(
            KubernetesNodeAddress(
                address_type=(
                    address_type
                ),
                address=address,
            )
        )

    return tuple(output)


def parse_node_taints(
    value: Any,
) -> tuple[
    KubernetesNodeTaint,
    ...
]:
    """Parse Node taints."""

    output: list[
        KubernetesNodeTaint
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        key = _text(
            item.get("key")
        )

        effect = _text(
            item.get("effect")
        )

        if (
            not key
            or not effect
        ):
            continue

        output.append(
            KubernetesNodeTaint(
                key=key,
                value=_text(
                    item.get("value")
                ),
                effect=effect,
                time_added=(
                    parse_kubernetes_timestamp(
                        item.get(
                            "timeAdded"
                        )
                    )
                ),
            )
        )

    return tuple(output)


def parse_node_system_info(
    value: Any,
) -> KubernetesNodeSystemInfo:
    """Parse status.nodeInfo."""

    selected = _mapping(value)

    return KubernetesNodeSystemInfo(
        machine_id=_text(
            selected.get(
                "machineID"
            )
        ),
        system_uuid=_text(
            selected.get(
                "systemUUID"
            )
        ),
        boot_id=_text(
            selected.get(
                "bootID"
            )
        ),
        kernel_version=_text(
            selected.get(
                "kernelVersion"
            )
        ),
        os_image=_text(
            selected.get(
                "osImage"
            )
        ),
        container_runtime_version=(
            _text(
                selected.get(
                    "containerRuntimeVersion"
                )
            )
        ),
        kubelet_version=_text(
            selected.get(
                "kubeletVersion"
            )
        ),
        kube_proxy_version=_text(
            selected.get(
                "kubeProxyVersion"
            )
        ),
        operating_system=_text(
            selected.get(
                "operatingSystem"
            )
        ),
        architecture=_text(
            selected.get(
                "architecture"
            )
        ),
    )


def node_state(
    conditions: Sequence[
        KubernetesCondition
    ],
    *,
    deleting: bool = False,
) -> KubernetesState:
    """Normalize Node condition state."""

    if deleting:
        return KubernetesState.DELETING

    by_type = {
        condition.condition_type:
            condition
        for condition
        in conditions
    }

    ready = by_type.get(
        "Ready"
    )

    if ready is None:
        return KubernetesState.UNKNOWN

    if ready.status.lower() != "true":
        return KubernetesState.UNAVAILABLE

    pressure_types = (
        "MemoryPressure",
        "DiskPressure",
        "PIDPressure",
        "NetworkUnavailable",
    )

    if any(
        (
            by_type.get(
                condition_type
            )
            is not None
            and by_type[
                condition_type
            ].status.lower()
            == "true"
        )
        for condition_type
        in pressure_types
    ):
        return KubernetesState.DEGRADED

    return KubernetesState.READY


def node_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesNode | None:
    """Convert one Kubernetes Node API object."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    spec = _mapping(
        value.get("spec")
    )

    status = _mapping(
        value.get("status")
    )

    conditions = (
        parse_node_conditions(
            status.get("conditions")
        )
    )

    pod_cidrs = tuple(
        str(item)
        for item
        in _sequence(
            spec.get("podCIDRs")
        )
        if item
    )

    pod_cidr = _text(
        spec.get("podCIDR")
    )

    if (
        pod_cidr
        and pod_cidr
        not in pod_cidrs
    ):
        pod_cidrs = (
            pod_cidr,
            *pod_cidrs,
        )

    return KubernetesNode(
        name=metadata.name,
        uid=metadata.uid,
        state=node_state(
            conditions,
            deleting=(
                metadata.deletion_timestamp
                is not None
            ),
        ),
        provider_id=_text(
            spec.get("providerID")
        ),
        pod_cidr=pod_cidr,
        pod_cidrs=pod_cidrs,
        unschedulable=bool(
            spec.get(
                "unschedulable",
                False,
            )
        ),
        addresses=parse_node_addresses(
            status.get("addresses")
        ),
        taints=parse_node_taints(
            spec.get("taints")
        ),
        conditions=conditions,
        capacity=_string_mapping(
            status.get("capacity")
        ),
        allocatable=_string_mapping(
            status.get(
                "allocatable"
            )
        ),
        system_info=(
            parse_node_system_info(
                status.get(
                    "nodeInfo"
                )
            )
        ),
        labels=metadata.labels,
        annotations=metadata.annotations,
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _topology_attributes(
    labels: Mapping[str, str],
) -> Mapping[str, str | None]:
    """Extract stable topology labels."""

    return MappingProxyType(
        {
            "region": (
                labels.get(
                    "topology.kubernetes.io/region"
                )
                or labels.get(
                    "failure-domain.beta.kubernetes.io/region"
                )
            ),
            "zone": (
                labels.get(
                    "topology.kubernetes.io/zone"
                )
                or labels.get(
                    "failure-domain.beta.kubernetes.io/zone"
                )
            ),
            "hostname": (
                labels.get(
                    "kubernetes.io/hostname"
                )
            ),
            "operating_system": (
                labels.get(
                    "kubernetes.io/os"
                )
                or labels.get(
                    "beta.kubernetes.io/os"
                )
            ),
            "architecture": (
                labels.get(
                    "kubernetes.io/arch"
                )
                or labels.get(
                    "beta.kubernetes.io/arch"
                )
            ),
            "instance_type": (
                labels.get(
                    "node.kubernetes.io/instance-type"
                )
                or labels.get(
                    "beta.kubernetes.io/instance-type"
                )
            ),
        }
    )


def _addresses_by_type(
    node: KubernetesNode,
) -> Mapping[
    str,
    tuple[str, ...],
]:
    """Group Node addresses by address type."""

    output: dict[
        str,
        list[str]
    ] = {}

    for address in node.addresses:
        output.setdefault(
            address.address_type,
            [],
        ).append(
            address.address
        )

    return MappingProxyType(
        {
            key: tuple(values)
            for key, values
            in output.items()
        }
    )


def node_resource(
    cluster: KubernetesClusterIdentity,
    node: KubernetesNode,
) -> KubernetesResource:
    """Build normalized Node resource."""

    topology = _topology_attributes(
        node.labels
    )

    return KubernetesResource(
        resource_id=node_resource_id(
            cluster.cluster_id,
            node.name,
            uid=node.uid,
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.NODE
        ),
        name=node.name,
        api_version="v1",
        kubernetes_kind="Node",
        state=node.state,
        uid=node.uid,
        creation_timestamp=(
            node.creation_timestamp
        ),
        deletion_timestamp=(
            node.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        parent_resource_id=(
            cluster_resource_id(
                cluster.cluster_id
            )
        ),
        conditions=node.conditions,
        labels=node.labels,
        annotations=node.annotations,
        attributes={
            "provider_id": (
                node.provider_id
            ),
            "pod_cidr": node.pod_cidr,
            "pod_cidrs": (
                node.pod_cidrs
            ),
            "unschedulable": (
                node.unschedulable
            ),
            "taints": tuple(
                {
                    "key": taint.key,
                    "value": taint.value,
                    "effect": taint.effect,
                    "time_added": (
                        taint.time_added
                    ),
                }
                for taint
                in node.taints
            ),
            "addresses": tuple(
                {
                    "type": (
                        address.address_type
                    ),
                    "address": (
                        address.address
                    ),
                }
                for address
                in node.addresses
            ),
            "addresses_by_type": dict(
                _addresses_by_type(
                    node
                )
            ),
            "capacity": dict(
                node.capacity
            ),
            "allocatable": dict(
                node.allocatable
            ),
            "machine_id": (
                node.system_info.machine_id
            ),
            "system_uuid": (
                node.system_info.system_uuid
            ),
            "boot_id": (
                node.system_info.boot_id
            ),
            "kernel_version": (
                node.system_info.kernel_version
            ),
            "os_image": (
                node.system_info.os_image
            ),
            "container_runtime_version": (
                node.system_info.container_runtime_version
            ),
            "kubelet_version": (
                node.system_info.kubelet_version
            ),
            "kube_proxy_version": (
                node.system_info.kube_proxy_version
            ),
            "operating_system": (
                node.system_info.operating_system
            ),
            "architecture": (
                node.system_info.architecture
            ),
            "topology": dict(
                topology
            ),
            # Strong Linux-host correlation evidence.
            "linux_host_correlation": {
                "machine_id": (
                    node.system_info.machine_id
                ),
                "system_uuid": (
                    node.system_info.system_uuid
                ),
                "boot_id": (
                    node.system_info.boot_id
                ),
                "hostname": (
                    topology.get(
                        "hostname"
                    )
                ),
                "internal_ips": (
                    _addresses_by_type(
                        node
                    ).get(
                        "InternalIP",
                        (),
                    )
                ),
                "kernel_version": (
                    node.system_info.kernel_version
                ),
                "architecture": (
                    node.system_info.architecture
                ),
                "operating_system": (
                    node.system_info.operating_system
                ),
            },
        },
        observed_at=node.observed_at,
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

_BYTE_RESOURCES = frozenset(
    {
        "memory",
        "ephemeral-storage",
        "storage",
    }
)


def _metric_name_fragment(
    resource_name: str,
) -> str:
    """Normalize resource name for metric names."""

    return re.sub(
        r"[^a-zA-Z0-9_]+",
        "_",
        resource_name,
    ).strip("_").lower()


def _resource_value(
    name: str,
    value: str,
) -> tuple[
    float | None,
    str,
]:
    """Parse Node resource quantity with a suitable unit."""

    if name == "cpu":
        return (
            cpu_quantity_cores(
                value
            ),
            "{cpu}",
        )

    if (
        name in _BYTE_RESOURCES
        or name.startswith(
            "hugepages-"
        )
    ):
        selected = byte_quantity(
            value
        )

        return (
            float(selected)
            if selected is not None
            else None,
            "By",
        )

    selected = quantity_float(
        value
    )

    return (
        selected,
        (
            "{pod}"
            if name == "pods"
            else "{resource}"
        ),
    )


def node_metrics(
    cluster: KubernetesClusterIdentity,
    node: KubernetesNode,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build capacity and allocatable Node metrics."""

    resource_id = node_resource_id(
        cluster.cluster_id,
        node.name,
        uid=node.uid,
    )

    output: list[
        KubernetesMetric
    ] = []

    dimensions = {
        "kubernetes.node.name": (
            node.name
        ),
    }

    all_names = set(
        node.capacity
    ) | set(
        node.allocatable
    )

    for name in sorted(
        all_names
    ):
        capacity_text = (
            node.capacity.get(name)
        )

        allocatable_text = (
            node.allocatable.get(name)
        )

        capacity_value: float | None = None
        allocatable_value: (
            float
            | None
        ) = None
        unit = "{resource}"

        if capacity_text is not None:
            (
                capacity_value,
                unit,
            ) = _resource_value(
                name,
                capacity_text,
            )

        if allocatable_text is not None:
            (
                allocatable_value,
                allocatable_unit,
            ) = _resource_value(
                name,
                allocatable_text,
            )

            if capacity_text is None:
                unit = allocatable_unit

        fragment = (
            _metric_name_fragment(
                name
            )
        )

        if capacity_value is not None:
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.node."
                        + fragment
                        + ".capacity"
                    ),
                    value=(
                        capacity_value
                    ),
                    unit=unit,
                    timestamp=(
                        node.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                    attributes={
                        "resource_name": (
                            name
                        ),
                        "resource_quantity": (
                            capacity_text
                        ),
                    },
                )
            )

        if allocatable_value is not None:
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.node."
                        + fragment
                        + ".allocatable"
                    ),
                    value=(
                        allocatable_value
                    ),
                    unit=unit,
                    timestamp=(
                        node.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                    attributes={
                        "resource_name": (
                            name
                        ),
                        "resource_quantity": (
                            allocatable_text
                        ),
                    },
                )
            )

        if (
            capacity_value is not None
            and capacity_value > 0
            and allocatable_value
            is not None
        ):
            reserved = max(
                0.0,
                capacity_value
                - allocatable_value,
            )

            output.extend(
                (
                    KubernetesMetric(
                        resource_id=(
                            resource_id
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        name=(
                            "kubernetes.node."
                            + fragment
                            + ".reserved"
                        ),
                        value=reserved,
                        unit=unit,
                        timestamp=(
                            node.observed_at
                        ),
                        dimensions=(
                            dimensions
                        ),
                        attributes={
                            "resource_name": (
                                name
                            ),
                        },
                    ),
                    KubernetesMetric(
                        resource_id=(
                            resource_id
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        name=(
                            "kubernetes.node."
                            + fragment
                            + ".allocatable_ratio"
                        ),
                        value=(
                            allocatable_value
                            / capacity_value
                            * 100.0
                        ),
                        unit="%",
                        timestamp=(
                            node.observed_at
                        ),
                        dimensions=(
                            dimensions
                        ),
                        attributes={
                            "resource_name": (
                                name
                            ),
                        },
                    ),
                )
            )

    ready = (
        1.0
        if node.state
        == KubernetesState.READY
        else 0.0
    )

    output.extend(
        (
            KubernetesMetric(
                resource_id=resource_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.node.ready"
                ),
                value=ready,
                unit="1",
                timestamp=(
                    node.observed_at
                ),
                dimensions=dimensions,
            ),
            KubernetesMetric(
                resource_id=resource_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.node.taints"
                ),
                value=float(
                    len(node.taints)
                ),
                unit="{taint}",
                timestamp=(
                    node.observed_at
                ),
                dimensions=dimensions,
            ),
            KubernetesMetric(
                resource_id=resource_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.node.unschedulable"
                ),
                value=(
                    1.0
                    if node.unschedulable
                    else 0.0
                ),
                unit="1",
                timestamp=(
                    node.observed_at
                ),
                dimensions=dimensions,
            ),
        )
    )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_nodes_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesNodesCollection:
    """Collect Kubernetes Nodes."""

    observed_at = utc_now()

    nodes_gvr = discovery.preferred(
        group="",
        resource="nodes",
    )

    if nodes_gvr is None:
        issue = KubernetesCollectorIssue(
            domain=KubernetesDomain.NODE,
            code="nodes_api_not_discovered",
            message=(
                "The Kubernetes Node API was not "
                "present in API discovery."
            ),
            severity=(
                KubernetesIssueSeverity.ERROR
            ),
            observed_at=observed_at,
            api_group="",
            api_version="v1",
            api_resource="nodes",
        )

        return KubernetesNodesCollection(
            cluster=cluster,
            issues=(
                issue,
            ),
            attributes={
                "node_count": 0,
                "collection_complete": (
                    False
                ),
            },
        )

    listed: KubernetesListResult = (
        client.list_resources(
            nodes_gvr,
            domain=(
                KubernetesDomain.NODE
            ),
        )
    )

    nodes: list[
        KubernetesNode
    ] = []

    for item in listed.items:
        node = node_from_object(
            item,
            observed_at=observed_at,
        )

        if node is not None:
            nodes.append(node)

    resources: list[
        KubernetesResource
    ] = []

    relationships: list[
        KubernetesRelationship
    ] = []

    metrics: list[
        KubernetesMetric
    ] = []

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    for node in nodes:
        resource = node_resource(
            cluster,
            node,
        )

        resources.append(resource)

        relationships.append(
            KubernetesRelationship(
                source_resource_id=(
                    root_id
                ),
                target_resource_id=(
                    resource.resource_id
                ),
                relationship=(
                    KubernetesRelationshipType.CONTAINS
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    observed_at
                ),
            )
        )

        metrics.extend(
            node_metrics(
                cluster,
                node,
            )
        )

    state_counts = Counter(
        node.state.value
        for node
        in nodes
    )

    os_counts = Counter(
        node.system_info.operating_system
        or "unknown"
        for node
        in nodes
    )

    architecture_counts = Counter(
        node.system_info.architecture
        or "unknown"
        for node
        in nodes
    )

    runtime_counts = Counter(
        node.system_info.container_runtime_version
        or "unknown"
        for node
        in nodes
    )

    ready_count = sum(
        1
        for node
        in nodes
        if node.state
        == KubernetesState.READY
    )

    degraded_count = sum(
        1
        for node
        in nodes
        if node.state
        in {
            KubernetesState.DEGRADED,
            KubernetesState.UNAVAILABLE,
            KubernetesState.FAILED,
        }
    )

    unschedulable_count = sum(
        1
        for node
        in nodes
        if node.unschedulable
    )

    metrics.extend(
        (
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.nodes"
                ),
                value=float(
                    len(nodes)
                ),
                unit="{node}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.nodes.ready"
                ),
                value=float(
                    ready_count
                ),
                unit="{node}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.nodes.degraded"
                ),
                value=float(
                    degraded_count
                ),
                unit="{node}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.nodes.unschedulable"
                ),
                value=float(
                    unschedulable_count
                ),
                unit="{node}",
                timestamp=observed_at,
            ),
        )
    )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        listed.issues
    )

    if degraded_count:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NODE
                ),
                code=(
                    "nodes_degraded_or_unavailable"
                ),
                message=(
                    f"{degraded_count} Kubernetes "
                    "Node(s) are degraded or unavailable."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "node_count": (
                        degraded_count
                    ),
                    "nodes": tuple(
                        node.name
                        for node
                        in nodes
                        if node.state
                        in {
                            KubernetesState.DEGRADED,
                            KubernetesState.UNAVAILABLE,
                            KubernetesState.FAILED,
                        }
                    )[:1000],
                },
            )
        )

    return KubernetesNodesCollection(
        cluster=cluster,
        nodes=tuple(nodes),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=(
            listed.observations
        ),
        attributes={
            "node_count": len(nodes),
            "ready_node_count": (
                ready_count
            ),
            "degraded_node_count": (
                degraded_count
            ),
            "unschedulable_node_count": (
                unschedulable_count
            ),
            "state_counts": dict(
                sorted(
                    state_counts.items()
                )
            ),
            "operating_systems": dict(
                sorted(
                    os_counts.items()
                )
            ),
            "architectures": dict(
                sorted(
                    architecture_counts.items()
                )
            ),
            "container_runtimes": dict(
                sorted(
                    runtime_counts.items()
                )
            ),
            "collection_complete": (
                listed.complete
            ),
            "resource_version": (
                listed.metadata.resource_version
            ),
        },
    )


def collect_nodes_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect Nodes through the common result contract."""

    collected = collect_nodes_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.NODE,
        cluster=cluster,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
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
    "KubernetesNode",
    "KubernetesNodeAddress",
    "KubernetesNodeSystemInfo",
    "KubernetesNodeTaint",
    "KubernetesNodesCollection",
    "byte_quantity",
    "collect_nodes_domain",
    "collect_nodes_result",
    "cpu_quantity_cores",
    "node_from_object",
    "node_metrics",
    "node_resource",
    "node_state",
    "parse_node_addresses",
    "parse_node_conditions",
    "parse_node_system_info",
    "parse_node_taints",
    "parse_quantity",
    "quantity_float",
    "quantity_integer",
]
