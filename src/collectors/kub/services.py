"""
Kubernetes Service and EndpointSlice collector.

Coverage:

- Services
- Service type
- ClusterIPs and IP families
- selectors
- Service ports and named target ports
- NodePorts
- external IPs
- external names
- LoadBalancer ingress addresses
- internal/external traffic policy
- session affinity
- health-check NodePort
- allocateLoadBalancerNodePorts
- loadBalancerClass
- publishNotReadyAddresses
- EndpointSlices
- EndpointSlice address type
- endpoint addresses
- endpoint ready/serving/terminating conditions
- target references
- endpoint Node and zone information
- EndpointSlice ports
- Service -> EndpointSlice relationships
- EndpointSlice -> Pod target relationships
- Service -> Pod routing relationships based on observed endpoints
- selector-based Service -> Pod relationships as explicitly marked inference
- Service and endpoint metrics
- RBAC-aware partial collection

Security boundary:

This collector uses Kubernetes networking metadata only. It does not collect
application traffic, HTTP headers, TLS private keys, Secret values, or
ServiceAccount credentials.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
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
    kubernetes_resource_id,
    namespace_resource_id,
    node_resource_id,
    pod_resource_id,
    utc_now,
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesServicePort:
    """One Kubernetes Service port."""

    port: int
    protocol: str = "TCP"

    name: str | None = None
    app_protocol: str | None = None

    target_port: str | int | None = None
    node_port: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLoadBalancerIngress:
    """One Service load-balancer ingress record."""

    ip: str | None = None
    hostname: str | None = None

    ip_mode: str | None = None

    ports: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "ports",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.ports
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesService:
    """One normalized Kubernetes Service."""

    name: str
    namespace: str
    uid: str | None

    state: KubernetesState

    service_type: str

    cluster_ip: str | None = None
    cluster_ips: tuple[str, ...] = ()

    ip_families: tuple[str, ...] = ()
    ip_family_policy: str | None = None

    selector: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    ports: tuple[
        KubernetesServicePort,
        ...
    ] = ()

    external_ips: tuple[str, ...] = ()
    external_name: str | None = None

    load_balancer_ingress: tuple[
        KubernetesLoadBalancerIngress,
        ...
    ] = ()

    external_traffic_policy: str | None = None
    internal_traffic_policy: str | None = None

    session_affinity: str | None = None
    session_affinity_timeout_seconds: int | None = None

    health_check_node_port: int | None = None

    publish_not_ready_addresses: bool = False
    allocate_load_balancer_node_ports: bool | None = None
    load_balancer_class: str | None = None

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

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
            "cluster_ips",
            "ip_families",
            "ports",
            "external_ips",
            "load_balancer_ingress",
            "owner_references",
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

        for name in (
            "selector",
            "labels",
            "annotations",
        ):
            object.__setattr__(
                self,
                name,
                MappingProxyType(
                    dict(
                        getattr(
                            self,
                            name,
                        )
                    )
                ),
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesEndpointPort:
    """One EndpointSlice port."""

    port: int | None = None
    name: str | None = None

    protocol: str | None = None
    app_protocol: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesEndpoint:
    """One EndpointSlice endpoint."""

    addresses: tuple[str, ...]

    ready: bool | None = None
    serving: bool | None = None
    terminating: bool | None = None

    hostname: str | None = None
    node_name: str | None = None
    zone: str | None = None

    target_reference: KubernetesObjectReference | None = None

    hints_for_zones: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "addresses",
            tuple(
                self.addresses
            ),
        )

        object.__setattr__(
            self,
            "hints_for_zones",
            tuple(
                self.hints_for_zones
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesEndpointSlice:
    """One Kubernetes EndpointSlice."""

    name: str
    namespace: str
    uid: str | None

    state: KubernetesState

    address_type: str

    service_name: str | None = None

    ports: tuple[
        KubernetesEndpointPort,
        ...
    ] = ()

    endpoints: tuple[
        KubernetesEndpoint,
        ...
    ] = ()

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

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
            "ports",
            "endpoints",
            "owner_references",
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
            "labels",
            MappingProxyType(
                dict(self.labels)
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            MappingProxyType(
                dict(
                    self.annotations
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesServicesCollection:
    """Detailed Service-domain collection."""

    cluster: KubernetesClusterIdentity

    services: tuple[
        KubernetesService,
        ...
    ] = ()

    endpoint_slices: tuple[
        KubernetesEndpointSlice,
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
            "services",
            "endpoint_slices",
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
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Helpers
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
    """Return a sequence as a tuple."""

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

    selected = str(value).strip()

    return (
        selected
        if selected
        else None
    )


def _integer(
    value: Any,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    if isinstance(
        value,
        bool,
    ):
        return int(value)

    try:
        return int(value)

    except (
        TypeError,
        ValueError,
    ):
        return None


def _boolean(
    value: Any,
) -> bool | None:
    """Return optional strict boolean."""

    return (
        value
        if isinstance(
            value,
            bool,
        )
        else None
    )


def _string_mapping(
    value: Any,
) -> Mapping[str, str]:
    """Normalize a string mapping."""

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


def _object_reference(
    value: Any,
    *,
    namespace: str | None = None,
) -> KubernetesObjectReference | None:
    """Parse one safe object reference."""

    if not isinstance(
        value,
        Mapping,
    ):
        return None

    api_version = _text(
        value.get(
            "apiVersion"
        )
    )

    kind = _text(
        value.get("kind")
    )

    name = _text(
        value.get("name")
    )

    if (
        api_version is None
        or kind is None
        or name is None
    ):
        return None

    return KubernetesObjectReference(
        api_version=api_version,
        kind=kind,
        name=name,
        namespace=(
            _text(
                value.get(
                    "namespace"
                )
            )
            or namespace
        ),
        uid=_text(
            value.get("uid")
        ),
        resource_version=_text(
            value.get(
                "resourceVersion"
            )
        ),
    )


# ---------------------------------------------------------------------------
# Service parsing
# ---------------------------------------------------------------------------

def parse_service_ports(
    value: Any,
) -> tuple[
    KubernetesServicePort,
    ...
]:
    """Parse Service ports."""

    output: list[
        KubernetesServicePort
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        port = _integer(
            item.get("port")
        )

        if (
            port is None
            or not (
                1 <= port <= 65535
            )
        ):
            continue

        target_port = item.get(
            "targetPort"
        )

        if not isinstance(
            target_port,
            (
                int,
                str,
            ),
        ):
            target_port = None

        node_port = _integer(
            item.get("nodePort")
        )

        if (
            node_port is not None
            and not (
                1
                <= node_port
                <= 65535
            )
        ):
            node_port = None

        output.append(
            KubernetesServicePort(
                name=_text(
                    item.get("name")
                ),
                port=port,
                protocol=(
                    _text(
                        item.get(
                            "protocol"
                        )
                    )
                    or "TCP"
                ),
                app_protocol=_text(
                    item.get(
                        "appProtocol"
                    )
                ),
                target_port=(
                    target_port
                ),
                node_port=node_port,
            )
        )

    return tuple(output)


def parse_load_balancer_ingress(
    value: Any,
) -> tuple[
    KubernetesLoadBalancerIngress,
    ...
]:
    """Parse Service status.loadBalancer.ingress."""

    output: list[
        KubernetesLoadBalancerIngress
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        ports: list[
            Mapping[str, Any]
        ] = []

        for port in _sequence(
            item.get("ports")
        ):
            if not isinstance(
                port,
                Mapping,
            ):
                continue

            ports.append(
                MappingProxyType(
                    {
                        "port": _integer(
                            port.get(
                                "port"
                            )
                        ),
                        "protocol": _text(
                            port.get(
                                "protocol"
                            )
                        ),
                        "error": _text(
                            port.get(
                                "error"
                            )
                        ),
                    }
                )
            )

        output.append(
            KubernetesLoadBalancerIngress(
                ip=_text(
                    item.get("ip")
                ),
                hostname=_text(
                    item.get(
                        "hostname"
                    )
                ),
                ip_mode=_text(
                    item.get(
                        "ipMode"
                    )
                ),
                ports=tuple(ports),
            )
        )

    return tuple(output)


def service_state(
    *,
    deleting: bool,
) -> KubernetesState:
    """Normalize Service lifecycle state."""

    return (
        KubernetesState.DELETING
        if deleting
        else KubernetesState.ACTIVE
    )


def service_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesService | None:
    """Convert one Service API object."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace is None
    ):
        return None

    spec = _mapping(
        value.get("spec")
    )

    status = _mapping(
        value.get("status")
    )

    load_balancer = _mapping(
        status.get(
            "loadBalancer"
        )
    )

    session_affinity_config = (
        _mapping(
            spec.get(
                "sessionAffinityConfig"
            )
        )
    )

    client_ip = _mapping(
        session_affinity_config.get(
            "clientIP"
        )
    )

    cluster_ip = _text(
        spec.get("clusterIP")
    )

    cluster_ips = tuple(
        str(item)
        for item
        in _sequence(
            spec.get(
                "clusterIPs"
            )
        )
        if item is not None
    )

    if (
        cluster_ip
        and cluster_ip
        not in cluster_ips
    ):
        cluster_ips = (
            cluster_ip,
            *cluster_ips,
        )

    return KubernetesService(
        name=metadata.name,
        namespace=(
            metadata.namespace
        ),
        uid=metadata.uid,
        state=service_state(
            deleting=(
                metadata.deletion_timestamp
                is not None
            )
        ),
        service_type=(
            _text(
                spec.get("type")
            )
            or "ClusterIP"
        ),
        cluster_ip=cluster_ip,
        cluster_ips=cluster_ips,
        ip_families=tuple(
            str(item)
            for item
            in _sequence(
                spec.get(
                    "ipFamilies"
                )
            )
            if item is not None
        ),
        ip_family_policy=_text(
            spec.get(
                "ipFamilyPolicy"
            )
        ),
        selector=_string_mapping(
            spec.get("selector")
        ),
        ports=parse_service_ports(
            spec.get("ports")
        ),
        external_ips=tuple(
            str(item)
            for item
            in _sequence(
                spec.get(
                    "externalIPs"
                )
            )
            if item is not None
        ),
        external_name=_text(
            spec.get(
                "externalName"
            )
        ),
        load_balancer_ingress=(
            parse_load_balancer_ingress(
                load_balancer.get(
                    "ingress"
                )
            )
        ),
        external_traffic_policy=_text(
            spec.get(
                "externalTrafficPolicy"
            )
        ),
        internal_traffic_policy=_text(
            spec.get(
                "internalTrafficPolicy"
            )
        ),
        session_affinity=_text(
            spec.get(
                "sessionAffinity"
            )
        ),
        session_affinity_timeout_seconds=(
            _integer(
                client_ip.get(
                    "timeoutSeconds"
                )
            )
        ),
        health_check_node_port=(
            _integer(
                spec.get(
                    "healthCheckNodePort"
                )
            )
        ),
        publish_not_ready_addresses=(
            bool(
                spec.get(
                    "publishNotReadyAddresses",
                    False,
                )
            )
        ),
        allocate_load_balancer_node_ports=(
            _boolean(
                spec.get(
                    "allocateLoadBalancerNodePorts"
                )
            )
        ),
        load_balancer_class=_text(
            spec.get(
                "loadBalancerClass"
            )
        ),
        owner_references=(
            metadata.owner_references
        ),
        labels=metadata.labels,
        annotations=(
            metadata.annotations
        ),
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# EndpointSlice parsing
# ---------------------------------------------------------------------------

def parse_endpoint_ports(
    value: Any,
) -> tuple[
    KubernetesEndpointPort,
    ...
]:
    """Parse EndpointSlice ports."""

    output: list[
        KubernetesEndpointPort
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        port = _integer(
            item.get("port")
        )

        if (
            port is not None
            and not (
                1 <= port <= 65535
            )
        ):
            port = None

        output.append(
            KubernetesEndpointPort(
                name=_text(
                    item.get("name")
                ),
                port=port,
                protocol=_text(
                    item.get(
                        "protocol"
                    )
                ),
                app_protocol=_text(
                    item.get(
                        "appProtocol"
                    )
                ),
            )
        )

    return tuple(output)


def parse_endpoints(
    value: Any,
    *,
    namespace: str,
) -> tuple[
    KubernetesEndpoint,
    ...
]:
    """Parse EndpointSlice endpoints."""

    output: list[
        KubernetesEndpoint
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        addresses = tuple(
            str(address)
            for address
            in _sequence(
                item.get(
                    "addresses"
                )
            )
            if address is not None
        )

        if not addresses:
            continue

        conditions = _mapping(
            item.get(
                "conditions"
            )
        )

        hints = _mapping(
            item.get("hints")
        )

        zones: set[str] = set()

        for zone in _sequence(
            hints.get(
                "forZones"
            )
        ):
            if not isinstance(
                zone,
                Mapping,
            ):
                continue

            name = _text(
                zone.get("name")
            )

            if name:
                zones.add(name)

        output.append(
            KubernetesEndpoint(
                addresses=addresses,
                ready=_boolean(
                    conditions.get(
                        "ready"
                    )
                ),
                serving=_boolean(
                    conditions.get(
                        "serving"
                    )
                ),
                terminating=_boolean(
                    conditions.get(
                        "terminating"
                    )
                ),
                hostname=_text(
                    item.get(
                        "hostname"
                    )
                ),
                node_name=_text(
                    item.get(
                        "nodeName"
                    )
                ),
                zone=_text(
                    item.get("zone")
                ),
                target_reference=(
                    _object_reference(
                        item.get(
                            "targetRef"
                        ),
                        namespace=(
                            namespace
                        ),
                    )
                ),
                hints_for_zones=(
                    tuple(
                        sorted(zones)
                    )
                ),
            )
        )

    return tuple(output)


def endpoint_slice_state(
    endpoints: Sequence[
        KubernetesEndpoint
    ],
    *,
    deleting: bool,
) -> KubernetesState:
    """Normalize EndpointSlice operational state."""

    if deleting:
        return KubernetesState.DELETING

    if not endpoints:
        return KubernetesState.UNAVAILABLE

    ready = sum(
        1
        for endpoint
        in endpoints
        if endpoint.ready is True
    )

    if ready:
        return KubernetesState.ACTIVE

    if any(
        endpoint.serving is True
        for endpoint
        in endpoints
    ):
        return KubernetesState.DEGRADED

    return KubernetesState.UNAVAILABLE


def endpoint_slice_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesEndpointSlice | None:
    """Convert one EndpointSlice API object."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace is None
    ):
        return None

    endpoints = parse_endpoints(
        value.get("endpoints"),
        namespace=(
            metadata.namespace
        ),
    )

    service_name = _text(
        metadata.labels.get(
            "kubernetes.io/service-name"
        )
    )

    return KubernetesEndpointSlice(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        state=endpoint_slice_state(
            endpoints,
            deleting=(
                metadata.deletion_timestamp
                is not None
            ),
        ),
        address_type=(
            _text(
                value.get(
                    "addressType"
                )
            )
            or "Unknown"
        ),
        service_name=service_name,
        ports=parse_endpoint_ports(
            value.get("ports")
        ),
        endpoints=endpoints,
        owner_references=(
            metadata.owner_references
        ),
        labels=metadata.labels,
        annotations=(
            metadata.annotations
        ),
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# IDs
# ---------------------------------------------------------------------------

def service_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build Service resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="Service",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def endpoint_slice_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
    api_version: str = (
        "discovery.k8s.io/v1"
    ),
) -> str:
    """Build EndpointSlice resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=api_version,
        kind="EndpointSlice",
        namespace=namespace,
        name=name,
        uid=uid,
    )


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------

def service_resource(
    cluster: KubernetesClusterIdentity,
    service: KubernetesService,
) -> KubernetesResource:
    """Build normalized Service resource."""

    return KubernetesResource(
        resource_id=(
            service_resource_id(
                cluster.cluster_id,
                service.namespace,
                service.name,
                uid=service.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.SERVICE
        ),
        name=service.name,
        namespace=(
            service.namespace
        ),
        uid=service.uid,
        api_version="v1",
        kubernetes_kind="Service",
        state=service.state,
        creation_timestamp=(
            service.creation_timestamp
        ),
        deletion_timestamp=(
            service.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                service.namespace,
            )
        ),
        owner_references=(
            service.owner_references
        ),
        labels=service.labels,
        annotations=(
            service.annotations
        ),
        attributes={
            "service_type": (
                service.service_type
            ),
            "cluster_ip": (
                service.cluster_ip
            ),
            "cluster_ips": (
                service.cluster_ips
            ),
            "ip_families": (
                service.ip_families
            ),
            "ip_family_policy": (
                service.ip_family_policy
            ),
            "selector": dict(
                service.selector
            ),
            "ports": tuple(
                {
                    "name": port.name,
                    "port": port.port,
                    "protocol": (
                        port.protocol
                    ),
                    "app_protocol": (
                        port.app_protocol
                    ),
                    "target_port": (
                        port.target_port
                    ),
                    "node_port": (
                        port.node_port
                    ),
                }
                for port
                in service.ports
            ),
            "external_ips": (
                service.external_ips
            ),
            "external_name": (
                service.external_name
            ),
            "load_balancer_ingress": tuple(
                {
                    "ip": item.ip,
                    "hostname": (
                        item.hostname
                    ),
                    "ip_mode": (
                        item.ip_mode
                    ),
                    "ports": tuple(
                        dict(port)
                        for port
                        in item.ports
                    ),
                }
                for item
                in service.load_balancer_ingress
            ),
            "external_traffic_policy": (
                service.external_traffic_policy
            ),
            "internal_traffic_policy": (
                service.internal_traffic_policy
            ),
            "session_affinity": (
                service.session_affinity
            ),
            "session_affinity_timeout_seconds": (
                service.session_affinity_timeout_seconds
            ),
            "health_check_node_port": (
                service.health_check_node_port
            ),
            "publish_not_ready_addresses": (
                service.publish_not_ready_addresses
            ),
            "allocate_load_balancer_node_ports": (
                service.allocate_load_balancer_node_ports
            ),
            "load_balancer_class": (
                service.load_balancer_class
            ),
        },
        observed_at=(
            service.observed_at
        ),
    )


def endpoint_slice_resource(
    cluster: KubernetesClusterIdentity,
    endpoint_slice: KubernetesEndpointSlice,
) -> KubernetesResource:
    """Build normalized EndpointSlice resource."""

    ready_count = sum(
        1
        for endpoint
        in endpoint_slice.endpoints
        if endpoint.ready is True
    )

    serving_count = sum(
        1
        for endpoint
        in endpoint_slice.endpoints
        if endpoint.serving is True
    )

    terminating_count = sum(
        1
        for endpoint
        in endpoint_slice.endpoints
        if endpoint.terminating is True
    )

    return KubernetesResource(
        resource_id=(
            endpoint_slice_resource_id(
                cluster.cluster_id,
                endpoint_slice.namespace,
                endpoint_slice.name,
                uid=(
                    endpoint_slice.uid
                ),
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.ENDPOINT_SLICE
        ),
        name=(
            endpoint_slice.name
        ),
        namespace=(
            endpoint_slice.namespace
        ),
        uid=endpoint_slice.uid,
        api_version=(
            "discovery.k8s.io/v1"
        ),
        kubernetes_kind=(
            "EndpointSlice"
        ),
        state=(
            endpoint_slice.state
        ),
        creation_timestamp=(
            endpoint_slice.creation_timestamp
        ),
        deletion_timestamp=(
            endpoint_slice.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                endpoint_slice.namespace,
            )
        ),
        owner_references=(
            endpoint_slice.owner_references
        ),
        labels=(
            endpoint_slice.labels
        ),
        annotations=(
            endpoint_slice.annotations
        ),
        attributes={
            "address_type": (
                endpoint_slice.address_type
            ),
            "service_name": (
                endpoint_slice.service_name
            ),
            "endpoint_count": (
                len(
                    endpoint_slice.endpoints
                )
            ),
            "ready_endpoint_count": (
                ready_count
            ),
            "serving_endpoint_count": (
                serving_count
            ),
            "terminating_endpoint_count": (
                terminating_count
            ),
            "ports": tuple(
                {
                    "name": port.name,
                    "port": port.port,
                    "protocol": (
                        port.protocol
                    ),
                    "app_protocol": (
                        port.app_protocol
                    ),
                }
                for port
                in endpoint_slice.ports
            ),
            "endpoints": tuple(
                {
                    "addresses": (
                        endpoint.addresses
                    ),
                    "ready": (
                        endpoint.ready
                    ),
                    "serving": (
                        endpoint.serving
                    ),
                    "terminating": (
                        endpoint.terminating
                    ),
                    "hostname": (
                        endpoint.hostname
                    ),
                    "node_name": (
                        endpoint.node_name
                    ),
                    "zone": (
                        endpoint.zone
                    ),
                    "target_reference": (
                        {
                            "api_version": (
                                endpoint.target_reference.api_version
                            ),
                            "kind": (
                                endpoint.target_reference.kind
                            ),
                            "name": (
                                endpoint.target_reference.name
                            ),
                            "namespace": (
                                endpoint.target_reference.namespace
                            ),
                            "uid": (
                                endpoint.target_reference.uid
                            ),
                        }
                        if endpoint.target_reference
                        is not None
                        else None
                    ),
                    "hints_for_zones": (
                        endpoint.hints_for_zones
                    ),
                }
                for endpoint
                in endpoint_slice.endpoints
            ),
        },
        observed_at=(
            endpoint_slice.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Pod indexes
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodReference:
    """Minimal Pod identity used by Service correlation."""

    name: str
    namespace: str
    uid: str | None = None

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    node_name: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "labels",
            MappingProxyType(
                dict(self.labels)
            ),
        )


def _pod_indexes(
    pods: Sequence[Any],
) -> tuple[
    Mapping[str, Any],
    Mapping[
        tuple[str, str],
        Any,
    ],
]:
    """Build UID and namespace/name indexes over Pod-like objects."""

    by_uid: dict[
        str,
        Any
    ] = {}

    by_name: dict[
        tuple[str, str],
        Any
    ] = {}

    for pod in pods:
        uid = _text(
            getattr(
                pod,
                "uid",
                None,
            )
        )

        namespace = _text(
            getattr(
                pod,
                "namespace",
                None,
            )
        )

        name = _text(
            getattr(
                pod,
                "name",
                None,
            )
        )

        if uid:
            by_uid[uid] = pod

        if namespace and name:
            by_name[
                (
                    namespace,
                    name,
                )
            ] = pod

    return (
        MappingProxyType(by_uid),
        MappingProxyType(by_name),
    )


def _pod_id(
    cluster: KubernetesClusterIdentity,
    pod: Any,
) -> str | None:
    """Build canonical Pod ID from Pod-like object."""

    namespace = _text(
        getattr(
            pod,
            "namespace",
            None,
        )
    )

    name = _text(
        getattr(
            pod,
            "name",
            None,
        )
    )

    if (
        namespace is None
        or name is None
    ):
        return None

    return pod_resource_id(
        cluster.cluster_id,
        namespace,
        name,
        uid=_text(
            getattr(
                pod,
                "uid",
                None,
            )
        ),
    )


def _selector_matches(
    selector: Mapping[str, str],
    labels: Mapping[str, str],
) -> bool:
    """Return whether a simple Service selector matches Pod labels."""

    if not selector:
        return False

    return all(
        labels.get(key)
        == value
        for key, value
        in selector.items()
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def service_relationships(
    cluster: KubernetesClusterIdentity,
    service: KubernetesService,
    *,
    endpoint_slices: Sequence[
        KubernetesEndpointSlice
    ] = (),
    pods: Sequence[Any] = (),
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """
    Build Service routing topology.

    EndpointSlice targetRef edges are authoritative observed backend evidence.
    Selector-only matches are retained as explicitly inferred relationships.
    """

    service_id = (
        service_resource_id(
            cluster.cluster_id,
            service.namespace,
            service.name,
            uid=service.uid,
        )
    )

    namespace_id = (
        namespace_resource_id(
            cluster.cluster_id,
            service.namespace,
        )
    )

    output: list[
        KubernetesRelationship
    ] = [
        KubernetesRelationship(
            source_resource_id=(
                namespace_id
            ),
            target_resource_id=(
                service_id
            ),
            relationship=(
                KubernetesRelationshipType.CONTAINS
            ),
            cluster_id=(
                cluster.cluster_id
            ),
            observed_at=(
                service.observed_at
            ),
        )
    ]

    pods_by_uid, pods_by_name = (
        _pod_indexes(pods)
    )

    observed_pod_ids: set[
        str
    ] = set()

    for endpoint_slice in (
        endpoint_slices
    ):
        if (
            endpoint_slice.namespace
            != service.namespace
            or endpoint_slice.service_name
            != service.name
        ):
            continue

        slice_id = (
            endpoint_slice_resource_id(
                cluster.cluster_id,
                endpoint_slice.namespace,
                endpoint_slice.name,
                uid=(
                    endpoint_slice.uid
                ),
            )
        )

        output.extend(
            (
                KubernetesRelationship(
                    source_resource_id=(
                        service_id
                    ),
                    target_resource_id=(
                        slice_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.EXPOSES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        endpoint_slice.observed_at
                    ),
                    attributes={
                        "evidence": (
                            "EndpointSlice label "
                            "kubernetes.io/service-name"
                        ),
                    },
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        slice_id
                    ),
                    target_resource_id=(
                        service_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.BELONGS_TO
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        endpoint_slice.observed_at
                    ),
                    attributes={
                        "membership_type": (
                            "service"
                        ),
                    },
                ),
            )
        )

        for endpoint in (
            endpoint_slice.endpoints
        ):
            target = (
                endpoint.target_reference
            )

            pod = None

            if (
                target is not None
                and target.kind == "Pod"
            ):
                if target.uid:
                    pod = (
                        pods_by_uid.get(
                            target.uid
                        )
                    )

                if pod is None:
                    target_namespace = (
                        target.namespace
                        or service.namespace
                    )

                    pod = (
                        pods_by_name.get(
                            (
                                target_namespace,
                                target.name,
                            )
                        )
                    )

            if pod is not None:
                pod_id = _pod_id(
                    cluster,
                    pod,
                )

            elif (
                target is not None
                and target.kind == "Pod"
            ):
                pod_id = pod_resource_id(
                    cluster.cluster_id,
                    target.namespace
                    or service.namespace,
                    target.name,
                    uid=target.uid,
                )

            else:
                pod_id = None

            if pod_id is not None:
                observed_pod_ids.add(
                    pod_id
                )

                output.extend(
                    (
                        KubernetesRelationship(
                            source_resource_id=(
                                slice_id
                            ),
                            target_resource_id=(
                                pod_id
                            ),
                            relationship=(
                                KubernetesRelationshipType.TARGETS
                            ),
                            cluster_id=(
                                cluster.cluster_id
                            ),
                            observed_at=(
                                endpoint_slice.observed_at
                            ),
                            attributes={
                                "ready": (
                                    endpoint.ready
                                ),
                                "serving": (
                                    endpoint.serving
                                ),
                                "terminating": (
                                    endpoint.terminating
                                ),
                                "addresses": (
                                    endpoint.addresses
                                ),
                                "evidence": (
                                    "EndpointSlice "
                                    "endpoint.targetRef"
                                ),
                            },
                        ),
                        KubernetesRelationship(
                            source_resource_id=(
                                service_id
                            ),
                            target_resource_id=(
                                pod_id
                            ),
                            relationship=(
                                KubernetesRelationshipType.ROUTES_TO
                            ),
                            cluster_id=(
                                cluster.cluster_id
                            ),
                            observed_at=(
                                endpoint_slice.observed_at
                            ),
                            attributes={
                                "ready": (
                                    endpoint.ready
                                ),
                                "serving": (
                                    endpoint.serving
                                ),
                                "terminating": (
                                    endpoint.terminating
                                ),
                                "evidence": (
                                    "EndpointSlice "
                                    "endpoint.targetRef"
                                ),
                                "inferred": False,
                            },
                        ),
                    )
                )

            if endpoint.node_name:
                output.append(
                    KubernetesRelationship(
                        source_resource_id=(
                            slice_id
                        ),
                        target_resource_id=(
                            node_resource_id(
                                cluster.cluster_id,
                                endpoint.node_name,
                            )
                        ),
                        relationship=(
                            KubernetesRelationshipType.RUNS_ON
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        observed_at=(
                            endpoint_slice.observed_at
                        ),
                        attributes={
                            "evidence": (
                                "EndpointSlice "
                                "endpoint.nodeName"
                            ),
                        },
                    )
                )

    # Service selector relationships are useful even when endpoints are not
    # yet created, but they describe intended selection rather than observed
    # serving membership.
    if service.selector:
        for pod in pods:
            namespace = _text(
                getattr(
                    pod,
                    "namespace",
                    None,
                )
            )

            if (
                namespace
                != service.namespace
            ):
                continue

            labels = getattr(
                pod,
                "labels",
                {},
            )

            if not isinstance(
                labels,
                Mapping,
            ):
                continue

            if not _selector_matches(
                service.selector,
                labels,
            ):
                continue

            pod_id = _pod_id(
                cluster,
                pod,
            )

            if (
                pod_id is None
                or pod_id
                in observed_pod_ids
            ):
                continue

            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        service_id
                    ),
                    target_resource_id=(
                        pod_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.SELECTS
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        service.observed_at
                    ),
                    attributes={
                        "selector": dict(
                            service.selector
                        ),
                        "evidence": (
                            "Service selector "
                            "matches Pod labels"
                        ),
                        "inferred": True,
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def service_metrics(
    cluster: KubernetesClusterIdentity,
    service: KubernetesService,
    *,
    endpoint_slices: Sequence[
        KubernetesEndpointSlice
    ] = (),
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build Service endpoint and port metrics."""

    resource_id = (
        service_resource_id(
            cluster.cluster_id,
            service.namespace,
            service.name,
            uid=service.uid,
        )
    )

    slices = tuple(
        item
        for item
        in endpoint_slices
        if (
            item.namespace
            == service.namespace
            and item.service_name
            == service.name
        )
    )

    endpoints = tuple(
        endpoint
        for item in slices
        for endpoint
        in item.endpoints
    )

    ready = sum(
        1
        for endpoint
        in endpoints
        if endpoint.ready is True
    )

    serving = sum(
        1
        for endpoint
        in endpoints
        if endpoint.serving is True
    )

    terminating = sum(
        1
        for endpoint
        in endpoints
        if endpoint.terminating is True
    )

    dimensions = {
        "kubernetes.namespace.name": (
            service.namespace
        ),
        "kubernetes.service.name": (
            service.name
        ),
        "kubernetes.service.type": (
            service.service_type
        ),
    }

    return (
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.service.ports"
            ),
            value=float(
                len(service.ports)
            ),
            unit="{port}",
            timestamp=(
                service.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.service.endpoint_slices"
            ),
            value=float(
                len(slices)
            ),
            unit="{endpointslice}",
            timestamp=(
                service.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.service.endpoints"
            ),
            value=float(
                len(endpoints)
            ),
            unit="{endpoint}",
            timestamp=(
                service.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.service.endpoints.ready"
            ),
            value=float(ready),
            unit="{endpoint}",
            timestamp=(
                service.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.service.endpoints.serving"
            ),
            value=float(serving),
            unit="{endpoint}",
            timestamp=(
                service.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.service.endpoints.terminating"
            ),
            value=float(
                terminating
            ),
            unit="{endpoint}",
            timestamp=(
                service.observed_at
            ),
            dimensions=dimensions,
        ),
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_services_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    pods: Sequence[Any] = (),
) -> KubernetesServicesCollection:
    """Collect Services and EndpointSlices."""

    observed_at = utc_now()

    service_gvr = (
        discovery.preferred(
            group="",
            resource="services",
        )
    )

    if service_gvr is None:
        issue = KubernetesCollectorIssue(
            domain=(
                KubernetesDomain.SERVICE
            ),
            code=(
                "services_api_not_discovered"
            ),
            message=(
                "The Kubernetes Service API "
                "was not present in discovery."
            ),
            severity=(
                KubernetesIssueSeverity.ERROR
            ),
            observed_at=observed_at,
            api_group="",
            api_version="v1",
            api_resource="services",
        )

        return KubernetesServicesCollection(
            cluster=cluster,
            issues=(issue,),
            attributes={
                "service_count": 0,
                "collection_complete": (
                    False
                ),
            },
        )

    service_listing = (
        client.list_resources(
            service_gvr,
            domain=(
                KubernetesDomain.SERVICE
            ),
        )
    )

    endpoint_gvr = (
        discovery.preferred(
            group="discovery.k8s.io",
            resource="endpointslices",
        )
    )

    endpoint_listing: (
        KubernetesListResult
        | None
    ) = None

    if endpoint_gvr is not None:
        endpoint_listing = (
            client.list_resources(
                endpoint_gvr,
                domain=(
                    KubernetesDomain.SERVICE
                ),
            )
        )

    services: list[
        KubernetesService
    ] = []

    for item in (
        service_listing.items
    ):
        service = service_from_object(
            item,
            observed_at=observed_at,
        )

        if service is not None:
            services.append(service)

    endpoint_slices: list[
        KubernetesEndpointSlice
    ] = []

    if endpoint_listing is not None:
        for item in (
            endpoint_listing.items
        ):
            endpoint_slice = (
                endpoint_slice_from_object(
                    item,
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if endpoint_slice is not None:
                endpoint_slices.append(
                    endpoint_slice
                )

    resources: list[
        KubernetesResource
    ] = []

    relationships: list[
        KubernetesRelationship
    ] = []

    metrics: list[
        KubernetesMetric
    ] = []

    for service in services:
        resources.append(
            service_resource(
                cluster,
                service,
            )
        )

        relationships.extend(
            service_relationships(
                cluster,
                service,
                endpoint_slices=(
                    endpoint_slices
                ),
                pods=pods,
            )
        )

        metrics.extend(
            service_metrics(
                cluster,
                service,
                endpoint_slices=(
                    endpoint_slices
                ),
            )
        )

    for endpoint_slice in (
        endpoint_slices
    ):
        resources.append(
            endpoint_slice_resource(
                cluster,
                endpoint_slice,
            )
        )

    type_counts = Counter(
        service.service_type
        for service
        in services
    )

    namespace_counts = Counter(
        service.namespace
        for service
        in services
    )

    address_type_counts = Counter(
        endpoint_slice.address_type
        for endpoint_slice
        in endpoint_slices
    )

    total_endpoints = sum(
        len(
            endpoint_slice.endpoints
        )
        for endpoint_slice
        in endpoint_slices
    )

    ready_endpoints = sum(
        1
        for endpoint_slice
        in endpoint_slices
        for endpoint
        in endpoint_slice.endpoints
        if endpoint.ready is True
    )

    services_with_endpoints = {
        (
            endpoint_slice.namespace,
            endpoint_slice.service_name,
        )
        for endpoint_slice
        in endpoint_slices
        if (
            endpoint_slice.service_name
            and endpoint_slice.endpoints
        )
    }

    services_without_endpoints = tuple(
        service
        for service
        in services
        if (
            service.service_type
            != "ExternalName"
            and (
                service.namespace,
                service.name,
            )
            not in services_with_endpoints
        )
    )

    load_balancers_pending = tuple(
        service
        for service
        in services
        if (
            service.service_type
            == "LoadBalancer"
            and not (
                service.load_balancer_ingress
            )
        )
    )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        service_listing.issues
    )

    observations: list[
        KubernetesAPIObservation
    ] = list(
        service_listing.observations
    )

    collection_complete = (
        service_listing.complete
    )

    if endpoint_listing is None:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.SERVICE
                ),
                code=(
                    "endpointslices_api_not_discovered"
                ),
                message=(
                    "The discovery.k8s.io "
                    "EndpointSlice API was not "
                    "present in discovery."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=(
                    observed_at
                ),
                api_group=(
                    "discovery.k8s.io"
                ),
                api_resource=(
                    "endpointslices"
                ),
            )
        )

        collection_complete = False

    else:
        issues.extend(
            endpoint_listing.issues
        )

        observations.extend(
            endpoint_listing.observations
        )

        collection_complete = (
            collection_complete
            and endpoint_listing.complete
        )

    if services_without_endpoints:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.SERVICE
                ),
                code=(
                    "services_without_endpoints"
                ),
                message=(
                    f"{len(services_without_endpoints)} "
                    "Service(s) have no observed "
                    "EndpointSlice backends."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=(
                    observed_at
                ),
                attributes={
                    "count": len(
                        services_without_endpoints
                    ),
                    "services": tuple(
                        {
                            "namespace": (
                                service.namespace
                            ),
                            "name": (
                                service.name
                            ),
                            "type": (
                                service.service_type
                            ),
                        }
                        for service
                        in services_without_endpoints[
                            :1000
                        ]
                    ),
                },
            )
        )

    if load_balancers_pending:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.SERVICE
                ),
                code=(
                    "load_balancers_pending"
                ),
                message=(
                    f"{len(load_balancers_pending)} "
                    "LoadBalancer Service(s) have "
                    "no observed ingress address."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=(
                    observed_at
                ),
                attributes={
                    "count": len(
                        load_balancers_pending
                    ),
                },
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
                    "kubernetes.services"
                ),
                value=float(
                    len(services)
                ),
                unit="{service}",
                timestamp=(
                    observed_at
                ),
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.endpoint_slices"
                ),
                value=float(
                    len(
                        endpoint_slices
                    )
                ),
                unit="{endpointslice}",
                timestamp=(
                    observed_at
                ),
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.endpoints"
                ),
                value=float(
                    total_endpoints
                ),
                unit="{endpoint}",
                timestamp=(
                    observed_at
                ),
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.endpoints.ready"
                ),
                value=float(
                    ready_endpoints
                ),
                unit="{endpoint}",
                timestamp=(
                    observed_at
                ),
            ),
        )
    )

    return KubernetesServicesCollection(
        cluster=cluster,
        services=tuple(services),
        endpoint_slices=tuple(
            endpoint_slices
        ),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "service_count": (
                len(services)
            ),
            "endpoint_slice_count": (
                len(
                    endpoint_slices
                )
            ),
            "endpoint_count": (
                total_endpoints
            ),
            "ready_endpoint_count": (
                ready_endpoints
            ),
            "services_without_endpoints_count": (
                len(
                    services_without_endpoints
                )
            ),
            "load_balancer_pending_count": (
                len(
                    load_balancers_pending
                )
            ),
            "service_type_counts": dict(
                sorted(
                    type_counts.items()
                )
            ),
            "namespace_counts": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
            "address_type_counts": dict(
                sorted(
                    address_type_counts.items()
                )
            ),
            "collection_complete": (
                collection_complete
            ),
            "service_resource_version": (
                service_listing.metadata.resource_version
            ),
            "endpoint_slice_resource_version": (
                endpoint_listing.metadata.resource_version
                if endpoint_listing
                is not None
                else None
            ),
        },
    )


def collect_services_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    pods: Sequence[Any] = (),
) -> KubernetesCollectionResult:
    """Collect Services through the shared domain contract."""

    collected = collect_services_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
        pods=pods,
    )

    return KubernetesCollectionResult(
        domain=(
            KubernetesDomain.SERVICE
        ),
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
    "KubernetesEndpoint",
    "KubernetesEndpointPort",
    "KubernetesEndpointSlice",
    "KubernetesLoadBalancerIngress",
    "KubernetesPodReference",
    "KubernetesService",
    "KubernetesServicePort",
    "KubernetesServicesCollection",
    "collect_services_domain",
    "collect_services_result",
    "endpoint_slice_from_object",
    "endpoint_slice_resource",
    "endpoint_slice_resource_id",
    "endpoint_slice_state",
    "parse_endpoint_ports",
    "parse_endpoints",
    "parse_load_balancer_ingress",
    "parse_service_ports",
    "service_from_object",
    "service_metrics",
    "service_relationships",
    "service_resource",
    "service_resource_id",
    "service_state",
]
