"""
Kubernetes ingress and network-policy collector.

Coverage:

- networking.k8s.io/v1 Ingress resources
- IngressClass resources
- default and rule-specific Ingress backends
- hosts, HTTP paths, path types, and Service backend ports
- TLS hosts and TLS Secret references without Secret values
- load-balancer ingress status
- NetworkPolicy pod selectors
- ingress and egress policy types
- Namespace, Pod, and IPBlock peers
- NetworkPolicy ports and protocols
- cluster, Namespace, Service, Secret, Pod, and IngressClass topology
- network-policy selection relationships
- networking metrics and partial API-access diagnostics

Security boundary:

This collector does not retrieve:

- TLS Secret values
- certificate or private-key content
- application traffic
- HTTP request or response headers
- authentication tokens
- network packet payloads

Only TLS Secret names and other safe object references are retained.
"""

from __future__ import annotations

import ipaddress
from collections import Counter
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
    cluster_resource_id,
    kubernetes_resource_id,
    namespace_resource_id,
    pod_resource_id,
    utc_now,
)
from .services import (
    service_resource_id,
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNetworkLabelSelector:
    """NetworkPolicy-compatible label selector."""

    match_labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    match_expressions: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "match_labels",
            MappingProxyType(
                dict(self.match_labels)
            ),
        )

        object.__setattr__(
            self,
            "match_expressions",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.match_expressions
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIngressBackend:
    """One Ingress Service or resource backend."""

    service_name: str | None = None

    service_port_name: str | None = None
    service_port_number: int | None = None

    resource_api_group: str | None = None
    resource_kind: str | None = None
    resource_name: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIngressPath:
    """One Ingress HTTP route."""

    path: str | None
    path_type: str | None
    backend: KubernetesIngressBackend


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIngressRule:
    """One Ingress host rule."""

    host: str | None = None

    paths: tuple[
        KubernetesIngressPath,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "paths",
            tuple(self.paths),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIngressTLS:
    """One Ingress TLS declaration."""

    hosts: tuple[str, ...] = ()
    secret_name: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "hosts",
            tuple(self.hosts),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIngressAddress:
    """One Ingress load-balancer address."""

    ip: str | None = None
    hostname: str | None = None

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
class KubernetesIngress:
    """One normalized Ingress."""

    name: str
    namespace: str
    uid: str | None

    state: KubernetesState

    ingress_class_name: str | None = None

    default_backend: KubernetesIngressBackend | None = None

    rules: tuple[
        KubernetesIngressRule,
        ...
    ] = ()

    tls: tuple[
        KubernetesIngressTLS,
        ...
    ] = ()

    addresses: tuple[
        KubernetesIngressAddress,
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
            "rules",
            "tls",
            "addresses",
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
                dict(self.annotations)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIngressClass:
    """One IngressClass."""

    name: str
    uid: str | None

    controller: str | None = None

    parameters_api_group: str | None = None
    parameters_kind: str | None = None
    parameters_name: str | None = None
    parameters_scope: str | None = None
    parameters_namespace: str | None = None

    default: bool = False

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
class KubernetesNetworkPolicyPort:
    """One NetworkPolicy port."""

    protocol: str | None = None
    port: str | int | None = None
    end_port: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesIPBlock:
    """One NetworkPolicy IPBlock."""

    cidr: str
    except_cidrs: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "except_cidrs",
            tuple(self.except_cidrs),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNetworkPolicyPeer:
    """One NetworkPolicy peer."""

    pod_selector: KubernetesNetworkLabelSelector | None = None
    namespace_selector: KubernetesNetworkLabelSelector | None = None
    ip_block: KubernetesIPBlock | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNetworkPolicyRule:
    """One ingress or egress NetworkPolicy rule."""

    direction: str

    peers: tuple[
        KubernetesNetworkPolicyPeer,
        ...
    ] = ()

    ports: tuple[
        KubernetesNetworkPolicyPort,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "peers",
            tuple(self.peers),
        )

        object.__setattr__(
            self,
            "ports",
            tuple(self.ports),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNetworkPolicy:
    """One normalized NetworkPolicy."""

    name: str
    namespace: str
    uid: str | None

    state: KubernetesState

    pod_selector: KubernetesNetworkLabelSelector

    policy_types: tuple[str, ...] = ()

    ingress_rules: tuple[
        KubernetesNetworkPolicyRule,
        ...
    ] = ()

    egress_rules: tuple[
        KubernetesNetworkPolicyRule,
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
            "policy_types",
            "ingress_rules",
            "egress_rules",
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
                dict(self.annotations)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNetworkingCollection:
    """Detailed Kubernetes networking collection."""

    cluster: KubernetesClusterIdentity

    ingresses: tuple[
        KubernetesIngress,
        ...
    ] = ()

    ingress_classes: tuple[
        KubernetesIngressClass,
        ...
    ] = ()

    network_policies: tuple[
        KubernetesNetworkPolicy,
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
            "ingresses",
            "ingress_classes",
            "network_policies",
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
# Helpers
# ---------------------------------------------------------------------------

def _mapping(
    value: Any,
) -> Mapping[str, Any]:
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
    if value is None:
        return None

    selected = str(value).strip()

    return selected if selected else None


def _integer(
    value: Any,
) -> int | None:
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


def _string_mapping(
    value: Any,
) -> Mapping[str, str]:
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


def _selector_attributes(
    selector: KubernetesNetworkLabelSelector | None,
) -> Mapping[str, Any] | None:
    if selector is None:
        return None

    return MappingProxyType(
        {
            "match_labels": dict(
                selector.match_labels
            ),
            "match_expressions": tuple(
                dict(item)
                for item
                in selector.match_expressions
            ),
        }
    )


# ---------------------------------------------------------------------------
# Selectors
# ---------------------------------------------------------------------------

def parse_network_selector(
    value: Any,
) -> KubernetesNetworkLabelSelector | None:
    """Parse a Kubernetes LabelSelector."""

    if not isinstance(
        value,
        Mapping,
    ):
        return None

    expressions: list[
        Mapping[str, Any]
    ] = []

    for item in _sequence(
        value.get(
            "matchExpressions"
        )
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        key = _text(
            item.get("key")
        )

        operator = _text(
            item.get("operator")
        )

        if (
            key is None
            or operator is None
        ):
            continue

        expressions.append(
            MappingProxyType(
                {
                    "key": key,
                    "operator": operator,
                    "values": tuple(
                        str(selected)
                        for selected
                        in _sequence(
                            item.get(
                                "values"
                            )
                        )
                        if selected is not None
                    ),
                }
            )
        )

    return KubernetesNetworkLabelSelector(
        match_labels=_string_mapping(
            value.get(
                "matchLabels"
            )
        ),
        match_expressions=tuple(
            expressions
        ),
    )


def selector_matches(
    selector: KubernetesNetworkLabelSelector,
    labels: Mapping[str, str],
) -> bool:
    """Evaluate a LabelSelector against labels."""

    if any(
        labels.get(key) != value
        for key, value
        in selector.match_labels.items()
    ):
        return False

    for expression in (
        selector.match_expressions
    ):
        key = _text(
            expression.get("key")
        )

        operator = _text(
            expression.get(
                "operator"
            )
        )

        values = {
            str(item)
            for item
            in _sequence(
                expression.get("values")
            )
        }

        if (
            key is None
            or operator is None
        ):
            return False

        present = key in labels
        selected = labels.get(key)

        if (
            operator == "In"
            and (
                not present
                or selected not in values
            )
        ):
            return False

        if (
            operator == "NotIn"
            and present
            and selected in values
        ):
            return False

        if (
            operator == "Exists"
            and not present
        ):
            return False

        if (
            operator == "DoesNotExist"
            and present
        ):
            return False

    return True


# ---------------------------------------------------------------------------
# Ingress parsing
# ---------------------------------------------------------------------------

def parse_ingress_backend(
    value: Any,
) -> KubernetesIngressBackend | None:
    """Parse one Ingress backend."""

    selected = _mapping(value)

    if not selected:
        return None

    service = _mapping(
        selected.get("service")
    )

    if service:
        port = _mapping(
            service.get("port")
        )

        return KubernetesIngressBackend(
            service_name=_text(
                service.get("name")
            ),
            service_port_name=_text(
                port.get("name")
            ),
            service_port_number=(
                _integer(
                    port.get("number")
                )
            ),
        )

    resource = _mapping(
        selected.get("resource")
    )

    if resource:
        return KubernetesIngressBackend(
            resource_api_group=_text(
                resource.get(
                    "apiGroup"
                )
            ),
            resource_kind=_text(
                resource.get("kind")
            ),
            resource_name=_text(
                resource.get("name")
            ),
        )

    return None


def parse_ingress_rules(
    value: Any,
) -> tuple[
    KubernetesIngressRule,
    ...
]:
    """Parse Ingress host/path rules."""

    output: list[
        KubernetesIngressRule
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        http = _mapping(
            item.get("http")
        )

        paths: list[
            KubernetesIngressPath
        ] = []

        for path in _sequence(
            http.get("paths")
        ):
            if not isinstance(
                path,
                Mapping,
            ):
                continue

            backend = (
                parse_ingress_backend(
                    path.get("backend")
                )
            )

            if backend is None:
                continue

            paths.append(
                KubernetesIngressPath(
                    path=_text(
                        path.get("path")
                    ),
                    path_type=_text(
                        path.get(
                            "pathType"
                        )
                    ),
                    backend=backend,
                )
            )

        output.append(
            KubernetesIngressRule(
                host=_text(
                    item.get("host")
                ),
                paths=tuple(paths),
            )
        )

    return tuple(output)


def parse_ingress_tls(
    value: Any,
) -> tuple[
    KubernetesIngressTLS,
    ...
]:
    """Parse Ingress TLS references safely."""

    output: list[
        KubernetesIngressTLS
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        output.append(
            KubernetesIngressTLS(
                hosts=tuple(
                    str(host)
                    for host
                    in _sequence(
                        item.get("hosts")
                    )
                    if host is not None
                ),
                secret_name=_text(
                    item.get(
                        "secretName"
                    )
                ),
            )
        )

    return tuple(output)


def parse_ingress_addresses(
    value: Any,
) -> tuple[
    KubernetesIngressAddress,
    ...
]:
    """Parse Ingress load-balancer status."""

    output: list[
        KubernetesIngressAddress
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
                            port.get("port")
                        ),
                        "protocol": _text(
                            port.get(
                                "protocol"
                            )
                        ),
                        "error": _text(
                            port.get("error")
                        ),
                    }
                )
            )

        output.append(
            KubernetesIngressAddress(
                ip=_text(
                    item.get("ip")
                ),
                hostname=_text(
                    item.get(
                        "hostname"
                    )
                ),
                ports=tuple(ports),
            )
        )

    return tuple(output)


def ingress_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesIngress | None:
    """Convert one Ingress object."""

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

    addresses = (
        parse_ingress_addresses(
            load_balancer.get(
                "ingress"
            )
        )
    )

    return KubernetesIngress(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        state=(
            KubernetesState.DELETING
            if metadata.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
            if addresses
            else KubernetesState.PROGRESSING
        ),
        ingress_class_name=_text(
            spec.get(
                "ingressClassName"
            )
        ),
        default_backend=(
            parse_ingress_backend(
                spec.get(
                    "defaultBackend"
                )
            )
        ),
        rules=parse_ingress_rules(
            spec.get("rules")
        ),
        tls=parse_ingress_tls(
            spec.get("tls")
        ),
        addresses=addresses,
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
# IngressClass parsing
# ---------------------------------------------------------------------------

def ingress_class_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesIngressClass | None:
    """Convert one IngressClass."""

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

    parameters = _mapping(
        spec.get("parameters")
    )

    default_annotation = (
        metadata.annotations.get(
            "ingressclass.kubernetes.io/is-default-class",
            "",
        ).lower()
    )

    return KubernetesIngressClass(
        name=metadata.name,
        uid=metadata.uid,
        controller=_text(
            spec.get("controller")
        ),
        parameters_api_group=_text(
            parameters.get(
                "apiGroup"
            )
        ),
        parameters_kind=_text(
            parameters.get("kind")
        ),
        parameters_name=_text(
            parameters.get("name")
        ),
        parameters_scope=_text(
            parameters.get("scope")
        ),
        parameters_namespace=_text(
            parameters.get(
                "namespace"
            )
        ),
        default=(
            default_annotation
            == "true"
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
# NetworkPolicy parsing
# ---------------------------------------------------------------------------

def parse_network_policy_ports(
    value: Any,
) -> tuple[
    KubernetesNetworkPolicyPort,
    ...
]:
    """Parse NetworkPolicy ports."""

    output: list[
        KubernetesNetworkPolicyPort
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        port = item.get("port")

        if not isinstance(
            port,
            (
                str,
                int,
            ),
        ):
            port = None

        output.append(
            KubernetesNetworkPolicyPort(
                protocol=_text(
                    item.get(
                        "protocol"
                    )
                ),
                port=port,
                end_port=_integer(
                    item.get(
                        "endPort"
                    )
                ),
            )
        )

    return tuple(output)


def parse_ip_block(
    value: Any,
) -> KubernetesIPBlock | None:
    """Parse and validate a NetworkPolicy IPBlock."""

    selected = _mapping(value)

    cidr = _text(
        selected.get("cidr")
    )

    if cidr is None:
        return None

    try:
        normalized = str(
            ipaddress.ip_network(
                cidr,
                strict=False,
            )
        )
    except ValueError:
        normalized = cidr

    exceptions: list[str] = []

    for item in _sequence(
        selected.get("except")
    ):
        text = _text(item)

        if text is None:
            continue

        try:
            exceptions.append(
                str(
                    ipaddress.ip_network(
                        text,
                        strict=False,
                    )
                )
            )
        except ValueError:
            exceptions.append(text)

    return KubernetesIPBlock(
        cidr=normalized,
        except_cidrs=tuple(
            exceptions
        ),
    )


def parse_network_policy_peers(
    value: Any,
) -> tuple[
    KubernetesNetworkPolicyPeer,
    ...
]:
    """Parse NetworkPolicy peers."""

    output: list[
        KubernetesNetworkPolicyPeer
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        output.append(
            KubernetesNetworkPolicyPeer(
                pod_selector=(
                    parse_network_selector(
                        item.get(
                            "podSelector"
                        )
                    )
                    if "podSelector"
                    in item
                    else None
                ),
                namespace_selector=(
                    parse_network_selector(
                        item.get(
                            "namespaceSelector"
                        )
                    )
                    if "namespaceSelector"
                    in item
                    else None
                ),
                ip_block=parse_ip_block(
                    item.get("ipBlock")
                ),
            )
        )

    return tuple(output)


def parse_network_policy_rules(
    value: Any,
    *,
    direction: str,
) -> tuple[
    KubernetesNetworkPolicyRule,
    ...
]:
    """Parse ingress or egress NetworkPolicy rules."""

    output: list[
        KubernetesNetworkPolicyRule
    ] = []

    peer_field = (
        "from"
        if direction == "ingress"
        else "to"
    )

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        output.append(
            KubernetesNetworkPolicyRule(
                direction=direction,
                peers=parse_network_policy_peers(
                    item.get(
                        peer_field
                    )
                ),
                ports=parse_network_policy_ports(
                    item.get("ports")
                ),
            )
        )

    return tuple(output)


def network_policy_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesNetworkPolicy | None:
    """Convert one NetworkPolicy."""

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

    selector = parse_network_selector(
        spec.get("podSelector")
    )

    if selector is None:
        selector = (
            KubernetesNetworkLabelSelector()
        )

    policy_types = tuple(
        str(item)
        for item
        in _sequence(
            spec.get(
                "policyTypes"
            )
        )
        if item is not None
    )

    ingress = (
        parse_network_policy_rules(
            spec.get("ingress"),
            direction="ingress",
        )
    )

    egress = (
        parse_network_policy_rules(
            spec.get("egress"),
            direction="egress",
        )
    )

    if not policy_types:
        inferred_types = [
            "Ingress",
        ]

        if "egress" in spec:
            inferred_types.append(
                "Egress"
            )

        policy_types = tuple(
            inferred_types
        )

    return KubernetesNetworkPolicy(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        state=(
            KubernetesState.DELETING
            if metadata.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        pod_selector=selector,
        policy_types=policy_types,
        ingress_rules=ingress,
        egress_rules=egress,
        owner_references=(
            metadata.owner_references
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
# IDs
# ---------------------------------------------------------------------------

def ingress_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build Ingress resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "networking.k8s.io/v1"
        ),
        kind="Ingress",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def ingress_class_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build IngressClass resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "networking.k8s.io/v1"
        ),
        kind="IngressClass",
        name=name,
        uid=uid,
    )


def network_policy_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build NetworkPolicy resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "networking.k8s.io/v1"
        ),
        kind="NetworkPolicy",
        namespace=namespace,
        name=name,
        uid=uid,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _backend_attributes(
    backend: KubernetesIngressBackend | None,
) -> Mapping[str, Any] | None:
    """Convert an Ingress backend to attributes."""

    if backend is None:
        return None

    return MappingProxyType(
        {
            "service_name": (
                backend.service_name
            ),
            "service_port_name": (
                backend.service_port_name
            ),
            "service_port_number": (
                backend.service_port_number
            ),
            "resource_api_group": (
                backend.resource_api_group
            ),
            "resource_kind": (
                backend.resource_kind
            ),
            "resource_name": (
                backend.resource_name
            ),
        }
    )


def ingress_resource(
    cluster: KubernetesClusterIdentity,
    ingress: KubernetesIngress,
) -> KubernetesResource:
    """Build normalized Ingress resource."""

    return KubernetesResource(
        resource_id=ingress_resource_id(
            cluster.cluster_id,
            ingress.namespace,
            ingress.name,
            uid=ingress.uid,
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.INGRESS
        ),
        name=ingress.name,
        namespace=ingress.namespace,
        uid=ingress.uid,
        api_version=(
            "networking.k8s.io/v1"
        ),
        kubernetes_kind="Ingress",
        state=ingress.state,
        creation_timestamp=(
            ingress.creation_timestamp
        ),
        deletion_timestamp=(
            ingress.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                ingress.namespace,
            )
        ),
        owner_references=(
            ingress.owner_references
        ),
        labels=ingress.labels,
        annotations=(
            ingress.annotations
        ),
        attributes={
            "ingress_class_name": (
                ingress.ingress_class_name
            ),
            "default_backend": (
                dict(
                    _backend_attributes(
                        ingress.default_backend
                    )
                )
                if ingress.default_backend
                is not None
                else None
            ),
            "rules": tuple(
                {
                    "host": rule.host,
                    "paths": tuple(
                        {
                            "path": path.path,
                            "path_type": (
                                path.path_type
                            ),
                            "backend": dict(
                                _backend_attributes(
                                    path.backend
                                )
                                or {}
                            ),
                        }
                        for path
                        in rule.paths
                    ),
                }
                for rule
                in ingress.rules
            ),
            "tls": tuple(
                {
                    "hosts": item.hosts,
                    "secret_name": (
                        item.secret_name
                    ),
                }
                for item
                in ingress.tls
            ),
            "addresses": tuple(
                {
                    "ip": item.ip,
                    "hostname": (
                        item.hostname
                    ),
                    "ports": tuple(
                        dict(port)
                        for port
                        in item.ports
                    ),
                }
                for item
                in ingress.addresses
            ),
        },
        observed_at=(
            ingress.observed_at
        ),
    )


def ingress_class_resource(
    cluster: KubernetesClusterIdentity,
    ingress_class: KubernetesIngressClass,
) -> KubernetesResource:
    """Build normalized IngressClass resource."""

    return KubernetesResource(
        resource_id=(
            ingress_class_resource_id(
                cluster.cluster_id,
                ingress_class.name,
                uid=ingress_class.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.INGRESS_CLASS
        ),
        name=ingress_class.name,
        uid=ingress_class.uid,
        api_version=(
            "networking.k8s.io/v1"
        ),
        kubernetes_kind=(
            "IngressClass"
        ),
        state=(
            KubernetesState.DELETING
            if ingress_class.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            ingress_class.creation_timestamp
        ),
        deletion_timestamp=(
            ingress_class.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        parent_resource_id=(
            cluster_resource_id(
                cluster.cluster_id
            )
        ),
        labels=ingress_class.labels,
        annotations=(
            ingress_class.annotations
        ),
        attributes={
            "controller": (
                ingress_class.controller
            ),
            "default": (
                ingress_class.default
            ),
            "parameters": {
                "api_group": (
                    ingress_class.parameters_api_group
                ),
                "kind": (
                    ingress_class.parameters_kind
                ),
                "name": (
                    ingress_class.parameters_name
                ),
                "scope": (
                    ingress_class.parameters_scope
                ),
                "namespace": (
                    ingress_class.parameters_namespace
                ),
            },
        },
        observed_at=(
            ingress_class.observed_at
        ),
    )


def _peer_attributes(
    peer: KubernetesNetworkPolicyPeer,
) -> Mapping[str, Any]:
    """Convert a NetworkPolicy peer to attributes."""

    return MappingProxyType(
        {
            "pod_selector": (
                dict(
                    _selector_attributes(
                        peer.pod_selector
                    )
                )
                if peer.pod_selector
                is not None
                else None
            ),
            "namespace_selector": (
                dict(
                    _selector_attributes(
                        peer.namespace_selector
                    )
                )
                if peer.namespace_selector
                is not None
                else None
            ),
            "ip_block": (
                {
                    "cidr": (
                        peer.ip_block.cidr
                    ),
                    "except": (
                        peer.ip_block.except_cidrs
                    ),
                }
                if peer.ip_block
                is not None
                else None
            ),
        }
    )


def network_policy_resource(
    cluster: KubernetesClusterIdentity,
    policy: KubernetesNetworkPolicy,
) -> KubernetesResource:
    """Build normalized NetworkPolicy resource."""

    def rule_attributes(
        rule: KubernetesNetworkPolicyRule,
    ) -> Mapping[str, Any]:
        return MappingProxyType(
            {
                "direction": (
                    rule.direction
                ),
                "peers": tuple(
                    dict(
                        _peer_attributes(
                            peer
                        )
                    )
                    for peer
                    in rule.peers
                ),
                "ports": tuple(
                    {
                        "protocol": (
                            port.protocol
                        ),
                        "port": port.port,
                        "end_port": (
                            port.end_port
                        ),
                    }
                    for port
                    in rule.ports
                ),
            }
        )

    return KubernetesResource(
        resource_id=(
            network_policy_resource_id(
                cluster.cluster_id,
                policy.namespace,
                policy.name,
                uid=policy.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.NETWORK_POLICY
        ),
        name=policy.name,
        namespace=policy.namespace,
        uid=policy.uid,
        api_version=(
            "networking.k8s.io/v1"
        ),
        kubernetes_kind=(
            "NetworkPolicy"
        ),
        state=policy.state,
        creation_timestamp=(
            policy.creation_timestamp
        ),
        deletion_timestamp=(
            policy.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                policy.namespace,
            )
        ),
        owner_references=(
            policy.owner_references
        ),
        labels=policy.labels,
        annotations=(
            policy.annotations
        ),
        attributes={
            "pod_selector": dict(
                _selector_attributes(
                    policy.pod_selector
                )
                or {}
            ),
            "policy_types": (
                policy.policy_types
            ),
            "ingress_rules": tuple(
                dict(
                    rule_attributes(
                        rule
                    )
                )
                for rule
                in policy.ingress_rules
            ),
            "egress_rules": tuple(
                dict(
                    rule_attributes(
                        rule
                    )
                )
                for rule
                in policy.egress_rules
            ),
        },
        observed_at=(
            policy.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def _ingress_backends(
    ingress: KubernetesIngress,
) -> tuple[
    KubernetesIngressBackend,
    ...
]:
    """Return all Ingress backends."""

    output: list[
        KubernetesIngressBackend
    ] = []

    if ingress.default_backend:
        output.append(
            ingress.default_backend
        )

    for rule in ingress.rules:
        for path in rule.paths:
            output.append(
                path.backend
            )

    return tuple(output)


def ingress_relationships(
    cluster: KubernetesClusterIdentity,
    ingress: KubernetesIngress,
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build Ingress topology."""

    ingress_id = ingress_resource_id(
        cluster.cluster_id,
        ingress.namespace,
        ingress.name,
        uid=ingress.uid,
    )

    output: list[
        KubernetesRelationship
    ] = [
        KubernetesRelationship(
            source_resource_id=(
                namespace_resource_id(
                    cluster.cluster_id,
                    ingress.namespace,
                )
            ),
            target_resource_id=(
                ingress_id
            ),
            relationship=(
                KubernetesRelationshipType.CONTAINS
            ),
            cluster_id=(
                cluster.cluster_id
            ),
            observed_at=(
                ingress.observed_at
            ),
        )
    ]

    if ingress.ingress_class_name:
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    ingress_id
                ),
                target_resource_id=(
                    ingress_class_resource_id(
                        cluster.cluster_id,
                        ingress.ingress_class_name,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.USES
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    ingress.observed_at
                ),
                attributes={
                    "usage_type": (
                        "ingress_class"
                    ),
                },
            )
        )

    seen_services: set[str] = set()

    for backend in (
        _ingress_backends(ingress)
    ):
        if backend.service_name:
            service_id = (
                service_resource_id(
                    cluster.cluster_id,
                    ingress.namespace,
                    backend.service_name,
                )
            )

            if service_id in seen_services:
                continue

            seen_services.add(
                service_id
            )

            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        ingress_id
                    ),
                    target_resource_id=(
                        service_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.ROUTES_TO
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        ingress.observed_at
                    ),
                    attributes={
                        "evidence": (
                            "Ingress backend Service"
                        ),
                    },
                )
            )

        elif (
            backend.resource_kind
            and backend.resource_name
        ):
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        ingress_id
                    ),
                    target_resource_id=(
                        kubernetes_resource_id(
                            cluster_id=(
                                cluster.cluster_id
                            ),
                            api_version=(
                                backend.resource_api_group
                                or "v1"
                            ),
                            kind=(
                                backend.resource_kind
                            ),
                            namespace=(
                                ingress.namespace
                            ),
                            name=(
                                backend.resource_name
                            ),
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.ROUTES_TO
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        ingress.observed_at
                    ),
                    attributes={
                        "evidence": (
                            "Ingress resource backend"
                        ),
                    },
                )
            )

    for tls in ingress.tls:
        if not tls.secret_name:
            continue

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    ingress_id
                ),
                target_resource_id=(
                    kubernetes_resource_id(
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        api_version="v1",
                        kind="Secret",
                        namespace=(
                            ingress.namespace
                        ),
                        name=(
                            tls.secret_name
                        ),
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.USES_SECRET
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    ingress.observed_at
                ),
                attributes={
                    "usage_type": (
                        "ingress_tls"
                    ),
                    "hosts": tls.hosts,
                },
            )
        )

    return tuple(output)


def network_policy_relationships(
    cluster: KubernetesClusterIdentity,
    policy: KubernetesNetworkPolicy,
    *,
    pods: Sequence[Any] = (),
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build NetworkPolicy-to-Pod selection edges."""

    policy_id = (
        network_policy_resource_id(
            cluster.cluster_id,
            policy.namespace,
            policy.name,
            uid=policy.uid,
        )
    )

    output: list[
        KubernetesRelationship
    ] = [
        KubernetesRelationship(
            source_resource_id=(
                namespace_resource_id(
                    cluster.cluster_id,
                    policy.namespace,
                )
            ),
            target_resource_id=(
                policy_id
            ),
            relationship=(
                KubernetesRelationshipType.CONTAINS
            ),
            cluster_id=(
                cluster.cluster_id
            ),
            observed_at=(
                policy.observed_at
            ),
        )
    ]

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
            != policy.namespace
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

        if not selector_matches(
            policy.pod_selector,
            labels,
        ):
            continue

        name = _text(
            getattr(
                pod,
                "name",
                None,
            )
        )

        if name is None:
            continue

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    policy_id
                ),
                target_resource_id=(
                    pod_resource_id(
                        cluster.cluster_id,
                        policy.namespace,
                        name,
                        uid=_text(
                            getattr(
                                pod,
                                "uid",
                                None,
                            )
                        ),
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.SELECTS
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    policy.observed_at
                ),
                attributes={
                    "selection_type": (
                        "network_policy"
                    ),
                    "policy_types": (
                        policy.policy_types
                    ),
                    "evidence": (
                        "NetworkPolicy podSelector"
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def ingress_metrics(
    cluster: KubernetesClusterIdentity,
    ingress: KubernetesIngress,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build Ingress metrics."""

    resource_id = ingress_resource_id(
        cluster.cluster_id,
        ingress.namespace,
        ingress.name,
        uid=ingress.uid,
    )

    dimensions = {
        "kubernetes.namespace.name": (
            ingress.namespace
        ),
        "kubernetes.ingress.name": (
            ingress.name
        ),
    }

    return (
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.ingress.rules"
            ),
            value=float(
                len(ingress.rules)
            ),
            unit="{rule}",
            timestamp=(
                ingress.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.ingress.paths"
            ),
            value=float(
                sum(
                    len(rule.paths)
                    for rule
                    in ingress.rules
                )
            ),
            unit="{path}",
            timestamp=(
                ingress.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.ingress.tls_entries"
            ),
            value=float(
                len(ingress.tls)
            ),
            unit="{tls}",
            timestamp=(
                ingress.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.ingress.addresses"
            ),
            value=float(
                len(ingress.addresses)
            ),
            unit="{address}",
            timestamp=(
                ingress.observed_at
            ),
            dimensions=dimensions,
        ),
    )


def network_policy_metrics(
    cluster: KubernetesClusterIdentity,
    policy: KubernetesNetworkPolicy,
    *,
    selected_pod_count: int,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build NetworkPolicy metrics."""

    resource_id = (
        network_policy_resource_id(
            cluster.cluster_id,
            policy.namespace,
            policy.name,
            uid=policy.uid,
        )
    )

    dimensions = {
        "kubernetes.namespace.name": (
            policy.namespace
        ),
        "kubernetes.networkpolicy.name": (
            policy.name
        ),
    }

    return (
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.networkpolicy.ingress_rules"
            ),
            value=float(
                len(
                    policy.ingress_rules
                )
            ),
            unit="{rule}",
            timestamp=(
                policy.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.networkpolicy.egress_rules"
            ),
            value=float(
                len(
                    policy.egress_rules
                )
            ),
            unit="{rule}",
            timestamp=(
                policy.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.networkpolicy.selected_pods"
            ),
            value=float(
                selected_pod_count
            ),
            unit="{pod}",
            timestamp=(
                policy.observed_at
            ),
            dimensions=dimensions,
        ),
    )


# ---------------------------------------------------------------------------
# Collection helpers
# ---------------------------------------------------------------------------

def _list_optional(
    *,
    client: KubernetesAPIClient,
    discovery: KubernetesDiscoveryResult,
    resource: str,
) -> KubernetesListResult | None:
    """List an optional networking.k8s.io resource."""

    gvr = discovery.preferred(
        group="networking.k8s.io",
        resource=resource,
    )

    if gvr is None:
        return None

    return client.list_resources(
        gvr,
        domain=(
            KubernetesDomain.NETWORK
        ),
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_networking_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    pods: Sequence[Any] = (),
) -> KubernetesNetworkingCollection:
    """Collect Ingresses, IngressClasses, and NetworkPolicies."""

    observed_at = utc_now()

    ingress_listing = _list_optional(
        client=client,
        discovery=discovery,
        resource="ingresses",
    )

    ingress_class_listing = (
        _list_optional(
            client=client,
            discovery=discovery,
            resource=(
                "ingressclasses"
            ),
        )
    )

    policy_listing = _list_optional(
        client=client,
        discovery=discovery,
        resource="networkpolicies",
    )

    ingresses: list[
        KubernetesIngress
    ] = []

    ingress_classes: list[
        KubernetesIngressClass
    ] = []

    policies: list[
        KubernetesNetworkPolicy
    ] = []

    if ingress_listing is not None:
        for item in (
            ingress_listing.items
        ):
            ingress = (
                ingress_from_object(
                    item,
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if ingress is not None:
                ingresses.append(
                    ingress
                )

    if (
        ingress_class_listing
        is not None
    ):
        for item in (
            ingress_class_listing.items
        ):
            ingress_class = (
                ingress_class_from_object(
                    item,
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if ingress_class is not None:
                ingress_classes.append(
                    ingress_class
                )

    if policy_listing is not None:
        for item in (
            policy_listing.items
        ):
            policy = (
                network_policy_from_object(
                    item,
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if policy is not None:
                policies.append(
                    policy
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

    for ingress_class in (
        ingress_classes
    ):
        resources.append(
            ingress_class_resource(
                cluster,
                ingress_class,
            )
        )

    for ingress in ingresses:
        resources.append(
            ingress_resource(
                cluster,
                ingress,
            )
        )

        relationships.extend(
            ingress_relationships(
                cluster,
                ingress,
            )
        )

        metrics.extend(
            ingress_metrics(
                cluster,
                ingress,
            )
        )

    selected_pods_by_policy: dict[
        str,
        int
    ] = {}

    for policy in policies:
        resources.append(
            network_policy_resource(
                cluster,
                policy,
            )
        )

        selected_relationships = (
            network_policy_relationships(
                cluster,
                policy,
                pods=pods,
            )
        )

        relationships.extend(
            selected_relationships
        )

        selected_count = sum(
            1
            for relationship
            in selected_relationships
            if relationship.relationship
            == KubernetesRelationshipType.SELECTS
        )

        selected_pods_by_policy[
            (
                policy.namespace
                + "/"
                + policy.name
            )
        ] = selected_count

        metrics.extend(
            network_policy_metrics(
                cluster,
                policy,
                selected_pod_count=(
                    selected_count
                ),
            )
        )

    issues: list[
        KubernetesCollectorIssue
    ] = []

    observations: list[
        KubernetesAPIObservation
    ] = []

    collection_complete = True

    listings = (
        (
            "ingresses",
            ingress_listing,
        ),
        (
            "ingressclasses",
            ingress_class_listing,
        ),
        (
            "networkpolicies",
            policy_listing,
        ),
    )

    for resource_name, listing in (
        listings
    ):
        if listing is None:
            issues.append(
                KubernetesCollectorIssue(
                    domain=(
                        KubernetesDomain.NETWORK
                    ),
                    code=(
                        resource_name
                        + "_api_not_discovered"
                    ),
                    message=(
                        "The networking.k8s.io "
                        + resource_name
                        + " API was not present "
                        "in discovery."
                    ),
                    severity=(
                        KubernetesIssueSeverity.INFO
                    ),
                    observed_at=(
                        observed_at
                    ),
                    api_group=(
                        "networking.k8s.io"
                    ),
                    api_resource=(
                        resource_name
                    ),
                )
            )

            collection_complete = False
            continue

        issues.extend(
            listing.issues
        )

        observations.extend(
            listing.observations
        )

        collection_complete = (
            collection_complete
            and listing.complete
        )

    missing_ingress_classes = tuple(
        ingress
        for ingress
        in ingresses
        if (
            ingress.ingress_class_name
            and not any(
                selected.name
                == ingress.ingress_class_name
                for selected
                in ingress_classes
            )
        )
    )

    pending_ingresses = tuple(
        ingress
        for ingress
        in ingresses
        if (
            not ingress.addresses
            and ingress.deletion_timestamp
            is None
        )
    )

    policies_selecting_no_pods = tuple(
        policy
        for policy in policies
        if selected_pods_by_policy.get(
            (
                policy.namespace
                + "/"
                + policy.name
            ),
            0,
        )
        == 0
    )

    if missing_ingress_classes:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NETWORK
                ),
                code=(
                    "ingress_class_not_found"
                ),
                message=(
                    f"{len(missing_ingress_classes)} "
                    "Ingress resource(s) reference "
                    "an unobserved IngressClass."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "ingresses": tuple(
                        {
                            "namespace": (
                                item.namespace
                            ),
                            "name": item.name,
                            "ingress_class_name": (
                                item.ingress_class_name
                            ),
                        }
                        for item
                        in missing_ingress_classes[
                            :1000
                        ]
                    ),
                },
            )
        )

    if pending_ingresses:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NETWORK
                ),
                code=(
                    "ingresses_without_address"
                ),
                message=(
                    f"{len(pending_ingresses)} "
                    "Ingress resource(s) have no "
                    "observed load-balancer address."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(
                        pending_ingresses
                    ),
                },
            )
        )

    if policies_selecting_no_pods:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NETWORK
                ),
                code=(
                    "network_policies_select_no_pods"
                ),
                message=(
                    f"{len(policies_selecting_no_pods)} "
                    "NetworkPolicy resource(s) select "
                    "no currently observed Pods."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(
                        policies_selecting_no_pods
                    ),
                },
            )
        )

    default_classes = tuple(
        ingress_class
        for ingress_class
        in ingress_classes
        if ingress_class.default
    )

    if len(default_classes) > 1:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NETWORK
                ),
                code=(
                    "multiple_default_ingress_classes"
                ),
                message=(
                    "More than one IngressClass is "
                    "marked as the default."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "classes": tuple(
                        item.name
                        for item
                        in default_classes
                    ),
                },
            )
        )

    ingress_hosts = {
        rule.host
        for ingress
        in ingresses
        for rule
        in ingress.rules
        if rule.host
    }

    tls_secret_count = len(
        {
            (
                ingress.namespace,
                tls.secret_name,
            )
            for ingress
            in ingresses
            for tls
            in ingress.tls
            if tls.secret_name
        }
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
                    "kubernetes.ingresses"
                ),
                value=float(
                    len(ingresses)
                ),
                unit="{ingress}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.ingress_classes"
                ),
                value=float(
                    len(
                        ingress_classes
                    )
                ),
                unit="{ingressclass}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.network_policies"
                ),
                value=float(
                    len(policies)
                ),
                unit="{networkpolicy}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.ingress.hosts"
                ),
                value=float(
                    len(ingress_hosts)
                ),
                unit="{host}",
                timestamp=observed_at,
            ),
        )
    )

    policy_type_counts = Counter(
        policy_type
        for policy in policies
        for policy_type
        in policy.policy_types
    )

    namespace_counts = Counter(
        item.namespace
        for item in (
            *ingresses,
            *policies,
        )
    )

    return KubernetesNetworkingCollection(
        cluster=cluster,
        ingresses=tuple(ingresses),
        ingress_classes=tuple(
            ingress_classes
        ),
        network_policies=tuple(
            policies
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
            "ingress_count": (
                len(ingresses)
            ),
            "ingress_class_count": (
                len(
                    ingress_classes
                )
            ),
            "network_policy_count": (
                len(policies)
            ),
            "ingress_host_count": (
                len(ingress_hosts)
            ),
            "tls_secret_reference_count": (
                tls_secret_count
            ),
            "pending_ingress_count": (
                len(
                    pending_ingresses
                )
            ),
            "missing_ingress_class_count": (
                len(
                    missing_ingress_classes
                )
            ),
            "policies_selecting_no_pods_count": (
                len(
                    policies_selecting_no_pods
                )
            ),
            "default_ingress_classes": tuple(
                item.name
                for item
                in default_classes
            ),
            "policy_type_counts": dict(
                sorted(
                    policy_type_counts.items()
                )
            ),
            "namespace_counts": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
            "collection_complete": (
                collection_complete
            ),
            "resource_versions": {
                resource_name: (
                    listing.metadata.resource_version
                    if listing
                    is not None
                    else None
                )
                for resource_name, listing
                in listings
            },
        },
    )


def collect_networking_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    pods: Sequence[Any] = (),
) -> KubernetesCollectionResult:
    """Collect networking through the shared result contract."""

    collected = (
        collect_networking_domain(
            client=client,
            cluster=cluster,
            discovery=discovery,
            pods=pods,
        )
    )

    return KubernetesCollectionResult(
        domain=(
            KubernetesDomain.NETWORK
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
    "KubernetesIPBlock",
    "KubernetesIngress",
    "KubernetesIngressAddress",
    "KubernetesIngressBackend",
    "KubernetesIngressClass",
    "KubernetesIngressPath",
    "KubernetesIngressRule",
    "KubernetesIngressTLS",
    "KubernetesNetworkLabelSelector",
    "KubernetesNetworkPolicy",
    "KubernetesNetworkPolicyPeer",
    "KubernetesNetworkPolicyPort",
    "KubernetesNetworkPolicyRule",
    "KubernetesNetworkingCollection",
    "collect_networking_domain",
    "collect_networking_result",
    "ingress_class_from_object",
    "ingress_class_resource",
    "ingress_class_resource_id",
    "ingress_from_object",
    "ingress_metrics",
    "ingress_relationships",
    "ingress_resource",
    "ingress_resource_id",
    "network_policy_from_object",
    "network_policy_metrics",
    "network_policy_relationships",
    "network_policy_resource",
    "network_policy_resource_id",
    "parse_ingress_addresses",
    "parse_ingress_backend",
    "parse_ingress_rules",
    "parse_ingress_tls",
    "parse_ip_block",
    "parse_network_policy_peers",
    "parse_network_policy_ports",
    "parse_network_policy_rules",
    "parse_network_selector",
    "selector_matches",
]
