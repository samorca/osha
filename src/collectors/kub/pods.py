"""
Kubernetes Pod inventory, lifecycle, and scheduling collector.

Coverage:

- Pod identity, phase, reason, message, and lifecycle state
- owner references
- Node scheduling and nominated Node
- Pod, host, and additional Pod IP addresses
- Pod conditions and scheduling gates
- QoS class and priority
- service account, scheduler, and runtime class
- restart policy and termination grace period
- host network, PID, and IPC namespace settings
- DNS policy
- readiness gates
- tolerations
- node selectors
- affinity and topology-spread metadata
- volumes and safe external references
- container, init-container, and ephemeral-container statuses
- runtime container IDs
- image names and image IDs
- readiness, started state, restart count, and allocation state
- waiting and terminated reasons
- process exit codes and timestamps
- Pod and container restart metrics
- Namespace, Node, and owner relationships

Security boundary:

The collector does not retain:

- environment variable values
- Secret values
- ConfigMap values
- projected token contents
- image-pull credential values
- arbitrary volume data
- command output

Secret and ConfigMap references are retained by name so later collectors can
construct safe topology.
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
    container_resource_id,
    kubernetes_resource_id,
    namespace_resource_id,
    node_resource_id,
    parse_kubernetes_timestamp,
    pod_phase_state,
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
class KubernetesPodIP:
    """One Pod IP address."""

    address: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodToleration:
    """One safe Pod toleration."""

    key: str | None = None
    operator: str | None = None
    value: str | None = None
    effect: str | None = None
    toleration_seconds: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodVolume:
    """One safe Pod volume summary."""

    name: str
    volume_type: str

    secret_name: str | None = None
    config_map_name: str | None = None
    claim_name: str | None = None
    host_path: str | None = None

    csi_driver: str | None = None
    csi_read_only: bool | None = None

    projected_secret_names: tuple[str, ...] = ()
    projected_config_map_names: tuple[str, ...] = ()
    projected_service_account_token: bool = False

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "projected_secret_names",
            tuple(
                self.projected_secret_names
            ),
        )

        object.__setattr__(
            self,
            "projected_config_map_names",
            tuple(
                self.projected_config_map_names
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(self.attributes)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerState:
    """One normalized container status state."""

    state: KubernetesState

    reason: str | None = None
    message: str | None = None

    started_at: Any | None = None
    finished_at: Any | None = None

    exit_code: int | None = None
    signal: int | None = None

    container_id: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodContainerStatus:
    """One Pod container status."""

    name: str
    container_kind: KubernetesResourceKind

    ready: bool = False
    started: bool | None = None
    restart_count: int = 0

    image: str | None = None
    image_id: str | None = None
    container_id: str | None = None

    allocated_resources: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    resources: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    current_state: KubernetesContainerState | None = None
    last_state: KubernetesContainerState | None = None

    user_linux: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "allocated_resources",
            MappingProxyType(
                dict(
                    self.allocated_resources
                )
            ),
        )

        object.__setattr__(
            self,
            "resources",
            MappingProxyType(
                dict(self.resources)
            ),
        )

        object.__setattr__(
            self,
            "user_linux",
            MappingProxyType(
                dict(self.user_linux)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPod:
    """One normalized Kubernetes Pod."""

    name: str
    namespace: str
    uid: str | None

    phase: str | None
    reason: str | None
    message: str | None

    state: KubernetesState
    qos_class: str | None = None

    node_name: str | None = None
    nominated_node_name: str | None = None

    service_account_name: str | None = None
    scheduler_name: str | None = None
    runtime_class_name: str | None = None
    priority_class_name: str | None = None
    priority: int | None = None

    pod_ip: str | None = None
    pod_ips: tuple[KubernetesPodIP, ...] = ()

    host_ip: str | None = None
    host_ips: tuple[str, ...] = ()

    start_time: Any | None = None

    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False

    restart_policy: str | None = None
    dns_policy: str | None = None
    termination_grace_period_seconds: int | None = None

    node_selector: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    tolerations: tuple[
        KubernetesPodToleration,
        ...
    ] = ()

    scheduling_gates: tuple[str, ...] = ()
    readiness_gates: tuple[str, ...] = ()

    conditions: tuple[
        KubernetesCondition,
        ...
    ] = ()

    volumes: tuple[
        KubernetesPodVolume,
        ...
    ] = ()

    container_statuses: tuple[
        KubernetesPodContainerStatus,
        ...
    ] = ()

    init_container_statuses: tuple[
        KubernetesPodContainerStatus,
        ...
    ] = ()

    ephemeral_container_statuses: tuple[
        KubernetesPodContainerStatus,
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

    affinity: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    topology_spread_constraints: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "pod_ips",
            "host_ips",
            "tolerations",
            "scheduling_gates",
            "readiness_gates",
            "conditions",
            "volumes",
            "container_statuses",
            "init_container_statuses",
            "ephemeral_container_statuses",
            "owner_references",
            "topology_spread_constraints",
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
            "node_selector",
            "labels",
            "annotations",
            "affinity",
            "attributes",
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
class KubernetesPodsCollection:
    """Detailed Pod-domain collection."""

    cluster: KubernetesClusterIdentity

    pods: tuple[
        KubernetesPod,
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
            "pods",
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

    return selected if selected else None


def _integer(
    value: Any,
) -> int | None:
    """Parse optional integer."""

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
    """Return a strict optional boolean."""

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
    """Normalize string mapping."""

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
# Conditions
# ---------------------------------------------------------------------------

def parse_pod_conditions(
    value: Any,
) -> tuple[
    KubernetesCondition,
    ...
]:
    """Parse Pod conditions."""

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
                observed_generation=(
                    _integer(
                        item.get(
                            "observedGeneration"
                        )
                    )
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
                            "lastProbeTime"
                        )
                    )
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Container-state parsing
# ---------------------------------------------------------------------------

def _waiting_state(
    value: Mapping[str, Any],
) -> KubernetesContainerState:
    """Parse a waiting container state."""

    reason = _text(
        value.get("reason")
    )

    normalized_reason = (
        reason
        or ""
    ).lower()

    state = (
        KubernetesState.CRASH_LOOP
        if normalized_reason
        == "crashloopbackoff"
        else KubernetesState.PENDING
    )

    return KubernetesContainerState(
        state=state,
        reason=reason,
        message=_text(
            value.get("message")
        ),
    )


def _running_state(
    value: Mapping[str, Any],
) -> KubernetesContainerState:
    """Parse a running container state."""

    return KubernetesContainerState(
        state=KubernetesState.RUNNING,
        started_at=(
            parse_kubernetes_timestamp(
                value.get("startedAt")
            )
        ),
    )


def _terminated_state(
    value: Mapping[str, Any],
) -> KubernetesContainerState:
    """Parse a terminated container state."""

    exit_code = _integer(
        value.get("exitCode")
    )

    reason = _text(
        value.get("reason")
    )

    state = (
        KubernetesState.SUCCEEDED
        if exit_code == 0
        else KubernetesState.FAILED
    )

    return KubernetesContainerState(
        state=state,
        reason=reason,
        message=_text(
            value.get("message")
        ),
        started_at=(
            parse_kubernetes_timestamp(
                value.get("startedAt")
            )
        ),
        finished_at=(
            parse_kubernetes_timestamp(
                value.get("finishedAt")
            )
        ),
        exit_code=exit_code,
        signal=_integer(
            value.get("signal")
        ),
        container_id=_text(
            value.get(
                "containerID"
            )
        ),
    )


def parse_container_state(
    value: Any,
) -> KubernetesContainerState | None:
    """Parse a ContainerState object."""

    selected = _mapping(value)

    waiting = _mapping(
        selected.get("waiting")
    )

    if waiting:
        return _waiting_state(waiting)

    running = _mapping(
        selected.get("running")
    )

    if running:
        return _running_state(running)

    terminated = _mapping(
        selected.get("terminated")
    )

    if terminated:
        return _terminated_state(
            terminated
        )

    return None


def parse_container_statuses(
    value: Any,
    *,
    container_kind: KubernetesResourceKind,
    observed_at: Any,
) -> tuple[
    KubernetesPodContainerStatus,
    ...
]:
    """Parse container status entries."""

    output: list[
        KubernetesPodContainerStatus
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _text(
            item.get("name")
        )

        if name is None:
            continue

        user = _mapping(
            item.get("user")
        )

        linux_user = _mapping(
            user.get("linux")
        )

        output.append(
            KubernetesPodContainerStatus(
                name=name,
                container_kind=(
                    container_kind
                ),
                ready=bool(
                    item.get(
                        "ready",
                        False,
                    )
                ),
                started=_boolean(
                    item.get("started")
                ),
                restart_count=(
                    _integer(
                        item.get(
                            "restartCount"
                        )
                    )
                    or 0
                ),
                image=_text(
                    item.get("image")
                ),
                image_id=_text(
                    item.get(
                        "imageID"
                    )
                ),
                container_id=_text(
                    item.get(
                        "containerID"
                    )
                ),
                allocated_resources=(
                    _string_mapping(
                        item.get(
                            "allocatedResources"
                        )
                    )
                ),
                resources=(
                    MappingProxyType(
                        dict(
                            _mapping(
                                item.get(
                                    "resources"
                                )
                            )
                        )
                    )
                ),
                current_state=(
                    parse_container_state(
                        item.get("state")
                    )
                ),
                last_state=(
                    parse_container_state(
                        item.get(
                            "lastState"
                        )
                    )
                ),
                user_linux={
                    "uid": _integer(
                        linux_user.get(
                            "uid"
                        )
                    ),
                    "gid": _integer(
                        linux_user.get(
                            "gid"
                        )
                    ),
                    "supplemental_groups": tuple(
                        selected
                        for selected
                        in (
                            _integer(group)
                            for group
                            in _sequence(
                                linux_user.get(
                                    "supplementalGroups"
                                )
                            )
                        )
                        if selected
                        is not None
                    ),
                },
                observed_at=(
                    observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Scheduling parsing
# ---------------------------------------------------------------------------

def parse_tolerations(
    value: Any,
) -> tuple[
    KubernetesPodToleration,
    ...
]:
    """Parse Pod tolerations."""

    output: list[
        KubernetesPodToleration
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        output.append(
            KubernetesPodToleration(
                key=_text(
                    item.get("key")
                ),
                operator=_text(
                    item.get(
                        "operator"
                    )
                ),
                value=_text(
                    item.get("value")
                ),
                effect=_text(
                    item.get("effect")
                ),
                toleration_seconds=(
                    _integer(
                        item.get(
                            "tolerationSeconds"
                        )
                    )
                ),
            )
        )

    return tuple(output)


def _safe_label_selector(
    value: Any,
) -> Mapping[str, Any] | None:
    """Parse a scheduling LabelSelector."""

    if not isinstance(
        value,
        Mapping,
    ):
        return None

    return MappingProxyType(
        {
            "match_labels": dict(
                _string_mapping(
                    value.get(
                        "matchLabels"
                    )
                )
            ),
            "match_expressions": tuple(
                {
                    "key": _text(
                        item.get("key")
                    ),
                    "operator": _text(
                        item.get(
                            "operator"
                        )
                    ),
                    "values": tuple(
                        str(selected)
                        for selected
                        in _sequence(
                            item.get(
                                "values"
                            )
                        )
                        if selected
                        is not None
                    ),
                }
                for item
                in _sequence(
                    value.get(
                        "matchExpressions"
                    )
                )
                if isinstance(
                    item,
                    Mapping,
                )
            ),
        }
    )


def parse_affinity(
    value: Any,
) -> Mapping[str, Any]:
    """Parse bounded, non-secret affinity metadata."""

    affinity = _mapping(value)

    if not affinity:
        return MappingProxyType({})

    return MappingProxyType(
        {
            "node_affinity_configured": bool(
                affinity.get(
                    "nodeAffinity"
                )
            ),
            "pod_affinity_configured": bool(
                affinity.get(
                    "podAffinity"
                )
            ),
            "pod_anti_affinity_configured": bool(
                affinity.get(
                    "podAntiAffinity"
                )
            ),
        }
    )


def parse_topology_spread_constraints(
    value: Any,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Parse safe topology-spread configuration."""

    output: list[
        Mapping[str, Any]
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        output.append(
            MappingProxyType(
                {
                    "max_skew": _integer(
                        item.get(
                            "maxSkew"
                        )
                    ),
                    "topology_key": (
                        _text(
                            item.get(
                                "topologyKey"
                            )
                        )
                    ),
                    "when_unsatisfiable": (
                        _text(
                            item.get(
                                "whenUnsatisfiable"
                            )
                        )
                    ),
                    "min_domains": (
                        _integer(
                            item.get(
                                "minDomains"
                            )
                        )
                    ),
                    "node_affinity_policy": (
                        _text(
                            item.get(
                                "nodeAffinityPolicy"
                            )
                        )
                    ),
                    "node_taints_policy": (
                        _text(
                            item.get(
                                "nodeTaintsPolicy"
                            )
                        )
                    ),
                    "label_selector": (
                        _safe_label_selector(
                            item.get(
                                "labelSelector"
                            )
                        )
                    ),
                    "match_label_keys": tuple(
                        str(selected)
                        for selected
                        in _sequence(
                            item.get(
                                "matchLabelKeys"
                            )
                        )
                        if selected
                        is not None
                    ),
                }
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Volume parsing
# ---------------------------------------------------------------------------

def _volume_type(
    value: Mapping[str, Any],
) -> str:
    """Identify a Pod volume source."""

    known = (
        "secret",
        "configMap",
        "persistentVolumeClaim",
        "hostPath",
        "emptyDir",
        "projected",
        "downwardAPI",
        "csi",
        "nfs",
        "iscsi",
        "cephfs",
        "rbd",
        "glusterfs",
        "azureDisk",
        "azureFile",
        "gcePersistentDisk",
        "awsElasticBlockStore",
        "ephemeral",
    )

    return next(
        (
            item
            for item in known
            if item in value
        ),
        "unknown",
    )


def parse_pod_volumes(
    value: Any,
) -> tuple[
    KubernetesPodVolume,
    ...
]:
    """Parse safe Pod volume references."""

    output: list[
        KubernetesPodVolume
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _text(
            item.get("name")
        )

        if name is None:
            continue

        volume_type = _volume_type(
            item
        )

        secret = _mapping(
            item.get("secret")
        )

        config_map = _mapping(
            item.get("configMap")
        )

        claim = _mapping(
            item.get(
                "persistentVolumeClaim"
            )
        )

        host_path = _mapping(
            item.get("hostPath")
        )

        csi = _mapping(
            item.get("csi")
        )

        projected_secrets: set[
            str
        ] = set()

        projected_configs: set[
            str
        ] = set()

        projected_token = False

        projected = _mapping(
            item.get("projected")
        )

        for source in _sequence(
            projected.get("sources")
        ):
            if not isinstance(
                source,
                Mapping,
            ):
                continue

            selected_secret = _text(
                _mapping(
                    source.get("secret")
                ).get("name")
            )

            if selected_secret:
                projected_secrets.add(
                    selected_secret
                )

            selected_config = _text(
                _mapping(
                    source.get(
                        "configMap"
                    )
                ).get("name")
            )

            if selected_config:
                projected_configs.add(
                    selected_config
                )

            if source.get(
                "serviceAccountToken"
            ):
                projected_token = True

        output.append(
            KubernetesPodVolume(
                name=name,
                volume_type=(
                    volume_type
                ),
                secret_name=_text(
                    secret.get(
                        "secretName"
                    )
                ),
                config_map_name=_text(
                    config_map.get(
                        "name"
                    )
                ),
                claim_name=_text(
                    claim.get(
                        "claimName"
                    )
                ),
                host_path=_text(
                    host_path.get(
                        "path"
                    )
                ),
                csi_driver=_text(
                    csi.get("driver")
                ),
                csi_read_only=(
                    _boolean(
                        csi.get(
                            "readOnly"
                        )
                    )
                ),
                projected_secret_names=(
                    tuple(
                        sorted(
                            projected_secrets
                        )
                    )
                ),
                projected_config_map_names=(
                    tuple(
                        sorted(
                            projected_configs
                        )
                    )
                ),
                projected_service_account_token=(
                    projected_token
                ),
                attributes={
                    "read_only": (
                        _boolean(
                            claim.get(
                                "readOnly"
                            )
                        )
                    ),
                    "host_path_type": (
                        _text(
                            host_path.get(
                                "type"
                            )
                        )
                    ),
                    "empty_dir_medium": (
                        _text(
                            _mapping(
                                item.get(
                                    "emptyDir"
                                )
                            ).get(
                                "medium"
                            )
                        )
                    ),
                    "ephemeral_claim_template": bool(
                        _mapping(
                            item.get(
                                "ephemeral"
                            )
                        ).get(
                            "volumeClaimTemplate"
                        )
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Pod parsing
# ---------------------------------------------------------------------------

def _pod_ips(
    status: Mapping[str, Any],
) -> tuple[
    KubernetesPodIP,
    ...
]:
    """Parse and deduplicate Pod IPs."""

    values: list[str] = []

    pod_ip = _text(
        status.get("podIP")
    )

    if pod_ip:
        values.append(pod_ip)

    for item in _sequence(
        status.get("podIPs")
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        address = _text(
            item.get("ip")
        )

        if address:
            values.append(address)

    return tuple(
        KubernetesPodIP(
            address=address
        )
        for address
        in dict.fromkeys(values)
    )


def _host_ips(
    status: Mapping[str, Any],
) -> tuple[str, ...]:
    """Parse and deduplicate host IPs."""

    values: list[str] = []

    host_ip = _text(
        status.get("hostIP")
    )

    if host_ip:
        values.append(host_ip)

    for item in _sequence(
        status.get("hostIPs")
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        address = _text(
            item.get("ip")
        )

        if address:
            values.append(address)

    return tuple(
        dict.fromkeys(values)
    )


def _gate_names(
    value: Any,
) -> tuple[str, ...]:
    """Extract scheduling/readiness condition types."""

    return tuple(
        selected
        for selected
        in (
            _text(
                item.get("name")
                or item.get(
                    "conditionType"
                )
            )
            for item
            in _sequence(value)
            if isinstance(
                item,
                Mapping,
            )
        )
        if selected
    )


def pod_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesPod | None:
    """Convert one Kubernetes Pod API object."""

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

    phase = _text(
        status.get("phase")
    )

    reason = _text(
        status.get("reason")
    )

    conditions = parse_pod_conditions(
        status.get("conditions")
    )

    pod_ips = _pod_ips(status)
    host_ips = _host_ips(status)

    return KubernetesPod(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        phase=phase,
        reason=reason,
        message=_text(
            status.get("message")
        ),
        state=pod_phase_state(
            phase,
            deleting=(
                metadata.deletion_timestamp
                is not None
            ),
            reason=reason,
        ),
        qos_class=_text(
            status.get("qosClass")
        ),
        node_name=_text(
            spec.get("nodeName")
        ),
        nominated_node_name=_text(
            status.get(
                "nominatedNodeName"
            )
        ),
        service_account_name=_text(
            spec.get(
                "serviceAccountName"
            )
            or spec.get(
                "serviceAccount"
            )
        ),
        scheduler_name=_text(
            spec.get("schedulerName")
        ),
        runtime_class_name=_text(
            spec.get(
                "runtimeClassName"
            )
        ),
        priority_class_name=_text(
            spec.get(
                "priorityClassName"
            )
        ),
        priority=_integer(
            spec.get("priority")
        ),
        pod_ip=(
            pod_ips[0].address
            if pod_ips
            else None
        ),
        pod_ips=pod_ips,
        host_ip=(
            host_ips[0]
            if host_ips
            else None
        ),
        host_ips=host_ips,
        start_time=(
            parse_kubernetes_timestamp(
                status.get("startTime")
            )
        ),
        host_network=bool(
            spec.get(
                "hostNetwork",
                False,
            )
        ),
        host_pid=bool(
            spec.get(
                "hostPID",
                False,
            )
        ),
        host_ipc=bool(
            spec.get(
                "hostIPC",
                False,
            )
        ),
        restart_policy=_text(
            spec.get(
                "restartPolicy"
            )
        ),
        dns_policy=_text(
            spec.get("dnsPolicy")
        ),
        termination_grace_period_seconds=(
            _integer(
                spec.get(
                    "terminationGracePeriodSeconds"
                )
            )
        ),
        node_selector=_string_mapping(
            spec.get(
                "nodeSelector"
            )
        ),
        tolerations=parse_tolerations(
            spec.get("tolerations")
        ),
        scheduling_gates=_gate_names(
            spec.get(
                "schedulingGates"
            )
        ),
        readiness_gates=_gate_names(
            spec.get(
                "readinessGates"
            )
        ),
        conditions=conditions,
        volumes=parse_pod_volumes(
            spec.get("volumes")
        ),
        container_statuses=(
            parse_container_statuses(
                status.get(
                    "containerStatuses"
                ),
                container_kind=(
                    KubernetesResourceKind.CONTAINER
                ),
                observed_at=(
                    observed_at
                ),
            )
        ),
        init_container_statuses=(
            parse_container_statuses(
                status.get(
                    "initContainerStatuses"
                ),
                container_kind=(
                    KubernetesResourceKind.INIT_CONTAINER
                ),
                observed_at=(
                    observed_at
                ),
            )
        ),
        ephemeral_container_statuses=(
            parse_container_statuses(
                status.get(
                    "ephemeralContainerStatuses"
                ),
                container_kind=(
                    KubernetesResourceKind.EPHEMERAL_CONTAINER
                ),
                observed_at=(
                    observed_at
                ),
            )
        ),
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
        affinity=parse_affinity(
            spec.get("affinity")
        ),
        topology_spread_constraints=(
            parse_topology_spread_constraints(
                spec.get(
                    "topologySpreadConstraints"
                )
            )
        ),
        attributes={
            "enable_service_links": (
                _boolean(
                    spec.get(
                        "enableServiceLinks"
                    )
                )
            ),
            "preemption_policy": (
                _text(
                    spec.get(
                        "preemptionPolicy"
                    )
                )
            ),
            "set_hostname_as_fqdn": (
                _boolean(
                    spec.get(
                        "setHostnameAsFQDN"
                    )
                )
            ),
            "hostname": _text(
                spec.get("hostname")
            ),
            "subdomain": _text(
                spec.get("subdomain")
            ),
            "share_process_namespace": (
                _boolean(
                    spec.get(
                        "shareProcessNamespace"
                    )
                )
            ),
            "resource_claim_names": tuple(
                selected
                for selected
                in (
                    _text(
                        item.get("name")
                    )
                    for item
                    in _sequence(
                        spec.get(
                            "resourceClaims"
                        )
                    )
                    if isinstance(
                        item,
                        Mapping,
                    )
                )
                if selected
            ),
        },
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _container_status_attributes(
    status: KubernetesPodContainerStatus,
) -> Mapping[str, Any]:
    """Convert a container status to resource attributes."""

    def state_value(
        value: KubernetesContainerState | None,
    ) -> Mapping[str, Any] | None:
        if value is None:
            return None

        return {
            "state": value.state.value,
            "reason": value.reason,
            "message": value.message,
            "started_at": (
                value.started_at
            ),
            "finished_at": (
                value.finished_at
            ),
            "exit_code": (
                value.exit_code
            ),
            "signal": value.signal,
            "container_id": (
                value.container_id
            ),
        }

    return MappingProxyType(
        {
            "container_kind": (
                status.container_kind.value
            ),
            "ready": status.ready,
            "started": status.started,
            "restart_count": (
                status.restart_count
            ),
            "image": status.image,
            "image_id": status.image_id,
            "container_id": (
                status.container_id
            ),
            "allocated_resources": dict(
                status.allocated_resources
            ),
            "resources": dict(
                status.resources
            ),
            "current_state": (
                state_value(
                    status.current_state
                )
            ),
            "last_state": (
                state_value(
                    status.last_state
                )
            ),
            "user_linux": dict(
                status.user_linux
            ),
        }
    )


def pod_resource(
    cluster: KubernetesClusterIdentity,
    pod: KubernetesPod,
) -> KubernetesResource:
    """Build normalized Pod resource."""

    return KubernetesResource(
        resource_id=pod_resource_id(
            cluster.cluster_id,
            pod.namespace,
            pod.name,
            uid=pod.uid,
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.POD
        ),
        name=pod.name,
        namespace=pod.namespace,
        uid=pod.uid,
        api_version="v1",
        kubernetes_kind="Pod",
        state=pod.state,
        creation_timestamp=(
            pod.creation_timestamp
        ),
        deletion_timestamp=(
            pod.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                pod.namespace,
            )
        ),
        conditions=pod.conditions,
        owner_references=(
            pod.owner_references
        ),
        labels=pod.labels,
        annotations=pod.annotations,
        attributes={
            "phase": pod.phase,
            "reason": pod.reason,
            "message": pod.message,
            "qos_class": pod.qos_class,
            "node_name": pod.node_name,
            "nominated_node_name": (
                pod.nominated_node_name
            ),
            "service_account_name": (
                pod.service_account_name
            ),
            "scheduler_name": (
                pod.scheduler_name
            ),
            "runtime_class_name": (
                pod.runtime_class_name
            ),
            "priority_class_name": (
                pod.priority_class_name
            ),
            "priority": pod.priority,
            "pod_ip": pod.pod_ip,
            "pod_ips": tuple(
                item.address
                for item
                in pod.pod_ips
            ),
            "host_ip": pod.host_ip,
            "host_ips": pod.host_ips,
            "start_time": pod.start_time,
            "host_network": (
                pod.host_network
            ),
            "host_pid": pod.host_pid,
            "host_ipc": pod.host_ipc,
            "restart_policy": (
                pod.restart_policy
            ),
            "dns_policy": (
                pod.dns_policy
            ),
            "termination_grace_period_seconds": (
                pod.termination_grace_period_seconds
            ),
            "node_selector": dict(
                pod.node_selector
            ),
            "tolerations": tuple(
                {
                    "key": item.key,
                    "operator": (
                        item.operator
                    ),
                    "value": item.value,
                    "effect": item.effect,
                    "toleration_seconds": (
                        item.toleration_seconds
                    ),
                }
                for item
                in pod.tolerations
            ),
            "scheduling_gates": (
                pod.scheduling_gates
            ),
            "readiness_gates": (
                pod.readiness_gates
            ),
            "affinity": dict(
                pod.affinity
            ),
            "topology_spread_constraints": tuple(
                dict(item)
                for item
                in pod.topology_spread_constraints
            ),
            "volumes": tuple(
                {
                    "name": item.name,
                    "type": (
                        item.volume_type
                    ),
                    "secret_name": (
                        item.secret_name
                    ),
                    "config_map_name": (
                        item.config_map_name
                    ),
                    "claim_name": (
                        item.claim_name
                    ),
                    "host_path": (
                        item.host_path
                    ),
                    "csi_driver": (
                        item.csi_driver
                    ),
                    "csi_read_only": (
                        item.csi_read_only
                    ),
                    "projected_secret_names": (
                        item.projected_secret_names
                    ),
                    "projected_config_map_names": (
                        item.projected_config_map_names
                    ),
                    "projected_service_account_token": (
                        item.projected_service_account_token
                    ),
                    **dict(
                        item.attributes
                    ),
                }
                for item
                in pod.volumes
            ),
            "container_statuses": tuple(
                dict(
                    _container_status_attributes(
                        status
                    )
                )
                for status
                in pod.container_statuses
            ),
            "init_container_statuses": tuple(
                dict(
                    _container_status_attributes(
                        status
                    )
                )
                for status
                in pod.init_container_statuses
            ),
            "ephemeral_container_statuses": tuple(
                dict(
                    _container_status_attributes(
                        status
                    )
                )
                for status
                in pod.ephemeral_container_statuses
            ),
            **dict(pod.attributes),
        },
        observed_at=pod.observed_at,
    )


def container_status_resource(
    cluster: KubernetesClusterIdentity,
    pod: KubernetesPod,
    status: KubernetesPodContainerStatus,
) -> KubernetesResource:
    """Build one Pod-scoped container resource."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        pod.namespace,
        pod.name,
        uid=pod.uid,
    )

    current_state = (
        status.current_state.state
        if status.current_state
        is not None
        else KubernetesState.UNKNOWN
    )

    return KubernetesResource(
        resource_id=(
            container_resource_id(
                cluster_id=(
                    cluster.cluster_id
                ),
                pod_resource_id_value=(
                    pod_id
                ),
                container_name=(
                    status.name
                ),
                container_kind=(
                    status.container_kind
                ),
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=status.container_kind,
        name=status.name,
        namespace=pod.namespace,
        api_version="v1",
        kubernetes_kind={
            KubernetesResourceKind.CONTAINER:
                "Container",
            KubernetesResourceKind.INIT_CONTAINER:
                "InitContainer",
            KubernetesResourceKind.EPHEMERAL_CONTAINER:
                "EphemeralContainer",
        }.get(
            status.container_kind,
            "Container",
        ),
        state=current_state,
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=pod_id,
        attributes=dict(
            _container_status_attributes(
                status
            )
        ),
        labels={
            "kubernetes.namespace.name": (
                pod.namespace
            ),
            "kubernetes.pod.name": (
                pod.name
            ),
            "kubernetes.container.name": (
                status.name
            ),
        },
        observed_at=(
            status.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def _owner_resource_id(
    cluster: KubernetesClusterIdentity,
    pod: KubernetesPod,
    owner: KubernetesObjectReference,
) -> str:
    """Build owner reference resource ID."""

    return kubernetes_resource_id(
        cluster_id=(
            cluster.cluster_id
        ),
        api_version=(
            owner.api_version
        ),
        kind=owner.kind,
        namespace=pod.namespace,
        name=owner.name,
        uid=owner.uid,
    )


def pod_relationships(
    cluster: KubernetesClusterIdentity,
    pod: KubernetesPod,
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build Pod topology relationships."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        pod.namespace,
        pod.name,
        uid=pod.uid,
    )

    namespace_id = (
        namespace_resource_id(
            cluster.cluster_id,
            pod.namespace,
        )
    )

    output: list[
        KubernetesRelationship
    ] = [
        KubernetesRelationship(
            source_resource_id=(
                namespace_id
            ),
            target_resource_id=pod_id,
            relationship=(
                KubernetesRelationshipType.CONTAINS
            ),
            cluster_id=(
                cluster.cluster_id
            ),
            observed_at=(
                pod.observed_at
            ),
        )
    ]

    if pod.node_name:
        node_id = node_resource_id(
            cluster.cluster_id,
            pod.node_name,
        )

        output.extend(
            (
                KubernetesRelationship(
                    source_resource_id=(
                        pod_id
                    ),
                    target_resource_id=(
                        node_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.SCHEDULED_TO
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        pod.observed_at
                    ),
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        node_id
                    ),
                    target_resource_id=(
                        pod_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.HOSTS
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        pod.observed_at
                    ),
                ),
            )
        )

    for owner in pod.owner_references:
        owner_id = _owner_resource_id(
            cluster,
            pod,
            owner,
        )

        output.extend(
            (
                KubernetesRelationship(
                    source_resource_id=(
                        owner_id
                    ),
                    target_resource_id=(
                        pod_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.OWNS
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        pod.observed_at
                    ),
                    attributes={
                        "controller": (
                            owner.controller
                        ),
                    },
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        pod_id
                    ),
                    target_resource_id=(
                        owner_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.OWNED_BY
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        pod.observed_at
                    ),
                    attributes={
                        "controller": (
                            owner.controller
                        ),
                    },
                ),
            )
        )

    for status in (
        *pod.container_statuses,
        *pod.init_container_statuses,
        *pod.ephemeral_container_statuses,
    ):
        container_id = (
            container_resource_id(
                cluster_id=(
                    cluster.cluster_id
                ),
                pod_resource_id_value=(
                    pod_id
                ),
                container_name=(
                    status.name
                ),
                container_kind=(
                    status.container_kind
                ),
            )
        )

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    pod_id
                ),
                target_resource_id=(
                    container_id
                ),
                relationship=(
                    KubernetesRelationshipType.CONTAINS
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    pod.observed_at
                ),
                attributes={
                    "container_kind": (
                        status.container_kind.value
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _all_container_statuses(
    pod: KubernetesPod,
) -> tuple[
    KubernetesPodContainerStatus,
    ...
]:
    """Return all status categories."""

    return (
        *pod.container_statuses,
        *pod.init_container_statuses,
        *pod.ephemeral_container_statuses,
    )


def pod_metrics(
    cluster: KubernetesClusterIdentity,
    pod: KubernetesPod,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build Pod and container status metrics."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        pod.namespace,
        pod.name,
        uid=pod.uid,
    )

    statuses = _all_container_statuses(
        pod
    )

    ready_count = sum(
        1
        for status in statuses
        if status.ready
    )

    restart_count = sum(
        status.restart_count
        for status in statuses
    )

    waiting_count = sum(
        1
        for status in statuses
        if (
            status.current_state
            is not None
            and status.current_state.state
            in {
                KubernetesState.PENDING,
                KubernetesState.CRASH_LOOP,
            }
        )
    )

    failed_count = sum(
        1
        for status in statuses
        if (
            status.current_state
            is not None
            and status.current_state.state
            == KubernetesState.FAILED
        )
    )

    dimensions = {
        "kubernetes.namespace.name": (
            pod.namespace
        ),
        "kubernetes.pod.name": (
            pod.name
        ),
    }

    output: list[
        KubernetesMetric
    ] = [
        KubernetesMetric(
            resource_id=pod_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.pod.containers"
            ),
            value=float(
                len(statuses)
            ),
            unit="{container}",
            timestamp=pod.observed_at,
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=pod_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.pod.containers.ready"
            ),
            value=float(
                ready_count
            ),
            unit="{container}",
            timestamp=pod.observed_at,
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=pod_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.pod.containers.waiting"
            ),
            value=float(
                waiting_count
            ),
            unit="{container}",
            timestamp=pod.observed_at,
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=pod_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.pod.containers.failed"
            ),
            value=float(
                failed_count
            ),
            unit="{container}",
            timestamp=pod.observed_at,
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=pod_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.pod.container_restarts"
            ),
            value=float(
                restart_count
            ),
            unit="{restart}",
            timestamp=pod.observed_at,
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=pod_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.pod.ready"
            ),
            value=(
                1.0
                if any(
                    condition.condition_type
                    == "Ready"
                    and condition.status.lower()
                    == "true"
                    for condition
                    in pod.conditions
                )
                else 0.0
            ),
            unit="1",
            timestamp=pod.observed_at,
            dimensions=dimensions,
        ),
    ]

    for status in statuses:
        resource_id = (
            container_resource_id(
                cluster_id=(
                    cluster.cluster_id
                ),
                pod_resource_id_value=(
                    pod_id
                ),
                container_name=(
                    status.name
                ),
                container_kind=(
                    status.container_kind
                ),
            )
        )

        container_dimensions = {
            **dimensions,
            "kubernetes.container.name": (
                status.name
            ),
            "kubernetes.container.kind": (
                status.container_kind.value
            ),
        }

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
                        "kubernetes.container.ready"
                    ),
                    value=(
                        1.0
                        if status.ready
                        else 0.0
                    ),
                    unit="1",
                    timestamp=(
                        status.observed_at
                    ),
                    dimensions=(
                        container_dimensions
                    ),
                ),
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.container.restarts"
                    ),
                    value=float(
                        status.restart_count
                    ),
                    unit="{restart}",
                    timestamp=(
                        status.observed_at
                    ),
                    dimensions=(
                        container_dimensions
                    ),
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_pods_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesPodsCollection:
    """Collect all visible Kubernetes Pods."""

    observed_at = utc_now()

    pods_gvr = discovery.preferred(
        group="",
        resource="pods",
    )

    if pods_gvr is None:
        issue = KubernetesCollectorIssue(
            domain=KubernetesDomain.POD,
            code="pods_api_not_discovered",
            message=(
                "The Kubernetes Pod API was not "
                "present in API discovery."
            ),
            severity=(
                KubernetesIssueSeverity.ERROR
            ),
            observed_at=observed_at,
            api_group="",
            api_version="v1",
            api_resource="pods",
        )

        return KubernetesPodsCollection(
            cluster=cluster,
            issues=(
                issue,
            ),
            attributes={
                "pod_count": 0,
                "collection_complete": (
                    False
                ),
            },
        )

    listed: KubernetesListResult = (
        client.list_resources(
            pods_gvr,
            domain=(
                KubernetesDomain.POD
            ),
        )
    )

    pods: list[
        KubernetesPod
    ] = []

    for item in listed.items:
        pod = pod_from_object(
            item,
            observed_at=observed_at,
        )

        if pod is not None:
            pods.append(pod)

    resources: list[
        KubernetesResource
    ] = []

    relationships: list[
        KubernetesRelationship
    ] = []

    metrics: list[
        KubernetesMetric
    ] = []

    for pod in pods:
        resources.append(
            pod_resource(
                cluster,
                pod,
            )
        )

        for status in (
            *pod.container_statuses,
            *pod.init_container_statuses,
            *pod.ephemeral_container_statuses,
        ):
            resources.append(
                container_status_resource(
                    cluster,
                    pod,
                    status,
                )
            )

        relationships.extend(
            pod_relationships(
                cluster,
                pod,
            )
        )

        metrics.extend(
            pod_metrics(
                cluster,
                pod,
            )
        )

    state_counts = Counter(
        pod.state.value
        for pod in pods
    )

    phase_counts = Counter(
        pod.phase
        or "unknown"
        for pod in pods
    )

    namespace_counts = Counter(
        pod.namespace
        for pod in pods
    )

    qos_counts = Counter(
        pod.qos_class
        or "unknown"
        for pod in pods
    )

    node_counts = Counter(
        pod.node_name
        or "unscheduled"
        for pod in pods
    )

    all_statuses = tuple(
        status
        for pod in pods
        for status in (
            *pod.container_statuses,
            *pod.init_container_statuses,
            *pod.ephemeral_container_statuses,
        )
    )

    restart_count = sum(
        item.restart_count
        for item
        in all_statuses
    )

    crash_loop_pods = tuple(
        pod
        for pod in pods
        if any(
            status.current_state
            is not None
            and status.current_state.state
            == KubernetesState.CRASH_LOOP
            for status
            in _all_container_statuses(
                pod
            )
        )
    )

    failed_pods = tuple(
        pod
        for pod in pods
        if pod.state
        in {
            KubernetesState.FAILED,
            KubernetesState.EVICTED,
            KubernetesState.LOST,
            KubernetesState.ERROR,
        }
    )

    pending_pods = tuple(
        pod
        for pod in pods
        if pod.state
        == KubernetesState.PENDING
    )

    unscheduled_pods = tuple(
        pod
        for pod in pods
        if not pod.node_name
        and pod.state
        not in {
            KubernetesState.SUCCEEDED,
            KubernetesState.COMPLETED,
        }
    )

    terminating_pods = tuple(
        pod
        for pod in pods
        if pod.state
        == KubernetesState.TERMINATING
    )

    root_id = (
        cluster_resource_id(
            cluster.cluster_id
        )
    )

    metrics.extend(
        (
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name="kubernetes.pods",
                value=float(
                    len(pods)
                ),
                unit="{pod}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.pods.pending"
                ),
                value=float(
                    len(pending_pods)
                ),
                unit="{pod}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.pods.failed"
                ),
                value=float(
                    len(failed_pods)
                ),
                unit="{pod}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.pods.crash_loop"
                ),
                value=float(
                    len(crash_loop_pods)
                ),
                unit="{pod}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.pods.unscheduled"
                ),
                value=float(
                    len(unscheduled_pods)
                ),
                unit="{pod}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.pods.terminating"
                ),
                value=float(
                    len(terminating_pods)
                ),
                unit="{pod}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.container.restarts"
                ),
                value=float(
                    restart_count
                ),
                unit="{restart}",
                timestamp=observed_at,
            ),
        )
    )

    for state, count in sorted(
        state_counts.items()
    ):
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.pods.by_state"
                ),
                value=float(count),
                unit="{pod}",
                timestamp=observed_at,
                dimensions={
                    "kubernetes.pod.state": (
                        state
                    ),
                },
            )
        )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        listed.issues
    )

    if crash_loop_pods:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.POD
                ),
                code=(
                    "pods_crash_looping"
                ),
                message=(
                    f"{len(crash_loop_pods)} Pod(s) "
                    "contain a container in "
                    "CrashLoopBackOff."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "count": (
                        len(
                            crash_loop_pods
                        )
                    ),
                    "pods": tuple(
                        {
                            "namespace": (
                                pod.namespace
                            ),
                            "name": pod.name,
                        }
                        for pod
                        in crash_loop_pods[
                            :1000
                        ]
                    ),
                },
            )
        )

    if failed_pods:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.POD
                ),
                code="pods_failed",
                message=(
                    f"{len(failed_pods)} Pod(s) "
                    "are failed, evicted, or lost."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(
                        failed_pods
                    ),
                    "pods": tuple(
                        {
                            "namespace": (
                                pod.namespace
                            ),
                            "name": pod.name,
                            "state": (
                                pod.state.value
                            ),
                            "reason": (
                                pod.reason
                            ),
                        }
                        for pod
                        in failed_pods[
                            :1000
                        ]
                    ),
                },
            )
        )

    if unscheduled_pods:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.POD
                ),
                code=(
                    "pods_unscheduled"
                ),
                message=(
                    f"{len(unscheduled_pods)} active "
                    "Pod(s) are not assigned to a Node."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(
                        unscheduled_pods
                    ),
                },
            )
        )

    return KubernetesPodsCollection(
        cluster=cluster,
        pods=tuple(pods),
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
            "pod_count": len(pods),
            "container_status_count": len(
                all_statuses
            ),
            "restart_count": (
                restart_count
            ),
            "crash_loop_pod_count": len(
                crash_loop_pods
            ),
            "failed_pod_count": len(
                failed_pods
            ),
            "pending_pod_count": len(
                pending_pods
            ),
            "unscheduled_pod_count": len(
                unscheduled_pods
            ),
            "terminating_pod_count": len(
                terminating_pods
            ),
            "state_counts": dict(
                sorted(
                    state_counts.items()
                )
            ),
            "phase_counts": dict(
                sorted(
                    phase_counts.items()
                )
            ),
            "namespace_counts": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
            "qos_counts": dict(
                sorted(
                    qos_counts.items()
                )
            ),
            "node_counts": dict(
                sorted(
                    node_counts.items()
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


def collect_pods_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect Pods through the common result contract."""

    collected = collect_pods_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.POD,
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
    "KubernetesContainerState",
    "KubernetesPod",
    "KubernetesPodContainerStatus",
    "KubernetesPodIP",
    "KubernetesPodToleration",
    "KubernetesPodVolume",
    "KubernetesPodsCollection",
    "collect_pods_domain",
    "collect_pods_result",
    "container_status_resource",
    "parse_affinity",
    "parse_container_state",
    "parse_container_statuses",
    "parse_pod_conditions",
    "parse_pod_volumes",
    "parse_tolerations",
    "parse_topology_spread_constraints",
    "pod_from_object",
    "pod_metrics",
    "pod_relationships",
    "pod_resource",
]
