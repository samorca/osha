"""
Kubernetes storage inventory and topology collector.

Coverage:

- PersistentVolumes
- PersistentVolumeClaims
- StorageClasses
- VolumeAttachments
- CSIDrivers
- CSINodes
- CSIStorageCapacities
- capacity, access modes, volume mode, and binding state
- reclaim and binding policies
- allowed topology
- CSI driver and volume-handle metadata
- attachment status and attachment errors
- Pod -> PVC -> PV -> CSI driver relationships
- VolumeAttachment -> Node/PV relationships
- CSINode -> Node/CSI driver relationships
- storage capacity and utilization metrics
- RBAC-aware partial collection

Security boundary:

The collector never retains:

- Secret values
- CSI controller/node publish credential values
- StorageClass parameter values whose keys appear credential-bearing
- cloud-provider credentials
- encryption keys
- mount credential values
- arbitrary volume contents

Secret references may be retained by name and namespace for topology.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from decimal import Decimal
from types import MappingProxyType
from typing import Any

from .client import (
    KubernetesAPIClient,
    KubernetesDiscoveryResult,
    KubernetesListResult,
    object_metadata,
)
from .nodes import (
    byte_quantity,
    parse_quantity,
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
    node_resource_id,
    persistent_volume_state,
    pod_resource_id,
    utc_now,
)


# ---------------------------------------------------------------------------
# Sensitive parameter filtering
# ---------------------------------------------------------------------------

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|passphrase|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key|connection[_-]?string|"
    r"registry[_-]?auth|encryption[_-]?key|kms[_-]?key"
    r")"
)

MAX_PARAMETER_COUNT = 10_000
MAX_PARAMETER_VALUE_LENGTH = 16 * 1024


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesSecretReference:
    """Safe Secret reference without Secret content."""

    name: str
    namespace: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesTopologySelectorTerm:
    """One StorageClass or PV topology selector term."""

    match_label_expressions: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "match_label_expressions",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.match_label_expressions
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPersistentVolume:
    """One PersistentVolume."""

    name: str
    uid: str | None

    state: KubernetesState
    phase: str | None

    capacity: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    access_modes: tuple[str, ...] = ()
    volume_mode: str | None = None

    storage_class_name: str | None = None
    reclaim_policy: str | None = None

    claim_name: str | None = None
    claim_namespace: str | None = None
    claim_uid: str | None = None

    mount_options: tuple[str, ...] = ()

    node_affinity: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    source_type: str | None = None

    csi_driver: str | None = None
    csi_volume_handle: str | None = None
    csi_fs_type: str | None = None
    csi_read_only: bool | None = None

    secret_references: tuple[
        KubernetesSecretReference,
        ...
    ] = ()

    volume_attributes: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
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
            "access_modes",
            "mount_options",
            "secret_references",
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
            "capacity",
            "node_affinity",
            "volume_attributes",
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
class KubernetesPersistentVolumeClaim:
    """One PersistentVolumeClaim."""

    name: str
    namespace: str
    uid: str | None

    state: KubernetesState
    phase: str | None

    requested_storage: str | None = None
    capacity: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    access_modes: tuple[str, ...] = ()
    volume_mode: str | None = None

    storage_class_name: str | None = None
    volume_name: str | None = None

    selector: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    data_source: KubernetesObjectReference | None = None
    data_source_ref: KubernetesObjectReference | None = None

    allocated_resources: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    allocated_resource_statuses: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    conditions: tuple[
        Mapping[str, Any],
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
            "access_modes",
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

        for name in (
            "capacity",
            "selector",
            "allocated_resources",
            "allocated_resource_statuses",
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
class KubernetesStorageClass:
    """One StorageClass."""

    name: str
    uid: str | None

    provisioner: str

    reclaim_policy: str | None = None
    volume_binding_mode: str | None = None

    allow_volume_expansion: bool | None = None

    mount_options: tuple[str, ...] = ()

    parameters: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    redacted_parameter_keys: tuple[str, ...] = ()

    allowed_topologies: tuple[
        KubernetesTopologySelectorTerm,
        ...
    ] = ()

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
        for name in (
            "mount_options",
            "redacted_parameter_keys",
            "allowed_topologies",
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
            "parameters",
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
class KubernetesVolumeAttachment:
    """One VolumeAttachment."""

    name: str
    uid: str | None

    state: KubernetesState

    attacher: str
    node_name: str
    persistent_volume_name: str

    attached: bool

    attachment_metadata_keys: tuple[str, ...] = ()

    attach_error: str | None = None
    detach_error: str | None = None

    creation_timestamp: Any | None = None
    deletion_timestamp: Any | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCSIDriver:
    """One CSIDriver."""

    name: str
    uid: str | None

    attach_required: bool | None = None
    pod_info_on_mount: bool | None = None
    storage_capacity: bool | None = None
    requires_republish: bool | None = None
    se_linux_mount: bool | None = None

    fs_group_policy: str | None = None

    volume_lifecycle_modes: tuple[str, ...] = ()
    token_request_audiences: tuple[str, ...] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCSINodeDriver:
    """One CSI driver registration on a Node."""

    name: str
    node_id: str

    allocatable_count: int | None = None

    topology_keys: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "topology_keys",
            tuple(
                self.topology_keys
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCSINode:
    """One CSINode."""

    name: str
    uid: str | None

    drivers: tuple[
        KubernetesCSINodeDriver,
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "drivers",
            tuple(self.drivers),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCSIStorageCapacity:
    """One CSIStorageCapacity."""

    name: str
    namespace: str
    uid: str | None

    storage_class_name: str

    capacity: str | None = None
    maximum_volume_size: str | None = None

    node_topology: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "node_topology",
            MappingProxyType(
                dict(self.node_topology)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesStorageCollection:
    """Detailed Kubernetes storage-domain collection."""

    cluster: KubernetesClusterIdentity

    persistent_volumes: tuple[
        KubernetesPersistentVolume,
        ...
    ] = ()

    persistent_volume_claims: tuple[
        KubernetesPersistentVolumeClaim,
        ...
    ] = ()

    storage_classes: tuple[
        KubernetesStorageClass,
        ...
    ] = ()

    volume_attachments: tuple[
        KubernetesVolumeAttachment,
        ...
    ] = ()

    csi_drivers: tuple[
        KubernetesCSIDriver,
        ...
    ] = ()

    csi_nodes: tuple[
        KubernetesCSINode,
        ...
    ] = ()

    csi_storage_capacities: tuple[
        KubernetesCSIStorageCapacity,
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
            "persistent_volumes",
            "persistent_volume_claims",
            "storage_classes",
            "volume_attachments",
            "csi_drivers",
            "csi_nodes",
            "csi_storage_capacities",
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


def _boolean(
    value: Any,
) -> bool | None:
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


def _safe_parameters(
    value: Any,
) -> tuple[
    Mapping[str, str],
    tuple[str, ...],
]:
    """Filter credential-looking StorageClass/PV parameters."""

    if not isinstance(
        value,
        Mapping,
    ):
        return (
            MappingProxyType({}),
            (),
        )

    output: dict[str, str] = {}
    redacted: list[str] = []

    for key, item in list(
        value.items()
    )[
        :MAX_PARAMETER_COUNT
    ]:
        selected_key = str(key)

        if _SENSITIVE_KEY.search(
            selected_key
        ):
            redacted.append(
                selected_key
            )
            continue

        output[selected_key] = str(
            item
        )[
            :MAX_PARAMETER_VALUE_LENGTH
        ]

    return (
        MappingProxyType(output),
        tuple(
            sorted(redacted)
        ),
    )


def _object_reference(
    value: Any,
    *,
    default_namespace: str | None = None,
) -> KubernetesObjectReference | None:
    selected = _mapping(value)

    api_version = _text(
        selected.get(
            "apiVersion"
        )
    )

    kind = _text(
        selected.get("kind")
    )

    name = _text(
        selected.get("name")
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
                selected.get(
                    "namespace"
                )
            )
            or default_namespace
        ),
        uid=_text(
            selected.get("uid")
        ),
    )


def _selector(
    value: Any,
) -> Mapping[str, Any]:
    selected = _mapping(value)

    return MappingProxyType(
        {
            "match_labels": dict(
                _string_mapping(
                    selected.get(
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
                        str(item_value)
                        for item_value
                        in _sequence(
                            item.get(
                                "values"
                            )
                        )
                        if item_value
                        is not None
                    ),
                }
                for item
                in _sequence(
                    selected.get(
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


def _topology_terms(
    value: Any,
) -> tuple[
    KubernetesTopologySelectorTerm,
    ...
]:
    output: list[
        KubernetesTopologySelectorTerm
    ] = []

    for term in _sequence(value):
        if not isinstance(
            term,
            Mapping,
        ):
            continue

        expressions: list[
            Mapping[str, Any]
        ] = []

        for expression in _sequence(
            term.get(
                "matchLabelExpressions"
            )
        ):
            if not isinstance(
                expression,
                Mapping,
            ):
                continue

            expressions.append(
                MappingProxyType(
                    {
                        "key": _text(
                            expression.get(
                                "key"
                            )
                        ),
                        "values": tuple(
                            str(item)
                            for item
                            in _sequence(
                                expression.get(
                                    "values"
                                )
                            )
                            if item is not None
                        ),
                    }
                )
            )

        output.append(
            KubernetesTopologySelectorTerm(
                match_label_expressions=(
                    tuple(expressions)
                )
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# PV parsing
# ---------------------------------------------------------------------------

_PV_SOURCE_FIELDS = (
    "csi",
    "hostPath",
    "local",
    "nfs",
    "iscsi",
    "rbd",
    "cephfs",
    "fc",
    "flexVolume",
    "gcePersistentDisk",
    "awsElasticBlockStore",
    "azureDisk",
    "azureFile",
    "vsphereVolume",
    "photonPersistentDisk",
    "portworxVolume",
    "quobyte",
    "scaleIO",
    "storageos",
)


def _pv_source_type(
    spec: Mapping[str, Any],
) -> str | None:
    return next(
        (
            field
            for field
            in _PV_SOURCE_FIELDS
            if field in spec
        ),
        None,
    )


def _csi_secret_references(
    csi: Mapping[str, Any],
) -> tuple[
    KubernetesSecretReference,
    ...
]:
    output: list[
        KubernetesSecretReference
    ] = []

    fields = (
        "controllerPublishSecretRef",
        "controllerExpandSecretRef",
        "nodePublishSecretRef",
        "nodeStageSecretRef",
        "nodeExpandSecretRef",
    )

    seen: set[
        tuple[str | None, str]
    ] = set()

    for field_name in fields:
        reference = _mapping(
            csi.get(field_name)
        )

        name = _text(
            reference.get("name")
        )

        if name is None:
            continue

        namespace = _text(
            reference.get(
                "namespace"
            )
        )

        identity = (
            namespace,
            name,
        )

        if identity in seen:
            continue

        seen.add(identity)

        output.append(
            KubernetesSecretReference(
                name=name,
                namespace=namespace,
            )
        )

    return tuple(output)


def persistent_volume_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesPersistentVolume | None:
    """Convert one PersistentVolume."""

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

    claim_ref = _mapping(
        spec.get("claimRef")
    )

    csi = _mapping(
        spec.get("csi")
    )

    attributes, _redacted = (
        _safe_parameters(
            csi.get(
                "volumeAttributes"
            )
        )
    )

    phase = _text(
        status.get("phase")
    )

    return KubernetesPersistentVolume(
        name=metadata.name,
        uid=metadata.uid,
        state=(
            KubernetesState.DELETING
            if metadata.deletion_timestamp
            is not None
            else persistent_volume_state(
                phase
            )
        ),
        phase=phase,
        capacity=_string_mapping(
            spec.get("capacity")
        ),
        access_modes=tuple(
            str(item)
            for item
            in _sequence(
                spec.get(
                    "accessModes"
                )
            )
            if item is not None
        ),
        volume_mode=_text(
            spec.get("volumeMode")
        ),
        storage_class_name=_text(
            spec.get(
                "storageClassName"
            )
        ),
        reclaim_policy=_text(
            spec.get(
                "persistentVolumeReclaimPolicy"
            )
        ),
        claim_name=_text(
            claim_ref.get("name")
        ),
        claim_namespace=_text(
            claim_ref.get(
                "namespace"
            )
        ),
        claim_uid=_text(
            claim_ref.get("uid")
        ),
        mount_options=tuple(
            str(item)
            for item
            in _sequence(
                spec.get(
                    "mountOptions"
                )
            )
            if item is not None
        ),
        node_affinity=dict(
            _mapping(
                spec.get(
                    "nodeAffinity"
                )
            )
        ),
        source_type=(
            _pv_source_type(spec)
        ),
        csi_driver=_text(
            csi.get("driver")
        ),
        csi_volume_handle=_text(
            csi.get(
                "volumeHandle"
            )
        ),
        csi_fs_type=_text(
            csi.get("fsType")
        ),
        csi_read_only=_boolean(
            csi.get("readOnly")
        ),
        secret_references=(
            _csi_secret_references(
                csi
            )
        ),
        volume_attributes=(
            attributes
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
# PVC parsing
# ---------------------------------------------------------------------------

def persistent_volume_claim_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesPersistentVolumeClaim | None:
    """Convert one PersistentVolumeClaim."""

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

    resources = _mapping(
        spec.get("resources")
    )

    requests = _mapping(
        resources.get("requests")
    )

    phase = _text(
        status.get("phase")
    )

    conditions: list[
        Mapping[str, Any]
    ] = []

    for condition in _sequence(
        status.get("conditions")
    ):
        if not isinstance(
            condition,
            Mapping,
        ):
            continue

        conditions.append(
            MappingProxyType(
                {
                    "type": _text(
                        condition.get(
                            "type"
                        )
                    ),
                    "status": _text(
                        condition.get(
                            "status"
                        )
                    ),
                    "reason": _text(
                        condition.get(
                            "reason"
                        )
                    ),
                    "message": _text(
                        condition.get(
                            "message"
                        )
                    ),
                }
            )
        )

    return KubernetesPersistentVolumeClaim(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        state=(
            KubernetesState.DELETING
            if metadata.deletion_timestamp
            is not None
            else persistent_volume_state(
                phase
            )
        ),
        phase=phase,
        requested_storage=_text(
            requests.get("storage")
        ),
        capacity=_string_mapping(
            status.get("capacity")
        ),
        access_modes=tuple(
            str(item)
            for item
            in _sequence(
                status.get(
                    "accessModes"
                )
                or spec.get(
                    "accessModes"
                )
            )
            if item is not None
        ),
        volume_mode=_text(
            spec.get("volumeMode")
        ),
        storage_class_name=_text(
            spec.get(
                "storageClassName"
            )
        ),
        volume_name=_text(
            spec.get("volumeName")
        ),
        selector=_selector(
            spec.get("selector")
        ),
        data_source=_object_reference(
            spec.get("dataSource"),
            default_namespace=(
                metadata.namespace
            ),
        ),
        data_source_ref=(
            _object_reference(
                spec.get(
                    "dataSourceRef"
                ),
                default_namespace=(
                    metadata.namespace
                ),
            )
        ),
        allocated_resources=(
            _string_mapping(
                status.get(
                    "allocatedResources"
                )
            )
        ),
        allocated_resource_statuses=(
            _string_mapping(
                status.get(
                    "allocatedResourceStatuses"
                )
            )
        ),
        conditions=tuple(
            conditions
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
# StorageClass parsing
# ---------------------------------------------------------------------------

def storage_class_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesStorageClass | None:
    """Convert one StorageClass."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    provisioner = _text(
        value.get("provisioner")
    )

    if provisioner is None:
        return None

    parameters, redacted = (
        _safe_parameters(
            value.get("parameters")
        )
    )

    default_value = (
        metadata.annotations.get(
            "storageclass.kubernetes.io/is-default-class",
            "",
        )
        or metadata.annotations.get(
            "storageclass.beta.kubernetes.io/is-default-class",
            "",
        )
    ).lower()

    return KubernetesStorageClass(
        name=metadata.name,
        uid=metadata.uid,
        provisioner=provisioner,
        reclaim_policy=_text(
            value.get(
                "reclaimPolicy"
            )
        ),
        volume_binding_mode=_text(
            value.get(
                "volumeBindingMode"
            )
        ),
        allow_volume_expansion=(
            _boolean(
                value.get(
                    "allowVolumeExpansion"
                )
            )
        ),
        mount_options=tuple(
            str(item)
            for item
            in _sequence(
                value.get(
                    "mountOptions"
                )
            )
            if item is not None
        ),
        parameters=parameters,
        redacted_parameter_keys=(
            redacted
        ),
        allowed_topologies=(
            _topology_terms(
                value.get(
                    "allowedTopologies"
                )
            )
        ),
        default=(
            default_value
            == "true"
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
# CSI parsing
# ---------------------------------------------------------------------------

def volume_attachment_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesVolumeAttachment | None:
    """Convert one VolumeAttachment."""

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

    source = _mapping(
        spec.get("source")
    )

    pv_name = _text(
        source.get(
            "persistentVolumeName"
        )
    )

    attacher = _text(
        spec.get("attacher")
    )

    node_name = _text(
        spec.get("nodeName")
    )

    if (
        pv_name is None
        or attacher is None
        or node_name is None
    ):
        return None

    attached = bool(
        status.get(
            "attached",
            False,
        )
    )

    attach_error = _mapping(
        status.get(
            "attachError"
        )
    )

    detach_error = _mapping(
        status.get(
            "detachError"
        )
    )

    metadata_value = status.get(
        "attachmentMetadata"
    )

    metadata_keys = (
        tuple(
            sorted(
                str(key)
                for key in metadata_value
            )
        )
        if isinstance(
            metadata_value,
            Mapping,
        )
        else ()
    )

    return KubernetesVolumeAttachment(
        name=metadata.name,
        uid=metadata.uid,
        state=(
            KubernetesState.DELETING
            if metadata.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
            if attached
            else KubernetesState.UNAVAILABLE
        ),
        attacher=attacher,
        node_name=node_name,
        persistent_volume_name=(
            pv_name
        ),
        attached=attached,
        attachment_metadata_keys=(
            metadata_keys
        ),
        attach_error=_text(
            attach_error.get(
                "message"
            )
        ),
        detach_error=_text(
            detach_error.get(
                "message"
            )
        ),
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


def csi_driver_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesCSIDriver | None:
    """Convert one CSIDriver."""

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

    audiences: list[str] = []

    for request in _sequence(
        spec.get("tokenRequests")
    ):
        if not isinstance(
            request,
            Mapping,
        ):
            continue

        audience = _text(
            request.get("audience")
        )

        if audience:
            audiences.append(
                audience
            )

    return KubernetesCSIDriver(
        name=metadata.name,
        uid=metadata.uid,
        attach_required=_boolean(
            spec.get(
                "attachRequired"
            )
        ),
        pod_info_on_mount=_boolean(
            spec.get(
                "podInfoOnMount"
            )
        ),
        storage_capacity=_boolean(
            spec.get(
                "storageCapacity"
            )
        ),
        requires_republish=_boolean(
            spec.get(
                "requiresRepublish"
            )
        ),
        se_linux_mount=_boolean(
            spec.get(
                "seLinuxMount"
            )
        ),
        fs_group_policy=_text(
            spec.get(
                "fsGroupPolicy"
            )
        ),
        volume_lifecycle_modes=tuple(
            str(item)
            for item
            in _sequence(
                spec.get(
                    "volumeLifecycleModes"
                )
            )
            if item is not None
        ),
        token_request_audiences=tuple(
            sorted(
                set(audiences)
            )
        ),
        observed_at=observed_at,
    )


def csi_node_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesCSINode | None:
    """Convert one CSINode."""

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

    drivers: list[
        KubernetesCSINodeDriver
    ] = []

    for item in _sequence(
        spec.get("drivers")
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _text(
            item.get("name")
        )

        node_id = _text(
            item.get("nodeID")
        )

        if (
            name is None
            or node_id is None
        ):
            continue

        allocatable = _mapping(
            item.get("allocatable")
        )

        drivers.append(
            KubernetesCSINodeDriver(
                name=name,
                node_id=node_id,
                allocatable_count=(
                    _integer(
                        allocatable.get(
                            "count"
                        )
                    )
                ),
                topology_keys=tuple(
                    str(key)
                    for key
                    in _sequence(
                        item.get(
                            "topologyKeys"
                        )
                    )
                    if key is not None
                ),
            )
        )

    return KubernetesCSINode(
        name=metadata.name,
        uid=metadata.uid,
        drivers=tuple(drivers),
        observed_at=observed_at,
    )


def csi_storage_capacity_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesCSIStorageCapacity | None:
    """Convert one CSIStorageCapacity."""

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

    storage_class_name = _text(
        value.get(
            "storageClassName"
        )
    )

    if storage_class_name is None:
        return None

    return KubernetesCSIStorageCapacity(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        storage_class_name=(
            storage_class_name
        ),
        capacity=_text(
            value.get("capacity")
        ),
        maximum_volume_size=_text(
            value.get(
                "maximumVolumeSize"
            )
        ),
        node_topology=dict(
            _selector(
                value.get(
                    "nodeTopology"
                )
            )
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# IDs
# ---------------------------------------------------------------------------

def persistent_volume_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="PersistentVolume",
        name=name,
        uid=uid,
    )


def persistent_volume_claim_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind=(
            "PersistentVolumeClaim"
        ),
        namespace=namespace,
        name=name,
        uid=uid,
    )


def storage_class_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "storage.k8s.io/v1"
        ),
        kind="StorageClass",
        name=name,
        uid=uid,
    )


def volume_attachment_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "storage.k8s.io/v1"
        ),
        kind="VolumeAttachment",
        name=name,
        uid=uid,
    )


def csi_driver_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "storage.k8s.io/v1"
        ),
        kind="CSIDriver",
        name=name,
        uid=uid,
    )


def csi_node_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "storage.k8s.io/v1"
        ),
        kind="CSINode",
        name=name,
        uid=uid,
    )


def csi_storage_capacity_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "storage.k8s.io/v1"
        ),
        kind="CSIStorageCapacity",
        namespace=namespace,
        name=name,
        uid=uid,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def persistent_volume_resource(
    cluster: KubernetesClusterIdentity,
    volume: KubernetesPersistentVolume,
) -> KubernetesResource:
    """Build normalized PV resource."""

    return KubernetesResource(
        resource_id=(
            persistent_volume_resource_id(
                cluster.cluster_id,
                volume.name,
                uid=volume.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.PERSISTENT_VOLUME
        ),
        name=volume.name,
        uid=volume.uid,
        api_version="v1",
        kubernetes_kind=(
            "PersistentVolume"
        ),
        state=volume.state,
        creation_timestamp=(
            volume.creation_timestamp
        ),
        deletion_timestamp=(
            volume.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        parent_resource_id=(
            cluster_resource_id(
                cluster.cluster_id
            )
        ),
        labels=volume.labels,
        annotations=volume.annotations,
        attributes={
            "phase": volume.phase,
            "capacity": dict(
                volume.capacity
            ),
            "access_modes": (
                volume.access_modes
            ),
            "volume_mode": (
                volume.volume_mode
            ),
            "storage_class_name": (
                volume.storage_class_name
            ),
            "reclaim_policy": (
                volume.reclaim_policy
            ),
            "claim_name": (
                volume.claim_name
            ),
            "claim_namespace": (
                volume.claim_namespace
            ),
            "claim_uid": (
                volume.claim_uid
            ),
            "mount_options": (
                volume.mount_options
            ),
            "node_affinity": dict(
                volume.node_affinity
            ),
            "source_type": (
                volume.source_type
            ),
            "csi_driver": (
                volume.csi_driver
            ),
            "csi_volume_handle": (
                volume.csi_volume_handle
            ),
            "csi_fs_type": (
                volume.csi_fs_type
            ),
            "csi_read_only": (
                volume.csi_read_only
            ),
            "secret_references": tuple(
                {
                    "name": item.name,
                    "namespace": (
                        item.namespace
                    ),
                }
                for item
                in volume.secret_references
            ),
            "volume_attributes": dict(
                volume.volume_attributes
            ),
        },
        observed_at=(
            volume.observed_at
        ),
    )


def persistent_volume_claim_resource(
    cluster: KubernetesClusterIdentity,
    claim: KubernetesPersistentVolumeClaim,
) -> KubernetesResource:
    """Build normalized PVC resource."""

    return KubernetesResource(
        resource_id=(
            persistent_volume_claim_resource_id(
                cluster.cluster_id,
                claim.namespace,
                claim.name,
                uid=claim.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.PERSISTENT_VOLUME_CLAIM
        ),
        name=claim.name,
        namespace=claim.namespace,
        uid=claim.uid,
        api_version="v1",
        kubernetes_kind=(
            "PersistentVolumeClaim"
        ),
        state=claim.state,
        creation_timestamp=(
            claim.creation_timestamp
        ),
        deletion_timestamp=(
            claim.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                claim.namespace,
            )
        ),
        labels=claim.labels,
        annotations=claim.annotations,
        attributes={
            "phase": claim.phase,
            "requested_storage": (
                claim.requested_storage
            ),
            "capacity": dict(
                claim.capacity
            ),
            "access_modes": (
                claim.access_modes
            ),
            "volume_mode": (
                claim.volume_mode
            ),
            "storage_class_name": (
                claim.storage_class_name
            ),
            "volume_name": (
                claim.volume_name
            ),
            "selector": dict(
                claim.selector
            ),
            "data_source": (
                {
                    "api_version": (
                        claim.data_source.api_version
                    ),
                    "kind": (
                        claim.data_source.kind
                    ),
                    "name": (
                        claim.data_source.name
                    ),
                    "namespace": (
                        claim.data_source.namespace
                    ),
                    "uid": (
                        claim.data_source.uid
                    ),
                }
                if claim.data_source
                else None
            ),
            "allocated_resources": dict(
                claim.allocated_resources
            ),
            "allocated_resource_statuses": dict(
                claim.allocated_resource_statuses
            ),
            "conditions": tuple(
                dict(item)
                for item
                in claim.conditions
            ),
        },
        observed_at=claim.observed_at,
    )


def storage_class_resource(
    cluster: KubernetesClusterIdentity,
    storage_class: KubernetesStorageClass,
) -> KubernetesResource:
    """Build normalized StorageClass resource."""

    return KubernetesResource(
        resource_id=(
            storage_class_resource_id(
                cluster.cluster_id,
                storage_class.name,
                uid=storage_class.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.STORAGE_CLASS
        ),
        name=storage_class.name,
        uid=storage_class.uid,
        api_version=(
            "storage.k8s.io/v1"
        ),
        kubernetes_kind=(
            "StorageClass"
        ),
        state=(
            KubernetesState.DELETING
            if storage_class.deletion_timestamp
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            storage_class.creation_timestamp
        ),
        deletion_timestamp=(
            storage_class.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        parent_resource_id=(
            cluster_resource_id(
                cluster.cluster_id
            )
        ),
        labels=storage_class.labels,
        annotations=(
            storage_class.annotations
        ),
        attributes={
            "provisioner": (
                storage_class.provisioner
            ),
            "reclaim_policy": (
                storage_class.reclaim_policy
            ),
            "volume_binding_mode": (
                storage_class.volume_binding_mode
            ),
            "allow_volume_expansion": (
                storage_class.allow_volume_expansion
            ),
            "mount_options": (
                storage_class.mount_options
            ),
            "parameters": dict(
                storage_class.parameters
            ),
            "redacted_parameter_keys": (
                storage_class.redacted_parameter_keys
            ),
            "allowed_topologies": tuple(
                {
                    "match_label_expressions": tuple(
                        dict(expression)
                        for expression
                        in term.match_label_expressions
                    ),
                }
                for term
                in storage_class.allowed_topologies
            ),
            "default": (
                storage_class.default
            ),
        },
        observed_at=(
            storage_class.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Topology
# ---------------------------------------------------------------------------

def storage_relationships(
    cluster: KubernetesClusterIdentity,
    *,
    volumes: Sequence[
        KubernetesPersistentVolume
    ],
    claims: Sequence[
        KubernetesPersistentVolumeClaim
    ],
    storage_classes: Sequence[
        KubernetesStorageClass
    ],
    attachments: Sequence[
        KubernetesVolumeAttachment
    ],
    csi_nodes: Sequence[
        KubernetesCSINode
    ],
    capacities: Sequence[
        KubernetesCSIStorageCapacity
    ],
    pods: Sequence[Any] = (),
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build Kubernetes storage topology."""

    output: list[
        KubernetesRelationship
    ] = []

    volume_ids = {
        volume.name:
            persistent_volume_resource_id(
                cluster.cluster_id,
                volume.name,
                uid=volume.uid,
            )
        for volume in volumes
    }

    class_ids = {
        item.name:
            storage_class_resource_id(
                cluster.cluster_id,
                item.name,
                uid=item.uid,
            )
        for item in storage_classes
    }

    claim_ids = {
        (
            claim.namespace,
            claim.name,
        ):
            persistent_volume_claim_resource_id(
                cluster.cluster_id,
                claim.namespace,
                claim.name,
                uid=claim.uid,
            )
        for claim in claims
    }

    for claim in claims:
        claim_id = claim_ids[
            (
                claim.namespace,
                claim.name,
            )
        ]

        if claim.volume_name:
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        claim_id
                    ),
                    target_resource_id=(
                        volume_ids.get(
                            claim.volume_name
                        )
                        or persistent_volume_resource_id(
                            cluster.cluster_id,
                            claim.volume_name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.BINDS
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        claim.observed_at
                    ),
                )
            )

        if claim.storage_class_name:
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        claim_id
                    ),
                    target_resource_id=(
                        class_ids.get(
                            claim.storage_class_name
                        )
                        or storage_class_resource_id(
                            cluster.cluster_id,
                            claim.storage_class_name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.USES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        claim.observed_at
                    ),
                    attributes={
                        "usage_type": (
                            "storage_class"
                        ),
                    },
                )
            )

    for volume in volumes:
        volume_id = volume_ids[
            volume.name
        ]

        if volume.storage_class_name:
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        volume_id
                    ),
                    target_resource_id=(
                        class_ids.get(
                            volume.storage_class_name
                        )
                        or storage_class_resource_id(
                            cluster.cluster_id,
                            volume.storage_class_name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.USES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        volume.observed_at
                    ),
                    attributes={
                        "usage_type": (
                            "storage_class"
                        ),
                    },
                )
            )

        if volume.csi_driver:
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        volume_id
                    ),
                    target_resource_id=(
                        csi_driver_resource_id(
                            cluster.cluster_id,
                            volume.csi_driver,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.BACKED_BY
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        volume.observed_at
                    ),
                    attributes={
                        "storage_relationship": (
                            "csi_driver"
                        ),
                    },
                )
            )

    for attachment in attachments:
        attachment_id = (
            volume_attachment_resource_id(
                cluster.cluster_id,
                attachment.name,
                uid=attachment.uid,
            )
        )

        output.extend(
            (
                KubernetesRelationship(
                    source_resource_id=(
                        attachment_id
                    ),
                    target_resource_id=(
                        volume_ids.get(
                            attachment.persistent_volume_name
                        )
                        or persistent_volume_resource_id(
                            cluster.cluster_id,
                            attachment.persistent_volume_name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.REFERENCES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        attachment.observed_at
                    ),
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        attachment_id
                    ),
                    target_resource_id=(
                        node_resource_id(
                            cluster.cluster_id,
                            attachment.node_name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.MOUNTED_BY
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        attachment.observed_at
                    ),
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        attachment_id
                    ),
                    target_resource_id=(
                        csi_driver_resource_id(
                            cluster.cluster_id,
                            attachment.attacher,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.USES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        attachment.observed_at
                    ),
                ),
            )
        )

    for csi_node in csi_nodes:
        csi_node_id = (
            csi_node_resource_id(
                cluster.cluster_id,
                csi_node.name,
                uid=csi_node.uid,
            )
        )

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    csi_node_id
                ),
                target_resource_id=(
                    node_resource_id(
                        cluster.cluster_id,
                        csi_node.name,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.REPRESENTS
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    csi_node.observed_at
                ),
            )
        )

        for driver in csi_node.drivers:
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        csi_node_id
                    ),
                    target_resource_id=(
                        csi_driver_resource_id(
                            cluster.cluster_id,
                            driver.name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.USES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        csi_node.observed_at
                    ),
                    attributes={
                        "usage_type": (
                            "node_driver_registration"
                        ),
                        "node_id": (
                            driver.node_id
                        ),
                    },
                )
            )

    for capacity in capacities:
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    csi_storage_capacity_resource_id(
                        cluster.cluster_id,
                        capacity.namespace,
                        capacity.name,
                        uid=capacity.uid,
                    )
                ),
                target_resource_id=(
                    class_ids.get(
                        capacity.storage_class_name
                    )
                    or storage_class_resource_id(
                        cluster.cluster_id,
                        capacity.storage_class_name,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.RELATED_TO
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    capacity.observed_at
                ),
                attributes={
                    "relationship_role": (
                        "storage_capacity"
                    ),
                },
            )
        )

    # Pod volume references originate from pods.py.
    for pod in pods:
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
            continue

        pod_id = pod_resource_id(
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

        for volume in getattr(
            pod,
            "volumes",
            (),
        ):
            claim_name = _text(
                getattr(
                    volume,
                    "claim_name",
                    None,
                )
            )

            if claim_name is None:
                continue

            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        pod_id
                    ),
                    target_resource_id=(
                        claim_ids.get(
                            (
                                namespace,
                                claim_name,
                            )
                        )
                        or persistent_volume_claim_resource_id(
                            cluster.cluster_id,
                            namespace,
                            claim_name,
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.USES_PVC
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        getattr(
                            pod,
                            "observed_at",
                            utc_now(),
                        )
                    ),
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def storage_metrics(
    cluster: KubernetesClusterIdentity,
    *,
    volumes: Sequence[
        KubernetesPersistentVolume
    ],
    claims: Sequence[
        KubernetesPersistentVolumeClaim
    ],
    attachments: Sequence[
        KubernetesVolumeAttachment
    ],
    capacities: Sequence[
        KubernetesCSIStorageCapacity
    ],
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build PV, PVC, attachment, and CSI capacity metrics."""

    output: list[
        KubernetesMetric
    ] = []

    for volume in volumes:
        capacity = byte_quantity(
            volume.capacity.get(
                "storage"
            )
        )

        if capacity is None:
            continue

        output.append(
            KubernetesMetric(
                resource_id=(
                    persistent_volume_resource_id(
                        cluster.cluster_id,
                        volume.name,
                        uid=volume.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.persistentvolume.capacity"
                ),
                value=float(capacity),
                unit="By",
                timestamp=(
                    volume.observed_at
                ),
                dimensions={
                    "kubernetes.persistentvolume.name": (
                        volume.name
                    ),
                    "kubernetes.storageclass.name": (
                        volume.storage_class_name
                        or ""
                    ),
                },
            )
        )

    for claim in claims:
        requested = byte_quantity(
            claim.requested_storage
        )

        capacity = byte_quantity(
            claim.capacity.get(
                "storage"
            )
        )

        resource_id = (
            persistent_volume_claim_resource_id(
                cluster.cluster_id,
                claim.namespace,
                claim.name,
                uid=claim.uid,
            )
        )

        dimensions = {
            "kubernetes.namespace.name": (
                claim.namespace
            ),
            "kubernetes.persistentvolumeclaim.name": (
                claim.name
            ),
        }

        if requested is not None:
            output.append(
                KubernetesMetric(
                    resource_id=resource_id,
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.persistentvolumeclaim.requested"
                    ),
                    value=float(
                        requested
                    ),
                    unit="By",
                    timestamp=(
                        claim.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                )
            )

        if capacity is not None:
            output.append(
                KubernetesMetric(
                    resource_id=resource_id,
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.persistentvolumeclaim.capacity"
                    ),
                    value=float(
                        capacity
                    ),
                    unit="By",
                    timestamp=(
                        claim.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                )
            )

    for attachment in attachments:
        output.append(
            KubernetesMetric(
                resource_id=(
                    volume_attachment_resource_id(
                        cluster.cluster_id,
                        attachment.name,
                        uid=attachment.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.volumeattachment.attached"
                ),
                value=(
                    1.0
                    if attachment.attached
                    else 0.0
                ),
                unit="1",
                timestamp=(
                    attachment.observed_at
                ),
                dimensions={
                    "kubernetes.node.name": (
                        attachment.node_name
                    ),
                    "kubernetes.persistentvolume.name": (
                        attachment.persistent_volume_name
                    ),
                },
            )
        )

    for capacity in capacities:
        value = byte_quantity(
            capacity.capacity
        )

        if value is None:
            continue

        output.append(
            KubernetesMetric(
                resource_id=(
                    csi_storage_capacity_resource_id(
                        cluster.cluster_id,
                        capacity.namespace,
                        capacity.name,
                        uid=capacity.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.csi.storage_capacity"
                ),
                value=float(value),
                unit="By",
                timestamp=(
                    capacity.observed_at
                ),
                dimensions={
                    "kubernetes.namespace.name": (
                        capacity.namespace
                    ),
                    "kubernetes.storageclass.name": (
                        capacity.storage_class_name
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class _StorageAPI:
    group: str
    resource: str


_STORAGE_APIS = (
    _StorageAPI(
        group="",
        resource=(
            "persistentvolumes"
        ),
    ),
    _StorageAPI(
        group="",
        resource=(
            "persistentvolumeclaims"
        ),
    ),
    _StorageAPI(
        group="storage.k8s.io",
        resource="storageclasses",
    ),
    _StorageAPI(
        group="storage.k8s.io",
        resource="volumeattachments",
    ),
    _StorageAPI(
        group="storage.k8s.io",
        resource="csidrivers",
    ),
    _StorageAPI(
        group="storage.k8s.io",
        resource="csinodes",
    ),
    _StorageAPI(
        group="storage.k8s.io",
        resource=(
            "csistoragecapacities"
        ),
    ),
)


def _collect_lists(
    *,
    client: KubernetesAPIClient,
    discovery: KubernetesDiscoveryResult,
) -> tuple[
    Mapping[
        str,
        KubernetesListResult,
    ],
    tuple[
        KubernetesCollectorIssue,
        ...
    ],
]:
    """List available storage APIs."""

    results: dict[
        str,
        KubernetesListResult
    ] = {}

    issues: list[
        KubernetesCollectorIssue
    ] = []

    for api in _STORAGE_APIS:
        key = (
            api.group
            + "/"
            + api.resource
        )

        gvr = discovery.preferred(
            group=api.group,
            resource=api.resource,
        )

        if gvr is None:
            issues.append(
                KubernetesCollectorIssue(
                    domain=(
                        KubernetesDomain.STORAGE
                    ),
                    code=(
                        api.resource
                        + "_api_not_discovered"
                    ),
                    message=(
                        f"The Kubernetes "
                        f"{api.resource} API was "
                        "not present in discovery."
                    ),
                    severity=(
                        KubernetesIssueSeverity.INFO
                    ),
                    observed_at=utc_now(),
                    api_group=api.group,
                    api_resource=(
                        api.resource
                    ),
                )
            )
            continue

        results[key] = (
            client.list_resources(
                gvr,
                domain=(
                    KubernetesDomain.STORAGE
                ),
            )
        )

    return (
        MappingProxyType(results),
        tuple(issues),
    )


def collect_storage_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    pods: Sequence[Any] = (),
) -> KubernetesStorageCollection:
    """Collect Kubernetes storage inventory and topology."""

    observed_at = utc_now()

    listings, missing_issues = (
        _collect_lists(
            client=client,
            discovery=discovery,
        )
    )

    def items(
        group: str,
        resource: str,
    ) -> tuple[
        Mapping[str, Any],
        ...
    ]:
        result = listings.get(
            group
            + "/"
            + resource
        )

        return (
            result.items
            if result is not None
            else ()
        )

    volumes = tuple(
        selected
        for item in items(
            "",
            "persistentvolumes",
        )
        if (
            selected
            := persistent_volume_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    claims = tuple(
        selected
        for item in items(
            "",
            "persistentvolumeclaims",
        )
        if (
            selected
            := persistent_volume_claim_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    storage_classes = tuple(
        selected
        for item in items(
            "storage.k8s.io",
            "storageclasses",
        )
        if (
            selected
            := storage_class_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    attachments = tuple(
        selected
        for item in items(
            "storage.k8s.io",
            "volumeattachments",
        )
        if (
            selected
            := volume_attachment_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    csi_drivers = tuple(
        selected
        for item in items(
            "storage.k8s.io",
            "csidrivers",
        )
        if (
            selected
            := csi_driver_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    csi_nodes = tuple(
        selected
        for item in items(
            "storage.k8s.io",
            "csinodes",
        )
        if (
            selected
            := csi_node_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    capacities = tuple(
        selected
        for item in items(
            "storage.k8s.io",
            "csistoragecapacities",
        )
        if (
            selected
            := csi_storage_capacity_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    resources: list[
        KubernetesResource
    ] = []

    resources.extend(
        persistent_volume_resource(
            cluster,
            item,
        )
        for item in volumes
    )

    resources.extend(
        persistent_volume_claim_resource(
            cluster,
            item,
        )
        for item in claims
    )

    resources.extend(
        storage_class_resource(
            cluster,
            item,
        )
        for item in storage_classes
    )

    # Compact generic resources for the remaining CSI objects.
    for attachment in attachments:
        resources.append(
            KubernetesResource(
                resource_id=(
                    volume_attachment_resource_id(
                        cluster.cluster_id,
                        attachment.name,
                        uid=attachment.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                kind=(
                    KubernetesResourceKind.VOLUME_ATTACHMENT
                ),
                name=attachment.name,
                uid=attachment.uid,
                api_version=(
                    "storage.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "VolumeAttachment"
                ),
                state=attachment.state,
                scope=(
                    KubernetesResourceScope.CLUSTER
                ),
                parent_resource_id=(
                    cluster_resource_id(
                        cluster.cluster_id
                    )
                ),
                attributes={
                    "attacher": (
                        attachment.attacher
                    ),
                    "node_name": (
                        attachment.node_name
                    ),
                    "persistent_volume_name": (
                        attachment.persistent_volume_name
                    ),
                    "attached": (
                        attachment.attached
                    ),
                    "attachment_metadata_keys": (
                        attachment.attachment_metadata_keys
                    ),
                    "attach_error": (
                        attachment.attach_error
                    ),
                    "detach_error": (
                        attachment.detach_error
                    ),
                },
                observed_at=(
                    attachment.observed_at
                ),
            )
        )

    for driver in csi_drivers:
        resources.append(
            KubernetesResource(
                resource_id=(
                    csi_driver_resource_id(
                        cluster.cluster_id,
                        driver.name,
                        uid=driver.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                kind=(
                    KubernetesResourceKind.CSI_DRIVER
                ),
                name=driver.name,
                uid=driver.uid,
                api_version=(
                    "storage.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "CSIDriver"
                ),
                state=(
                    KubernetesState.ACTIVE
                ),
                scope=(
                    KubernetesResourceScope.CLUSTER
                ),
                parent_resource_id=(
                    cluster_resource_id(
                        cluster.cluster_id
                    )
                ),
                attributes={
                    "attach_required": (
                        driver.attach_required
                    ),
                    "pod_info_on_mount": (
                        driver.pod_info_on_mount
                    ),
                    "storage_capacity": (
                        driver.storage_capacity
                    ),
                    "requires_republish": (
                        driver.requires_republish
                    ),
                    "se_linux_mount": (
                        driver.se_linux_mount
                    ),
                    "fs_group_policy": (
                        driver.fs_group_policy
                    ),
                    "volume_lifecycle_modes": (
                        driver.volume_lifecycle_modes
                    ),
                    "token_request_audiences": (
                        driver.token_request_audiences
                    ),
                },
                observed_at=(
                    driver.observed_at
                ),
            )
        )

    for csi_node in csi_nodes:
        resources.append(
            KubernetesResource(
                resource_id=(
                    csi_node_resource_id(
                        cluster.cluster_id,
                        csi_node.name,
                        uid=csi_node.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                kind=(
                    KubernetesResourceKind.CSI_NODE
                ),
                name=csi_node.name,
                uid=csi_node.uid,
                api_version=(
                    "storage.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "CSINode"
                ),
                state=(
                    KubernetesState.ACTIVE
                ),
                scope=(
                    KubernetesResourceScope.CLUSTER
                ),
                parent_resource_id=(
                    cluster_resource_id(
                        cluster.cluster_id
                    )
                ),
                attributes={
                    "drivers": tuple(
                        {
                            "name": (
                                driver.name
                            ),
                            "node_id": (
                                driver.node_id
                            ),
                            "allocatable_count": (
                                driver.allocatable_count
                            ),
                            "topology_keys": (
                                driver.topology_keys
                            ),
                        }
                        for driver
                        in csi_node.drivers
                    ),
                },
                observed_at=(
                    csi_node.observed_at
                ),
            )
        )

    for capacity in capacities:
        resources.append(
            KubernetesResource(
                resource_id=(
                    csi_storage_capacity_resource_id(
                        cluster.cluster_id,
                        capacity.namespace,
                        capacity.name,
                        uid=capacity.uid,
                    )
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                kind=(
                    KubernetesResourceKind.CSI_STORAGE_CAPACITY
                ),
                name=capacity.name,
                namespace=(
                    capacity.namespace
                ),
                uid=capacity.uid,
                api_version=(
                    "storage.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "CSIStorageCapacity"
                ),
                state=(
                    KubernetesState.ACTIVE
                ),
                scope=(
                    KubernetesResourceScope.NAMESPACED
                ),
                parent_resource_id=(
                    namespace_resource_id(
                        cluster.cluster_id,
                        capacity.namespace,
                    )
                ),
                attributes={
                    "storage_class_name": (
                        capacity.storage_class_name
                    ),
                    "capacity": (
                        capacity.capacity
                    ),
                    "maximum_volume_size": (
                        capacity.maximum_volume_size
                    ),
                    "node_topology": dict(
                        capacity.node_topology
                    ),
                },
                observed_at=(
                    capacity.observed_at
                ),
            )
        )

    relationships = storage_relationships(
        cluster,
        volumes=volumes,
        claims=claims,
        storage_classes=(
            storage_classes
        ),
        attachments=attachments,
        csi_nodes=csi_nodes,
        capacities=capacities,
        pods=pods,
    )

    metrics = list(
        storage_metrics(
            cluster,
            volumes=volumes,
            claims=claims,
            attachments=attachments,
            capacities=capacities,
        )
    )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        missing_issues
    )

    observations: list[
        KubernetesAPIObservation
    ] = []

    collection_complete = (
        len(listings)
        == len(_STORAGE_APIS)
    )

    for result in listings.values():
        issues.extend(
            result.issues
        )

        observations.extend(
            result.observations
        )

        collection_complete = (
            collection_complete
            and result.complete
        )

    unbound_claims = tuple(
        claim
        for claim in claims
        if claim.state
        in {
            KubernetesState.PENDING,
            KubernetesState.UNBOUND,
            KubernetesState.LOST,
        }
    )

    failed_volumes = tuple(
        volume
        for volume in volumes
        if volume.state
        in {
            KubernetesState.FAILED,
            KubernetesState.LOST,
        }
    )

    failed_attachments = tuple(
        attachment
        for attachment
        in attachments
        if not attachment.attached
        and (
            attachment.attach_error
            or attachment.detach_error
        )
    )

    multiple_defaults = tuple(
        item.name
        for item in storage_classes
        if item.default
    )

    if unbound_claims:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.STORAGE
                ),
                code=(
                    "persistent_volume_claims_unbound"
                ),
                message=(
                    f"{len(unbound_claims)} PVC(s) "
                    "are pending, unbound, or lost."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "claims": tuple(
                        {
                            "namespace": (
                                item.namespace
                            ),
                            "name": item.name,
                            "phase": (
                                item.phase
                            ),
                        }
                        for item
                        in unbound_claims[
                            :1000
                        ]
                    ),
                },
            )
        )

    if failed_volumes:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.STORAGE
                ),
                code=(
                    "persistent_volumes_failed"
                ),
                message=(
                    f"{len(failed_volumes)} PV(s) "
                    "are failed or lost."
                ),
                severity=(
                    KubernetesIssueSeverity.ERROR
                ),
                observed_at=observed_at,
                attributes={
                    "volumes": tuple(
                        item.name
                        for item
                        in failed_volumes[
                            :1000
                        ]
                    ),
                },
            )
        )

    if failed_attachments:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.STORAGE
                ),
                code=(
                    "volume_attachments_failed"
                ),
                message=(
                    f"{len(failed_attachments)} "
                    "VolumeAttachment object(s) "
                    "report attachment errors."
                ),
                severity=(
                    KubernetesIssueSeverity.ERROR
                ),
                observed_at=observed_at,
                attributes={
                    "attachments": tuple(
                        item.name
                        for item
                        in failed_attachments[
                            :1000
                        ]
                    ),
                },
            )
        )

    if len(multiple_defaults) > 1:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.STORAGE
                ),
                code=(
                    "multiple_default_storage_classes"
                ),
                message=(
                    "More than one StorageClass is "
                    "marked as default."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "storage_classes": (
                        multiple_defaults
                    ),
                },
            )
        )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    summary = (
        (
            "persistent_volumes",
            len(volumes),
            "{persistentvolume}",
        ),
        (
            "persistent_volume_claims",
            len(claims),
            "{persistentvolumeclaim}",
        ),
        (
            "storage_classes",
            len(storage_classes),
            "{storageclass}",
        ),
        (
            "volume_attachments",
            len(attachments),
            "{volumeattachment}",
        ),
        (
            "csi_drivers",
            len(csi_drivers),
            "{csidriver}",
        ),
        (
            "csi_nodes",
            len(csi_nodes),
            "{csinode}",
        ),
    )

    for suffix, value, unit in summary:
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.storage."
                    + suffix
                ),
                value=float(value),
                unit=unit,
                timestamp=observed_at,
            )
        )

    phase_counts = Counter(
        volume.phase
        or "unknown"
        for volume in volumes
    )

    claim_phase_counts = Counter(
        claim.phase
        or "unknown"
        for claim in claims
    )

    provisioner_counts = Counter(
        item.provisioner
        for item
        in storage_classes
    )

    return KubernetesStorageCollection(
        cluster=cluster,
        persistent_volumes=volumes,
        persistent_volume_claims=(
            claims
        ),
        storage_classes=(
            storage_classes
        ),
        volume_attachments=(
            attachments
        ),
        csi_drivers=csi_drivers,
        csi_nodes=csi_nodes,
        csi_storage_capacities=(
            capacities
        ),
        resources=tuple(resources),
        relationships=relationships,
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "persistent_volume_count": (
                len(volumes)
            ),
            "persistent_volume_claim_count": (
                len(claims)
            ),
            "storage_class_count": (
                len(storage_classes)
            ),
            "volume_attachment_count": (
                len(attachments)
            ),
            "csi_driver_count": (
                len(csi_drivers)
            ),
            "csi_node_count": (
                len(csi_nodes)
            ),
            "csi_storage_capacity_count": (
                len(capacities)
            ),
            "unbound_claim_count": (
                len(unbound_claims)
            ),
            "failed_volume_count": (
                len(failed_volumes)
            ),
            "failed_attachment_count": (
                len(failed_attachments)
            ),
            "default_storage_classes": (
                multiple_defaults
            ),
            "volume_phase_counts": dict(
                sorted(
                    phase_counts.items()
                )
            ),
            "claim_phase_counts": dict(
                sorted(
                    claim_phase_counts.items()
                )
            ),
            "provisioner_counts": dict(
                sorted(
                    provisioner_counts.items()
                )
            ),
            "collection_complete": (
                collection_complete
            ),
            "resource_versions": {
                key: (
                    result.metadata.resource_version
                )
                for key, result
                in listings.items()
            },
        },
    )


def collect_storage_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
    pods: Sequence[Any] = (),
) -> KubernetesCollectionResult:
    """Collect storage through the common result contract."""

    collected = collect_storage_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
        pods=pods,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.STORAGE,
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


__all__ = [
    "KubernetesCSIDriver",
    "KubernetesCSINode",
    "KubernetesCSINodeDriver",
    "KubernetesCSIStorageCapacity",
    "KubernetesPersistentVolume",
    "KubernetesPersistentVolumeClaim",
    "KubernetesSecretReference",
    "KubernetesStorageClass",
    "KubernetesStorageCollection",
    "KubernetesTopologySelectorTerm",
    "KubernetesVolumeAttachment",
    "collect_storage_domain",
    "collect_storage_result",
    "csi_driver_from_object",
    "csi_driver_resource_id",
    "csi_node_from_object",
    "csi_node_resource_id",
    "csi_storage_capacity_from_object",
    "csi_storage_capacity_resource_id",
    "persistent_volume_claim_from_object",
    "persistent_volume_claim_resource",
    "persistent_volume_claim_resource_id",
    "persistent_volume_from_object",
    "persistent_volume_resource",
    "persistent_volume_resource_id",
    "storage_class_from_object",
    "storage_class_resource",
    "storage_class_resource_id",
    "storage_metrics",
    "storage_relationships",
    "volume_attachment_from_object",
    "volume_attachment_resource_id",
]
