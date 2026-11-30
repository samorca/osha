"""
Shared Kubernetes collector schema.

This module defines the stable contracts used by every Kubernetes collector:

- cluster and domain identifiers
- Kubernetes resource kinds
- normalized operational states
- relationship types
- resources
- relationships
- metrics
- events and logs
- security observations
- collector issues
- pagination and API provenance
- domain and aggregate results

Design goals:

- remain independent of the Kubernetes Python client
- support built-in and custom resources
- preserve Kubernetes identity through cluster, API group, kind, namespace,
  name, and UID
- preserve source API version and resource version
- support partial collection when RBAC denies individual API resources
- avoid retaining Secret values or other credential-bearing fields
- provide immutable result objects
- use JSON-compatible values in attributes and labels
- remain compatible with Kubernetes discovery and dynamic clients

Security boundary:

Kubernetes Secret resources may be represented as inventory resources, but
collectors must never place the following into this schema:

- Secret.data values
- Secret.stringData values
- decoded Secret values
- service-account bearer tokens
- image-pull credentials
- kubeconfig credential values
- client private keys
- certificate private keys
- exec-plugin credential output
- projected service-account token content

Safe Secret metadata can include:

- name
- namespace
- UID
- type
- immutable state
- creation timestamp
- labels after filtering
- annotations after filtering
- owner references
- data-key names
"""

from __future__ import annotations

import math
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any


# ---------------------------------------------------------------------------
# Time
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return a timezone-aware UTC timestamp."""

    return datetime.now(
        timezone.utc
    )


def ensure_utc(
    value: datetime,
) -> datetime:
    """Normalize a datetime to timezone-aware UTC."""

    if value.tzinfo is None:
        return value.replace(
            tzinfo=timezone.utc
        )

    return value.astimezone(
        timezone.utc
    )


def parse_kubernetes_timestamp(
    value: Any,
) -> datetime | None:
    """Parse a Kubernetes RFC 3339 timestamp."""

    if value is None:
        return None

    if isinstance(
        value,
        datetime,
    ):
        return ensure_utc(value)

    text = str(value).strip()

    if not text:
        return None

    normalized = text

    if normalized.endswith("Z"):
        normalized = (
            normalized[:-1]
            + "+00:00"
        )

    try:
        return ensure_utc(
            datetime.fromisoformat(
                normalized
            )
        )

    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class KubernetesDomain(StrEnum):
    """Kubernetes collection domains."""

    CLUSTER = "cluster"
    API = "api"
    NODE = "node"
    NAMESPACE = "namespace"
    WORKLOAD = "workload"
    POD = "pod"
    CONTAINER = "container"
    SERVICE = "service"
    NETWORK = "network"
    STORAGE = "storage"
    RBAC = "rbac"
    SECURITY = "security"
    EVENT = "event"
    METRIC = "metric"
    CONFIGURATION = "configuration"
    RELATIONSHIP = "relationship"
    CUSTOM_RESOURCE = "custom_resource"
    SYSTEM = "system"


class KubernetesResourceScope(StrEnum):
    """Kubernetes API resource scope."""

    CLUSTER = "cluster"
    NAMESPACED = "namespaced"
    UNKNOWN = "unknown"


class KubernetesResourceKind(StrEnum):
    """Normalized Kubernetes resource kinds."""

    CLUSTER = "cluster"
    API_GROUP = "api_group"
    API_RESOURCE = "api_resource"

    NODE = "node"
    NAMESPACE = "namespace"

    POD = "pod"
    CONTAINER = "container"
    INIT_CONTAINER = "init_container"
    EPHEMERAL_CONTAINER = "ephemeral_container"

    DEPLOYMENT = "deployment"
    STATEFULSET = "statefulset"
    DAEMONSET = "daemonset"
    REPLICASET = "replicaset"
    REPLICATION_CONTROLLER = "replication_controller"
    JOB = "job"
    CRONJOB = "cronjob"

    SERVICE = "service"
    ENDPOINT_SLICE = "endpoint_slice"
    ENDPOINTS = "endpoints"
    INGRESS = "ingress"
    INGRESS_CLASS = "ingress_class"
    NETWORK_POLICY = "network_policy"
    SERVICE_CIDR = "service_cidr"
    IP_ADDRESS = "ip_address"

    PERSISTENT_VOLUME = "persistent_volume"
    PERSISTENT_VOLUME_CLAIM = "persistent_volume_claim"
    STORAGE_CLASS = "storage_class"
    VOLUME_ATTACHMENT = "volume_attachment"
    CSI_DRIVER = "csi_driver"
    CSI_NODE = "csi_node"
    CSI_STORAGE_CAPACITY = "csi_storage_capacity"

    SERVICE_ACCOUNT = "service_account"
    ROLE = "role"
    CLUSTER_ROLE = "cluster_role"
    ROLE_BINDING = "role_binding"
    CLUSTER_ROLE_BINDING = "cluster_role_binding"

    CONFIG_MAP = "config_map"
    SECRET = "secret"
    RESOURCE_QUOTA = "resource_quota"
    LIMIT_RANGE = "limit_range"
    HORIZONTAL_POD_AUTOSCALER = "horizontal_pod_autoscaler"
    POD_DISRUPTION_BUDGET = "pod_disruption_budget"
    PRIORITY_CLASS = "priority_class"
    RUNTIME_CLASS = "runtime_class"
    LEASE = "lease"

    MUTATING_WEBHOOK_CONFIGURATION = (
        "mutating_webhook_configuration"
    )
    VALIDATING_WEBHOOK_CONFIGURATION = (
        "validating_webhook_configuration"
    )
    VALIDATING_ADMISSION_POLICY = (
        "validating_admission_policy"
    )
    VALIDATING_ADMISSION_POLICY_BINDING = (
        "validating_admission_policy_binding"
    )

    POD_SECURITY_POLICY = "pod_security_policy"
    SECURITY_CONTROL = "security_control"

    EVENT = "event"
    METRIC = "metric"

    CUSTOM_RESOURCE_DEFINITION = (
        "custom_resource_definition"
    )
    CUSTOM_RESOURCE = "custom_resource"

    UNKNOWN = "unknown"


class KubernetesState(StrEnum):
    """Normalized Kubernetes operational states."""

    UNKNOWN = "unknown"

    PENDING = "pending"
    SCHEDULED = "scheduled"
    INITIALIZING = "initializing"
    STARTING = "starting"
    RUNNING = "running"
    READY = "ready"
    ACTIVE = "active"
    AVAILABLE = "available"
    HEALTHY = "healthy"

    PROGRESSING = "progressing"
    UPDATING = "updating"
    TERMINATING = "terminating"
    DELETING = "deleting"

    SUCCEEDED = "succeeded"
    COMPLETED = "completed"

    STOPPED = "stopped"
    SUSPENDED = "suspended"
    INACTIVE = "inactive"

    DEGRADED = "degraded"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"
    ERROR = "error"
    CRASH_LOOP = "crash_loop"
    EVICTED = "evicted"
    LOST = "lost"

    BOUND = "bound"
    RELEASED = "released"
    UNBOUND = "unbound"

    ENABLED = "enabled"
    DISABLED = "disabled"


class KubernetesRelationshipType(StrEnum):
    """Normalized Kubernetes graph relationship types."""

    CONTAINS = "contains"
    BELONGS_TO = "belongs_to"

    OWNS = "owns"
    OWNED_BY = "owned_by"
    CONTROLS = "controls"
    CONTROLLED_BY = "controlled_by"

    MANAGES = "manages"
    MANAGED_BY = "managed_by"

    SELECTS = "selects"
    SELECTED_BY = "selected_by"

    RUNS = "runs"
    RUNS_ON = "runs_on"
    SCHEDULED_TO = "scheduled_to"
    HOSTS = "hosts"

    USES = "uses"
    USED_BY = "used_by"

    MOUNTS = "mounts"
    MOUNTED_BY = "mounted_by"
    BACKED_BY = "backed_by"
    BINDS = "binds"

    EXPOSES = "exposes"
    ROUTES_TO = "routes_to"
    TARGETS = "targets"
    CONNECTS_TO = "connects_to"

    REFERENCES = "references"
    REFERENCED_BY = "referenced_by"

    AUTHORIZES = "authorizes"
    AUTHORIZED_BY = "authorized_by"
    BINDS_ROLE = "binds_role"
    ASSIGNED_TO = "assigned_to"

    USES_SERVICE_ACCOUNT = "uses_service_account"
    USES_CONFIG_MAP = "uses_config_map"
    USES_SECRET = "uses_secret"
    USES_PVC = "uses_pvc"
    USES_IMAGE = "uses_image"

    REPLICATES = "replicates"
    SCALES = "scales"

    DEPENDS_ON = "depends_on"
    RELATED_TO = "related_to"

    CORRELATES_TO = "correlates_to"
    REPRESENTS = "represents"


class KubernetesMetricType(StrEnum):
    """Metric aggregation semantics."""

    GAUGE = "gauge"
    COUNTER = "counter"
    HISTOGRAM = "histogram"
    SUMMARY = "summary"
    UNKNOWN = "unknown"


class KubernetesIssueSeverity(StrEnum):
    """Collector issue severity."""

    DEBUG = "debug"
    INFO = "info"
    WARNING = "warning"
    ERROR = "error"
    CRITICAL = "critical"


class KubernetesSecuritySeverity(StrEnum):
    """Security observation severity."""

    INFORMATIONAL = "informational"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class KubernetesEventSeverity(StrEnum):
    """Normalized Kubernetes event severity."""

    NORMAL = "normal"
    WARNING = "warning"
    ERROR = "error"
    UNKNOWN = "unknown"


class KubernetesAccessOutcome(StrEnum):
    """Kubernetes API access outcome."""

    ALLOWED = "allowed"
    FORBIDDEN = "forbidden"
    UNAUTHORIZED = "unauthorized"
    NOT_FOUND = "not_found"
    UNAVAILABLE = "unavailable"
    ERROR = "error"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Generic immutable helpers
# ---------------------------------------------------------------------------

def immutable_mapping(
    value: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return a shallow immutable mapping."""

    return MappingProxyType(
        dict(
            value
            or {}
        )
    )


def string_mapping(
    value: Mapping[Any, Any] | None,
) -> Mapping[str, str]:
    """Normalize labels and annotations to immutable strings."""

    if not value:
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


def string_tuple(
    value: Sequence[Any] | None,
) -> tuple[str, ...]:
    """Normalize a sequence to a tuple of strings."""

    if value is None:
        return ()

    return tuple(
        str(item)
        for item
        in value
        if item is not None
    )


def bounded_text(
    value: Any,
    *,
    maximum_length: int = 64 * 1024,
) -> str | None:
    """Return bounded optional text."""

    if value is None:
        return None

    text = str(value).strip()

    if not text:
        return None

    return text[
        :maximum_length
    ]


def _validate_finite_number(
    value: int | float,
    *,
    field_name: str,
) -> None:
    """Reject NaN and infinity from metric values."""

    if isinstance(
        value,
        float,
    ) and not math.isfinite(value):
        raise ValueError(
            f"{field_name} must be finite"
        )


# ---------------------------------------------------------------------------
# Kubernetes API identity
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesGroupVersionResource:
    """One Kubernetes API group/version/resource identity."""

    group: str
    version: str
    resource: str

    kind: str | None = None

    scope: KubernetesResourceScope = (
        KubernetesResourceScope.UNKNOWN
    )

    namespaced: bool | None = None

    verbs: tuple[str, ...] = ()
    short_names: tuple[str, ...] = ()
    categories: tuple[str, ...] = ()

    preferred: bool = False

    def __post_init__(self) -> None:
        if not self.version.strip():
            raise ValueError(
                "Kubernetes API version must not be empty"
            )

        if not self.resource.strip():
            raise ValueError(
                "Kubernetes API resource must not be empty"
            )

        object.__setattr__(
            self,
            "verbs",
            string_tuple(
                self.verbs
            ),
        )

        object.__setattr__(
            self,
            "short_names",
            string_tuple(
                self.short_names
            ),
        )

        object.__setattr__(
            self,
            "categories",
            string_tuple(
                self.categories
            ),
        )

    @property
    def api_version(
        self,
    ) -> str:
        """Return Kubernetes apiVersion notation."""

        if not self.group:
            return self.version

        return (
            self.group
            + "/"
            + self.version
        )

    @property
    def identity(
        self,
    ) -> str:
        """Return canonical GVR notation."""

        group = (
            self.group
            or "core"
        )

        return (
            group
            + "/"
            + self.version
            + "/"
            + self.resource
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesObjectReference:
    """Kubernetes object identity or owner reference."""

    api_version: str
    kind: str
    name: str

    namespace: str | None = None
    uid: str | None = None

    resource_version: str | None = None

    controller: bool | None = None
    block_owner_deletion: bool | None = None

    cluster_id: str | None = None

    def __post_init__(self) -> None:
        if not self.api_version.strip():
            raise ValueError(
                "api_version must not be empty"
            )

        if not self.kind.strip():
            raise ValueError(
                "kind must not be empty"
            )

        if not self.name.strip():
            raise ValueError(
                "name must not be empty"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesObjectMetadata:
    """Safe common Kubernetes object metadata."""

    name: str

    namespace: str | None = None
    uid: str | None = None

    resource_version: str | None = None
    generation: int | None = None

    creation_timestamp: datetime | None = None
    deletion_timestamp: datetime | None = None
    deletion_grace_period_seconds: int | None = None

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    finalizers: tuple[str, ...] = ()

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

    managed_fields_managers: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError(
                "Kubernetes object name must not be empty"
            )

        object.__setattr__(
            self,
            "labels",
            string_mapping(
                self.labels
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            string_mapping(
                self.annotations
            ),
        )

        object.__setattr__(
            self,
            "finalizers",
            string_tuple(
                self.finalizers
            ),
        )

        object.__setattr__(
            self,
            "owner_references",
            tuple(
                self.owner_references
            ),
        )

        object.__setattr__(
            self,
            "managed_fields_managers",
            string_tuple(
                self.managed_fields_managers
            ),
        )

        if self.creation_timestamp is not None:
            object.__setattr__(
                self,
                "creation_timestamp",
                ensure_utc(
                    self.creation_timestamp
                ),
            )

        if self.deletion_timestamp is not None:
            object.__setattr__(
                self,
                "deletion_timestamp",
                ensure_utc(
                    self.deletion_timestamp
                ),
            )


# ---------------------------------------------------------------------------
# Cluster identity
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesClusterIdentity:
    """Stable identity and provenance for one Kubernetes cluster."""

    cluster_id: str
    name: str

    server: str | None = None
    context: str | None = None

    kubernetes_version: str | None = None
    platform: str | None = None
    git_version: str | None = None
    git_commit: str | None = None
    build_date: datetime | None = None

    cloud_provider: str | None = None
    distribution: str | None = None

    api_server_certificate_authority_hash: str | None = None

    in_cluster: bool = False

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.cluster_id.strip():
            raise ValueError(
                "cluster_id must not be empty"
            )

        if not self.name.strip():
            raise ValueError(
                "cluster name must not be empty"
            )

        object.__setattr__(
            self,
            "observed_at",
            ensure_utc(
                self.observed_at
            ),
        )

        if self.build_date is not None:
            object.__setattr__(
                self,
                "build_date",
                ensure_utc(
                    self.build_date
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCondition:
    """Normalized Kubernetes status condition."""

    condition_type: str
    status: str

    reason: str | None = None
    message: str | None = None

    observed_generation: int | None = None

    last_transition_time: datetime | None = None
    last_probe_time: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.condition_type.strip():
            raise ValueError(
                "condition_type must not be empty"
            )

        if not self.status.strip():
            raise ValueError(
                "condition status must not be empty"
            )

        if self.last_transition_time is not None:
            object.__setattr__(
                self,
                "last_transition_time",
                ensure_utc(
                    self.last_transition_time
                ),
            )

        if self.last_probe_time is not None:
            object.__setattr__(
                self,
                "last_probe_time",
                ensure_utc(
                    self.last_probe_time
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Resources
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesResource:
    """Normalized Kubernetes resource."""

    resource_id: str
    cluster_id: str

    kind: KubernetesResourceKind
    name: str

    api_version: str
    kubernetes_kind: str

    state: KubernetesState = (
        KubernetesState.UNKNOWN
    )

    namespace: str | None = None
    uid: str | None = None

    resource_version: str | None = None
    generation: int | None = None
    observed_generation: int | None = None

    creation_timestamp: datetime | None = None
    deletion_timestamp: datetime | None = None

    scope: KubernetesResourceScope = (
        KubernetesResourceScope.UNKNOWN
    )

    parent_resource_id: str | None = None

    conditions: tuple[
        KubernetesCondition,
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

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        if not self.resource_id.strip():
            raise ValueError(
                "resource_id must not be empty"
            )

        if not self.cluster_id.strip():
            raise ValueError(
                "cluster_id must not be empty"
            )

        if not self.name.strip():
            raise ValueError(
                "resource name must not be empty"
            )

        if not self.api_version.strip():
            raise ValueError(
                "api_version must not be empty"
            )

        if not self.kubernetes_kind.strip():
            raise ValueError(
                "kubernetes_kind must not be empty"
            )

        object.__setattr__(
            self,
            "conditions",
            tuple(
                self.conditions
            ),
        )

        object.__setattr__(
            self,
            "owner_references",
            tuple(
                self.owner_references
            ),
        )

        object.__setattr__(
            self,
            "labels",
            string_mapping(
                self.labels
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            string_mapping(
                self.annotations
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )

        object.__setattr__(
            self,
            "observed_at",
            ensure_utc(
                self.observed_at
            ),
        )

        if self.creation_timestamp is not None:
            object.__setattr__(
                self,
                "creation_timestamp",
                ensure_utc(
                    self.creation_timestamp
                ),
            )

        if self.deletion_timestamp is not None:
            object.__setattr__(
                self,
                "deletion_timestamp",
                ensure_utc(
                    self.deletion_timestamp
                ),
            )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRelationship:
    """Directed relationship between normalized resources."""

    source_resource_id: str
    target_resource_id: str

    relationship: KubernetesRelationshipType

    cluster_id: str

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.source_resource_id.strip():
            raise ValueError(
                "source_resource_id must not be empty"
            )

        if not self.target_resource_id.strip():
            raise ValueError(
                "target_resource_id must not be empty"
            )

        if not self.cluster_id.strip():
            raise ValueError(
                "cluster_id must not be empty"
            )

        object.__setattr__(
            self,
            "observed_at",
            ensure_utc(
                self.observed_at
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesHistogramBucket:
    """One histogram bucket."""

    upper_bound: float
    cumulative_count: int

    def __post_init__(self) -> None:
        _validate_finite_number(
            self.upper_bound,
            field_name="upper_bound",
        )

        if self.cumulative_count < 0:
            raise ValueError(
                "cumulative_count must not be negative"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesMetric:
    """One Kubernetes metric observation."""

    resource_id: str
    cluster_id: str

    name: str
    value: int | float

    unit: str

    metric_type: KubernetesMetricType = (
        KubernetesMetricType.GAUGE
    )

    timestamp: datetime = field(
        default_factory=utc_now
    )

    start_timestamp: datetime | None = None

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    buckets: tuple[
        KubernetesHistogramBucket,
        ...
    ] = ()

    count: int | None = None
    sum: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.resource_id.strip():
            raise ValueError(
                "metric resource_id must not be empty"
            )

        if not self.cluster_id.strip():
            raise ValueError(
                "metric cluster_id must not be empty"
            )

        if not self.name.strip():
            raise ValueError(
                "metric name must not be empty"
            )

        if not self.unit.strip():
            raise ValueError(
                "metric unit must not be empty"
            )

        _validate_finite_number(
            self.value,
            field_name="metric value",
        )

        if self.sum is not None:
            _validate_finite_number(
                self.sum,
                field_name="metric sum",
            )

        if (
            self.count is not None
            and self.count < 0
        ):
            raise ValueError(
                "metric count must not be negative"
            )

        object.__setattr__(
            self,
            "timestamp",
            ensure_utc(
                self.timestamp
            ),
        )

        if self.start_timestamp is not None:
            object.__setattr__(
                self,
                "start_timestamp",
                ensure_utc(
                    self.start_timestamp
                ),
            )

        object.__setattr__(
            self,
            "dimensions",
            string_mapping(
                self.dimensions
            ),
        )

        object.__setattr__(
            self,
            "buckets",
            tuple(
                self.buckets
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Events and logs
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesEventRecord:
    """Normalized Kubernetes Event."""

    event_id: str
    cluster_id: str

    timestamp: datetime

    reason: str
    message: str

    severity: KubernetesEventSeverity = (
        KubernetesEventSeverity.UNKNOWN
    )

    regarding: KubernetesObjectReference | None = None
    related: KubernetesObjectReference | None = None

    reporting_controller: str | None = None
    reporting_instance: str | None = None

    action: str | None = None

    count: int | None = None

    first_timestamp: datetime | None = None
    last_timestamp: datetime | None = None

    series_count: int | None = None
    series_last_observed_time: datetime | None = None

    source_component: str | None = None
    source_host: str | None = None

    resource_version: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.event_id.strip():
            raise ValueError(
                "event_id must not be empty"
            )

        if not self.cluster_id.strip():
            raise ValueError(
                "event cluster_id must not be empty"
            )

        if not self.reason.strip():
            raise ValueError(
                "event reason must not be empty"
            )

        object.__setattr__(
            self,
            "timestamp",
            ensure_utc(
                self.timestamp
            ),
        )

        for name in (
            "first_timestamp",
            "last_timestamp",
            "series_last_observed_time",
        ):
            value = getattr(
                self,
                name,
            )

            if value is not None:
                object.__setattr__(
                    self,
                    name,
                    ensure_utc(value),
                )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Security observations
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesSecurityObservation:
    """One Kubernetes security posture observation."""

    observation_id: str
    cluster_id: str

    name: str
    description: str

    severity: KubernetesSecuritySeverity

    resource_id: str | None = None

    compliant: bool | None = None

    control: str | None = None
    category: str | None = None

    framework: str | None = None
    framework_control: str | None = None

    remediation: str | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.observation_id.strip():
            raise ValueError(
                "observation_id must not be empty"
            )

        if not self.cluster_id.strip():
            raise ValueError(
                "security cluster_id must not be empty"
            )

        if not self.name.strip():
            raise ValueError(
                "security observation name must not be empty"
            )

        object.__setattr__(
            self,
            "observed_at",
            ensure_utc(
                self.observed_at
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Collector issues
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCollectorIssue:
    """One Kubernetes collector diagnostic."""

    domain: KubernetesDomain
    code: str
    message: str

    severity: KubernetesIssueSeverity = (
        KubernetesIssueSeverity.WARNING
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    resource_id: str | None = None

    api_group: str | None = None
    api_version: str | None = None
    api_resource: str | None = None
    namespace: str | None = None

    access_outcome: KubernetesAccessOutcome | None = None

    retryable: bool | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.code.strip():
            raise ValueError(
                "issue code must not be empty"
            )

        if not self.message.strip():
            raise ValueError(
                "issue message must not be empty"
            )

        object.__setattr__(
            self,
            "observed_at",
            ensure_utc(
                self.observed_at
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# API provenance and pagination
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesListMetadata:
    """Metadata returned by a Kubernetes list operation."""

    resource_version: str | None = None
    continue_token: str | None = None
    remaining_item_count: int | None = None

    item_count: int = 0
    page_count: int = 1

    def __post_init__(self) -> None:
        if self.item_count < 0:
            raise ValueError(
                "item_count must not be negative"
            )

        if self.page_count < 0:
            raise ValueError(
                "page_count must not be negative"
            )

        if (
            self.remaining_item_count
            is not None
            and self.remaining_item_count < 0
        ):
            raise ValueError(
                "remaining_item_count must not be negative"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesAPIObservation:
    """Provenance for one Kubernetes API operation."""

    operation: str
    gvr: KubernetesGroupVersionResource

    namespace: str | None = None

    started_at: datetime = field(
        default_factory=utc_now
    )
    finished_at: datetime = field(
        default_factory=utc_now
    )

    duration_seconds: float = 0.0

    outcome: KubernetesAccessOutcome = (
        KubernetesAccessOutcome.UNKNOWN
    )

    status_code: int | None = None

    list_metadata: KubernetesListMetadata | None = None

    error_type: str | None = None
    error_message: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if not self.operation.strip():
            raise ValueError(
                "API operation must not be empty"
            )

        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not be negative"
            )

        object.__setattr__(
            self,
            "started_at",
            ensure_utc(
                self.started_at
            ),
        )

        object.__setattr__(
            self,
            "finished_at",
            ensure_utc(
                self.finished_at
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Domain and aggregate results
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCollectionResult:
    """Common result returned by every Kubernetes domain collector."""

    domain: KubernetesDomain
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

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: datetime = field(
        default_factory=utc_now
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
            "attributes",
            immutable_mapping(
                self.attributes
            ),
        )

        object.__setattr__(
            self,
            "observed_at",
            ensure_utc(
                self.observed_at
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesCollection:
    """Complete normalized Kubernetes collection."""

    cluster: KubernetesClusterIdentity

    started_at: datetime
    finished_at: datetime
    duration_seconds: float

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

    domain_results: Mapping[
        KubernetesDomain,
        KubernetesCollectionResult,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not be negative"
            )

        object.__setattr__(
            self,
            "started_at",
            ensure_utc(
                self.started_at
            ),
        )

        object.__setattr__(
            self,
            "finished_at",
            ensure_utc(
                self.finished_at
            ),
        )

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
            immutable_mapping(
                self.attributes
            ),
        )

    def result(
        self,
    ) -> KubernetesCollectionResult:
        """Convert aggregate collection to the common result contract."""

        return KubernetesCollectionResult(
            domain=KubernetesDomain.SYSTEM,
            cluster=self.cluster,
            resources=self.resources,
            relationships=self.relationships,
            metrics=self.metrics,
            events=self.events,
            security=self.security,
            issues=self.issues,
            api_observations=(
                self.api_observations
            ),
            attributes={
                "started_at": (
                    self.started_at
                ),
                "finished_at": (
                    self.finished_at
                ),
                "duration_seconds": (
                    self.duration_seconds
                ),
                **dict(
                    self.attributes
                ),
            },
            observed_at=(
                self.finished_at
            ),
        )


# ---------------------------------------------------------------------------
# Kubernetes identity helpers
# ---------------------------------------------------------------------------

def split_api_version(
    api_version: str,
) -> tuple[str, str]:
    """Split apiVersion into group and version."""

    selected = api_version.strip()

    if "/" in selected:
        group, version = selected.split(
            "/",
            1,
        )

        return (
            group,
            version,
        )

    return (
        "",
        selected,
    )


def kubernetes_object_identity(
    *,
    cluster_id: str,
    api_version: str,
    kind: str,
    name: str,
    namespace: str | None = None,
    uid: str | None = None,
) -> str:
    """
    Return a canonical object identity string.

    UID is preferred because Kubernetes reuses names after deletion. When UID
    is unavailable, the fallback retains cluster, API version, kind,
    namespace, and name.
    """

    if uid:
        return (
            cluster_id
            + "/uid/"
            + uid
        )

    scope = (
        namespace
        if namespace
        else "_cluster"
    )

    return "/".join(
        (
            cluster_id,
            "object",
            api_version.replace(
                "/",
                "~",
            ),
            kind,
            scope,
            name,
        )
    )


def kubernetes_resource_id(
    *,
    cluster_id: str,
    api_version: str,
    kind: str,
    name: str,
    namespace: str | None = None,
    uid: str | None = None,
) -> str:
    """Build the canonical normalized resource ID."""

    return kubernetes_object_identity(
        cluster_id=cluster_id,
        api_version=api_version,
        kind=kind,
        name=name,
        namespace=namespace,
        uid=uid,
    )


def cluster_resource_id(
    cluster_id: str,
) -> str:
    """Build the canonical cluster resource ID."""

    return (
        cluster_id
        + "/cluster"
    )


def namespace_resource_id(
    cluster_id: str,
    namespace: str,
    *,
    uid: str | None = None,
) -> str:
    """Build a canonical Namespace resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="Namespace",
        name=namespace,
        uid=uid,
    )


def node_resource_id(
    cluster_id: str,
    node: str,
    *,
    uid: str | None = None,
) -> str:
    """Build a canonical Node resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="Node",
        name=node,
        uid=uid,
    )


def pod_resource_id(
    cluster_id: str,
    namespace: str,
    pod: str,
    *,
    uid: str | None = None,
) -> str:
    """Build a canonical Pod resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="Pod",
        namespace=namespace,
        name=pod,
        uid=uid,
    )


def container_resource_id(
    *,
    cluster_id: str,
    pod_resource_id_value: str,
    container_name: str,
    container_kind: KubernetesResourceKind = (
        KubernetesResourceKind.CONTAINER
    ),
) -> str:
    """Build a Kubernetes container resource ID."""

    return (
        pod_resource_id_value
        + "/"
        + container_kind.value
        + "/"
        + container_name
    )


def secret_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build a safe Secret inventory resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="Secret",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def api_group_resource_id(
    cluster_id: str,
    group: str,
) -> str:
    """Build API-group resource ID."""

    return (
        cluster_id
        + "/api-group/"
        + (
            group
            if group
            else "core"
        )
    )


def api_resource_resource_id(
    cluster_id: str,
    gvr: KubernetesGroupVersionResource,
) -> str:
    """Build API-resource discovery ID."""

    return (
        cluster_id
        + "/api-resource/"
        + gvr.identity
    )


# ---------------------------------------------------------------------------
# Kind normalization
# ---------------------------------------------------------------------------

_KIND_MAP = MappingProxyType(
    {
        "Cluster": KubernetesResourceKind.CLUSTER,
        "Node": KubernetesResourceKind.NODE,
        "Namespace": KubernetesResourceKind.NAMESPACE,
        "Pod": KubernetesResourceKind.POD,

        "Deployment": KubernetesResourceKind.DEPLOYMENT,
        "StatefulSet": KubernetesResourceKind.STATEFULSET,
        "DaemonSet": KubernetesResourceKind.DAEMONSET,
        "ReplicaSet": KubernetesResourceKind.REPLICASET,
        "ReplicationController": (
            KubernetesResourceKind.REPLICATION_CONTROLLER
        ),
        "Job": KubernetesResourceKind.JOB,
        "CronJob": KubernetesResourceKind.CRONJOB,

        "Service": KubernetesResourceKind.SERVICE,
        "EndpointSlice": KubernetesResourceKind.ENDPOINT_SLICE,
        "Endpoints": KubernetesResourceKind.ENDPOINTS,
        "Ingress": KubernetesResourceKind.INGRESS,
        "IngressClass": KubernetesResourceKind.INGRESS_CLASS,
        "NetworkPolicy": KubernetesResourceKind.NETWORK_POLICY,
        "ServiceCIDR": KubernetesResourceKind.SERVICE_CIDR,
        "IPAddress": KubernetesResourceKind.IP_ADDRESS,

        "PersistentVolume": (
            KubernetesResourceKind.PERSISTENT_VOLUME
        ),
        "PersistentVolumeClaim": (
            KubernetesResourceKind.PERSISTENT_VOLUME_CLAIM
        ),
        "StorageClass": KubernetesResourceKind.STORAGE_CLASS,
        "VolumeAttachment": (
            KubernetesResourceKind.VOLUME_ATTACHMENT
        ),
        "CSIDriver": KubernetesResourceKind.CSI_DRIVER,
        "CSINode": KubernetesResourceKind.CSI_NODE,
        "CSIStorageCapacity": (
            KubernetesResourceKind.CSI_STORAGE_CAPACITY
        ),

        "ServiceAccount": (
            KubernetesResourceKind.SERVICE_ACCOUNT
        ),
        "Role": KubernetesResourceKind.ROLE,
        "ClusterRole": KubernetesResourceKind.CLUSTER_ROLE,
        "RoleBinding": KubernetesResourceKind.ROLE_BINDING,
        "ClusterRoleBinding": (
            KubernetesResourceKind.CLUSTER_ROLE_BINDING
        ),

        "ConfigMap": KubernetesResourceKind.CONFIG_MAP,
        "Secret": KubernetesResourceKind.SECRET,
        "ResourceQuota": KubernetesResourceKind.RESOURCE_QUOTA,
        "LimitRange": KubernetesResourceKind.LIMIT_RANGE,
        "HorizontalPodAutoscaler": (
            KubernetesResourceKind.HORIZONTAL_POD_AUTOSCALER
        ),
        "PodDisruptionBudget": (
            KubernetesResourceKind.POD_DISRUPTION_BUDGET
        ),
        "PriorityClass": KubernetesResourceKind.PRIORITY_CLASS,
        "RuntimeClass": KubernetesResourceKind.RUNTIME_CLASS,
        "Lease": KubernetesResourceKind.LEASE,

        "MutatingWebhookConfiguration": (
            KubernetesResourceKind.MUTATING_WEBHOOK_CONFIGURATION
        ),
        "ValidatingWebhookConfiguration": (
            KubernetesResourceKind.VALIDATING_WEBHOOK_CONFIGURATION
        ),
        "ValidatingAdmissionPolicy": (
            KubernetesResourceKind.VALIDATING_ADMISSION_POLICY
        ),
        "ValidatingAdmissionPolicyBinding": (
            KubernetesResourceKind.VALIDATING_ADMISSION_POLICY_BINDING
        ),

        "PodSecurityPolicy": (
            KubernetesResourceKind.POD_SECURITY_POLICY
        ),
        "CustomResourceDefinition": (
            KubernetesResourceKind.CUSTOM_RESOURCE_DEFINITION
        ),
        "Event": KubernetesResourceKind.EVENT,
    }
)


def normalize_resource_kind(
    kubernetes_kind: str,
    *,
    custom_resource: bool = False,
) -> KubernetesResourceKind:
    """Map Kubernetes Kind to normalized resource kind."""

    selected = _KIND_MAP.get(
        kubernetes_kind
    )

    if selected is not None:
        return selected

    if custom_resource:
        return (
            KubernetesResourceKind.CUSTOM_RESOURCE
        )

    return KubernetesResourceKind.UNKNOWN


# ---------------------------------------------------------------------------
# State normalization helpers
# ---------------------------------------------------------------------------

def condition_is_true(
    conditions: Sequence[
        KubernetesCondition
    ],
    condition_type: str,
) -> bool:
    """Return whether a named condition has status True."""

    return any(
        condition.condition_type
        == condition_type
        and condition.status.lower()
        == "true"
        for condition
        in conditions
    )


def condition_status(
    conditions: Sequence[
        KubernetesCondition
    ],
    condition_type: str,
) -> str | None:
    """Return latest matching condition status."""

    matching = [
        condition
        for condition
        in conditions
        if condition.condition_type
        == condition_type
    ]

    if not matching:
        return None

    matching.sort(
        key=lambda item: (
            item.last_transition_time
            or datetime.min.replace(
                tzinfo=timezone.utc
            )
        )
    )

    return matching[-1].status


def pod_phase_state(
    phase: str | None,
    *,
    deleting: bool = False,
    reason: str | None = None,
) -> KubernetesState:
    """Normalize Pod phase and reason."""

    if deleting:
        return KubernetesState.TERMINATING

    normalized_reason = (
        reason
        or ""
    ).lower()

    if normalized_reason == "evicted":
        return KubernetesState.EVICTED

    normalized = (
        phase
        or ""
    ).lower()

    return {
        "pending": KubernetesState.PENDING,
        "running": KubernetesState.RUNNING,
        "succeeded": KubernetesState.SUCCEEDED,
        "failed": KubernetesState.FAILED,
        "unknown": KubernetesState.UNKNOWN,
    }.get(
        normalized,
        KubernetesState.UNKNOWN,
    )


def workload_state(
    *,
    desired: int | None,
    ready: int | None,
    available: int | None = None,
    updated: int | None = None,
    deleting: bool = False,
    suspended: bool = False,
    failed: bool = False,
) -> KubernetesState:
    """Normalize a controller/workload state."""

    if deleting:
        return KubernetesState.DELETING

    if suspended:
        return KubernetesState.SUSPENDED

    if failed:
        return KubernetesState.FAILED

    if desired is None:
        return KubernetesState.UNKNOWN

    ready_value = (
        ready
        if ready is not None
        else 0
    )

    available_value = (
        available
        if available is not None
        else ready_value
    )

    updated_value = (
        updated
        if updated is not None
        else desired
    )

    if (
        ready_value >= desired
        and available_value >= desired
        and updated_value >= desired
    ):
        return KubernetesState.AVAILABLE

    if (
        ready_value > 0
        or available_value > 0
    ):
        return KubernetesState.PROGRESSING

    if desired == 0:
        return KubernetesState.INACTIVE

    return KubernetesState.UNAVAILABLE


def persistent_volume_state(
    phase: str | None,
) -> KubernetesState:
    """Normalize PersistentVolume or PVC phase."""

    normalized = (
        phase
        or ""
    ).lower()

    return {
        "pending": KubernetesState.PENDING,
        "available": KubernetesState.AVAILABLE,
        "bound": KubernetesState.BOUND,
        "released": KubernetesState.RELEASED,
        "failed": KubernetesState.FAILED,
        "lost": KubernetesState.LOST,
    }.get(
        normalized,
        KubernetesState.UNKNOWN,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KubernetesAPIObservation",
    "KubernetesAccessOutcome",
    "KubernetesClusterIdentity",
    "KubernetesCollection",
    "KubernetesCollectionResult",
    "KubernetesCollectorIssue",
    "KubernetesCondition",
    "KubernetesDomain",
    "KubernetesEventRecord",
    "KubernetesEventSeverity",
    "KubernetesGroupVersionResource",
    "KubernetesHistogramBucket",
    "KubernetesIssueSeverity",
    "KubernetesListMetadata",
    "KubernetesMetric",
    "KubernetesMetricType",
    "KubernetesObjectMetadata",
    "KubernetesObjectReference",
    "KubernetesRelationship",
    "KubernetesRelationshipType",
    "KubernetesResource",
    "KubernetesResourceKind",
    "KubernetesResourceScope",
    "KubernetesSecurityObservation",
    "KubernetesSecuritySeverity",
    "KubernetesState",
    "api_group_resource_id",
    "api_resource_resource_id",
    "bounded_text",
    "cluster_resource_id",
    "condition_is_true",
    "condition_status",
    "container_resource_id",
    "ensure_utc",
    "immutable_mapping",
    "kubernetes_object_identity",
    "kubernetes_resource_id",
    "namespace_resource_id",
    "node_resource_id",
    "normalize_resource_kind",
    "parse_kubernetes_timestamp",
    "persistent_volume_state",
    "pod_phase_state",
    "pod_resource_id",
    "secret_resource_id",
    "split_api_version",
    "string_mapping",
    "string_tuple",
    "utc_now",
    "workload_state",
]
