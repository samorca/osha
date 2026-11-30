"""
Kubernetes configuration and platform-policy collector.

Coverage:

Core configuration:
- ConfigMaps
- Secret metadata
- ConfigMap key names and counts
- Secret type, key names, immutable state, and counts
- binaryData key names without binary values

Scheduling/platform configuration:
- RuntimeClasses
- PriorityClasses
- PodDisruptionBudgets
- HorizontalPodAutoscalers

Admission configuration:
- MutatingWebhookConfigurations
- ValidatingWebhookConfigurations
- ValidatingAdmissionPolicies
- ValidatingAdmissionPolicyBindings

API aggregation:
- APIServices

Topology:
- Namespace -> ConfigMap / Secret
- RuntimeClass -> handler metadata
- HPA -> scale target references
- PDB -> selected workload labels
- webhook -> Service references
- webhook -> CA-presence metadata
- admission policy bindings -> admission policies
- APIService -> backing Service

Security boundary:

This collector NEVER retains:

- ConfigMap data values
- ConfigMap binaryData values
- Secret data values
- Secret stringData values
- Secret binary payloads
- webhook CA bundles
- bearer tokens
- TLS private keys
- kubeconfig credentials
- arbitrary admission request/response data

For ConfigMaps and Secrets, only key names and counts are retained.
For webhook CA bundles, only presence and encoded-length metadata are retained.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping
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
    utc_now,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

MAX_KEY_COUNT = 100_000
MAX_WEBHOOK_COUNT = 10_000
MAX_EXPRESSION_LENGTH = 64 * 1024
MAX_EXPRESSION_COUNT = 10_000


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesConfigMap:
    """Safe ConfigMap metadata."""

    name: str
    namespace: str
    uid: str | None

    immutable: bool | None = None

    data_keys: tuple[str, ...] = ()
    binary_data_keys: tuple[str, ...] = ()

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
            "data_keys",
            "binary_data_keys",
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
class KubernetesSecretMetadata:
    """Secret metadata without Secret content."""

    name: str
    namespace: str
    uid: str | None

    secret_type: str | None = None
    immutable: bool | None = None

    data_keys: tuple[str, ...] = ()
    string_data_keys: tuple[str, ...] = ()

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
            "data_keys",
            "string_data_keys",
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
class KubernetesRuntimeClass:
    """One RuntimeClass."""

    name: str
    uid: str | None

    handler: str

    overhead: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    scheduling_node_selector: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    scheduling_tolerations: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "overhead",
            MappingProxyType(
                dict(self.overhead)
            ),
        )

        object.__setattr__(
            self,
            "scheduling_node_selector",
            MappingProxyType(
                dict(
                    self.scheduling_node_selector
                )
            ),
        )

        object.__setattr__(
            self,
            "scheduling_tolerations",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.scheduling_tolerations
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPriorityClass:
    """One PriorityClass."""

    name: str
    uid: str | None

    value: int

    global_default: bool = False
    preemption_policy: str | None = None
    description: str | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodDisruptionBudget:
    """One PodDisruptionBudget."""

    name: str
    namespace: str
    uid: str | None

    selector: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    min_available: str | int | None = None
    max_unavailable: str | int | None = None

    unhealthy_pod_eviction_policy: str | None = None

    current_healthy: int | None = None
    desired_healthy: int | None = None
    disruptions_allowed: int | None = None
    expected_pods: int | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "selector",
            MappingProxyType(
                dict(self.selector)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesHorizontalPodAutoscaler:
    """One autoscaling/v2 HorizontalPodAutoscaler."""

    name: str
    namespace: str
    uid: str | None

    scale_target_api_version: str
    scale_target_kind: str
    scale_target_name: str

    min_replicas: int | None = None
    max_replicas: int = 1

    current_replicas: int | None = None
    desired_replicas: int | None = None

    metric_types: tuple[str, ...] = ()

    behavior: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metric_types",
            tuple(
                self.metric_types
            ),
        )

        object.__setattr__(
            self,
            "behavior",
            MappingProxyType(
                dict(self.behavior)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesWebhook:
    """Safe admission webhook configuration."""

    name: str

    failure_policy: str | None = None
    match_policy: str | None = None
    side_effects: str | None = None
    timeout_seconds: int | None = None

    admission_review_versions: tuple[str, ...] = ()

    service_name: str | None = None
    service_namespace: str | None = None
    service_path: str | None = None
    service_port: int | None = None

    url_host: str | None = None

    ca_bundle_present: bool = False
    ca_bundle_encoded_length: int = 0

    rules: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    namespace_selector: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    object_selector: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "admission_review_versions",
            tuple(
                self.admission_review_versions
            ),
        )

        object.__setattr__(
            self,
            "rules",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.rules
            ),
        )

        object.__setattr__(
            self,
            "namespace_selector",
            MappingProxyType(
                dict(
                    self.namespace_selector
                )
            ),
        )

        object.__setattr__(
            self,
            "object_selector",
            MappingProxyType(
                dict(
                    self.object_selector
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesWebhookConfiguration:
    """Mutating or validating webhook configuration."""

    name: str
    uid: str | None

    kubernetes_kind: str
    resource_kind: KubernetesResourceKind

    webhooks: tuple[
        KubernetesWebhook,
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "webhooks",
            tuple(self.webhooks),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesValidatingAdmissionPolicy:
    """Safe ValidatingAdmissionPolicy summary."""

    name: str
    uid: str | None

    failure_policy: str | None = None

    match_constraints: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    validation_expressions: tuple[str, ...] = ()
    audit_annotation_keys: tuple[str, ...] = ()
    variable_names: tuple[str, ...] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "match_constraints",
            MappingProxyType(
                dict(
                    self.match_constraints
                )
            ),
        )

        for name in (
            "validation_expressions",
            "audit_annotation_keys",
            "variable_names",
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


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesValidatingAdmissionPolicyBinding:
    """ValidatingAdmissionPolicyBinding summary."""

    name: str
    uid: str | None

    policy_name: str

    validation_actions: tuple[str, ...] = ()

    match_resources: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "validation_actions",
            tuple(
                self.validation_actions
            ),
        )

        object.__setattr__(
            self,
            "match_resources",
            MappingProxyType(
                dict(
                    self.match_resources
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesAPIService:
    """One APIService from the aggregation layer."""

    name: str
    uid: str | None

    group: str | None = None
    version: str | None = None

    group_priority_minimum: int | None = None
    version_priority: int | None = None

    service_namespace: str | None = None
    service_name: str | None = None
    service_port: int | None = None

    insecure_skip_tls_verify: bool = False

    ca_bundle_present: bool = False
    ca_bundle_encoded_length: int = 0

    available: bool | None = None
    availability_reason: str | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesConfigCollection:
    """Detailed Kubernetes configuration collection."""

    cluster: KubernetesClusterIdentity

    config_maps: tuple[
        KubernetesConfigMap,
        ...
    ] = ()

    secrets: tuple[
        KubernetesSecretMetadata,
        ...
    ] = ()

    runtime_classes: tuple[
        KubernetesRuntimeClass,
        ...
    ] = ()

    priority_classes: tuple[
        KubernetesPriorityClass,
        ...
    ] = ()

    pod_disruption_budgets: tuple[
        KubernetesPodDisruptionBudget,
        ...
    ] = ()

    horizontal_pod_autoscalers: tuple[
        KubernetesHorizontalPodAutoscaler,
        ...
    ] = ()

    webhook_configurations: tuple[
        KubernetesWebhookConfiguration,
        ...
    ] = ()

    validating_admission_policies: tuple[
        KubernetesValidatingAdmissionPolicy,
        ...
    ] = ()

    validating_admission_policy_bindings: tuple[
        KubernetesValidatingAdmissionPolicyBinding,
        ...
    ] = ()

    api_services: tuple[
        KubernetesAPIService,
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
            "config_maps",
            "secrets",
            "runtime_classes",
            "priority_classes",
            "pod_disruption_budgets",
            "horizontal_pod_autoscalers",
            "webhook_configurations",
            "validating_admission_policies",
            "validating_admission_policy_bindings",
            "api_services",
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
    *,
    maximum_length: int = (
        MAX_EXPRESSION_LENGTH
    ),
) -> str | None:
    if value is None:
        return None

    selected = str(value).strip()

    if not selected:
        return None

    return selected[
        :maximum_length
    ]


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
            if (
                key is not None
                and item is not None
            )
        }
    )


def _safe_keys(
    value: Any,
) -> tuple[str, ...]:
    """Return mapping key names without retaining values."""

    if not isinstance(
        value,
        Mapping,
    ):
        return ()

    return tuple(
        sorted(
            str(key)
            for key
            in list(
                value.keys()
            )[
                :MAX_KEY_COUNT
            ]
        )
    )


def _selector(
    value: Any,
) -> Mapping[str, Any]:
    """Parse safe Kubernetes LabelSelector metadata."""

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
                        str(selected_value)
                        for selected_value
                        in _sequence(
                            item.get(
                                "values"
                            )
                        )
                        if selected_value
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


def _int_or_string(
    value: Any,
) -> str | int | None:
    if isinstance(
        value,
        bool,
    ):
        return None

    if isinstance(
        value,
        int,
    ):
        return value

    return _text(value)


# ---------------------------------------------------------------------------
# ConfigMap and Secret
# ---------------------------------------------------------------------------

def config_map_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesConfigMap | None:
    """Parse ConfigMap metadata without values."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace
        is None
    ):
        return None

    return KubernetesConfigMap(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        immutable=_boolean(
            value.get(
                "immutable"
            )
        ),
        data_keys=_safe_keys(
            value.get("data")
        ),
        binary_data_keys=_safe_keys(
            value.get(
                "binaryData"
            )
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


def secret_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesSecretMetadata | None:
    """Parse Secret metadata without Secret content."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace
        is None
    ):
        return None

    return KubernetesSecretMetadata(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        secret_type=_text(
            value.get("type")
        ),
        immutable=_boolean(
            value.get(
                "immutable"
            )
        ),
        data_keys=_safe_keys(
            value.get("data")
        ),
        string_data_keys=_safe_keys(
            value.get(
                "stringData"
            )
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
# RuntimeClass
# ---------------------------------------------------------------------------

def runtime_class_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesRuntimeClass | None:
    """Parse RuntimeClass."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    handler = _text(
        value.get("handler")
    )

    if handler is None:
        return None

    overhead = _mapping(
        value.get("overhead")
    )

    scheduling = _mapping(
        value.get(
            "scheduling"
        )
    )

    tolerations: list[
        Mapping[str, Any]
    ] = []

    for item in _sequence(
        scheduling.get(
            "tolerations"
        )
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        tolerations.append(
            MappingProxyType(
                {
                    "key": _text(
                        item.get("key")
                    ),
                    "operator": _text(
                        item.get(
                            "operator"
                        )
                    ),
                    "value": _text(
                        item.get("value")
                    ),
                    "effect": _text(
                        item.get("effect")
                    ),
                    "toleration_seconds": (
                        _integer(
                            item.get(
                                "tolerationSeconds"
                            )
                        )
                    ),
                }
            )
        )

    return KubernetesRuntimeClass(
        name=metadata.name,
        uid=metadata.uid,
        handler=handler,
        overhead=_string_mapping(
            overhead.get(
                "podFixed"
            )
        ),
        scheduling_node_selector=(
            _string_mapping(
                scheduling.get(
                    "nodeSelector"
                )
            )
        ),
        scheduling_tolerations=tuple(
            tolerations
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# PriorityClass
# ---------------------------------------------------------------------------

def priority_class_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesPriorityClass | None:
    """Parse PriorityClass."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    priority = _integer(
        value.get("value")
    )

    if priority is None:
        return None

    return KubernetesPriorityClass(
        name=metadata.name,
        uid=metadata.uid,
        value=priority,
        global_default=bool(
            value.get(
                "globalDefault",
                False,
            )
        ),
        preemption_policy=_text(
            value.get(
                "preemptionPolicy"
            )
        ),
        description=_text(
            value.get(
                "description"
            )
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# PodDisruptionBudget
# ---------------------------------------------------------------------------

def pod_disruption_budget_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesPodDisruptionBudget | None:
    """Parse policy/v1 PodDisruptionBudget."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace
        is None
    ):
        return None

    spec = _mapping(
        value.get("spec")
    )

    status = _mapping(
        value.get("status")
    )

    return KubernetesPodDisruptionBudget(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        selector=_selector(
            spec.get("selector")
        ),
        min_available=_int_or_string(
            spec.get(
                "minAvailable"
            )
        ),
        max_unavailable=_int_or_string(
            spec.get(
                "maxUnavailable"
            )
        ),
        unhealthy_pod_eviction_policy=_text(
            spec.get(
                "unhealthyPodEvictionPolicy"
            )
        ),
        current_healthy=_integer(
            status.get(
                "currentHealthy"
            )
        ),
        desired_healthy=_integer(
            status.get(
                "desiredHealthy"
            )
        ),
        disruptions_allowed=_integer(
            status.get(
                "disruptionsAllowed"
            )
        ),
        expected_pods=_integer(
            status.get(
                "expectedPods"
            )
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# HPA
# ---------------------------------------------------------------------------

def horizontal_pod_autoscaler_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesHorizontalPodAutoscaler | None:
    """Parse autoscaling/v2 HPA."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace
        is None
    ):
        return None

    spec = _mapping(
        value.get("spec")
    )

    status = _mapping(
        value.get("status")
    )

    target = _mapping(
        spec.get(
            "scaleTargetRef"
        )
    )

    api_version = _text(
        target.get(
            "apiVersion"
        )
    )

    kind = _text(
        target.get("kind")
    )

    target_name = _text(
        target.get("name")
    )

    max_replicas = _integer(
        spec.get(
            "maxReplicas"
        )
    )

    if (
        api_version is None
        or kind is None
        or target_name is None
        or max_replicas is None
    ):
        return None

    metric_types = tuple(
        selected
        for selected
        in (
            _text(
                item.get("type")
            )
            for item
            in _sequence(
                spec.get("metrics")
            )
            if isinstance(
                item,
                Mapping,
            )
        )
        if selected
    )

    behavior = _mapping(
        spec.get("behavior")
    )

    # Keep behavior policy metadata, not arbitrary metric payloads.
    safe_behavior: dict[
        str,
        Any
    ] = {}

    for direction in (
        "scaleUp",
        "scaleDown",
    ):
        selected = _mapping(
            behavior.get(direction)
        )

        if not selected:
            continue

        safe_behavior[
            direction
        ] = {
            "stabilization_window_seconds": (
                _integer(
                    selected.get(
                        "stabilizationWindowSeconds"
                    )
                )
            ),
            "select_policy": _text(
                selected.get(
                    "selectPolicy"
                )
            ),
            "policies": tuple(
                {
                    "type": _text(
                        policy.get("type")
                    ),
                    "value": _integer(
                        policy.get("value")
                    ),
                    "period_seconds": (
                        _integer(
                            policy.get(
                                "periodSeconds"
                            )
                        )
                    ),
                }
                for policy
                in _sequence(
                    selected.get(
                        "policies"
                    )
                )
                if isinstance(
                    policy,
                    Mapping,
                )
            ),
        }

    return KubernetesHorizontalPodAutoscaler(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        scale_target_api_version=(
            api_version
        ),
        scale_target_kind=kind,
        scale_target_name=(
            target_name
        ),
        min_replicas=_integer(
            spec.get(
                "minReplicas"
            )
        ),
        max_replicas=(
            max_replicas
        ),
        current_replicas=_integer(
            status.get(
                "currentReplicas"
            )
        ),
        desired_replicas=_integer(
            status.get(
                "desiredReplicas"
            )
        ),
        metric_types=(
            metric_types
        ),
        behavior=safe_behavior,
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Admission webhooks
# ---------------------------------------------------------------------------

def _webhook_rules(
    value: Any,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Parse admission rule metadata."""

    output: list[
        Mapping[str, Any]
    ] = []

    for rule in _sequence(value):
        if not isinstance(
            rule,
            Mapping,
        ):
            continue

        output.append(
            MappingProxyType(
                {
                    "operations": tuple(
                        str(item)
                        for item
                        in _sequence(
                            rule.get(
                                "operations"
                            )
                        )
                        if item
                        is not None
                    ),
                    "api_groups": tuple(
                        str(item)
                        for item
                        in _sequence(
                            rule.get(
                                "apiGroups"
                            )
                        )
                        if item
                        is not None
                    ),
                    "api_versions": tuple(
                        str(item)
                        for item
                        in _sequence(
                            rule.get(
                                "apiVersions"
                            )
                        )
                        if item
                        is not None
                    ),
                    "resources": tuple(
                        str(item)
                        for item
                        in _sequence(
                            rule.get(
                                "resources"
                            )
                        )
                        if item
                        is not None
                    ),
                    "scope": _text(
                        rule.get("scope")
                    ),
                }
            )
        )

    return tuple(output)


def _webhook_from_object(
    value: Mapping[str, Any],
) -> KubernetesWebhook | None:
    """Parse one webhook safely."""

    name = _text(
        value.get("name")
    )

    if name is None:
        return None

    client_config = _mapping(
        value.get(
            "clientConfig"
        )
    )

    service = _mapping(
        client_config.get(
            "service"
        )
    )

    raw_url = _text(
        client_config.get("url")
    )

    url_host = None

    if raw_url:
        # Keep only the authority/host-like component, never query/userinfo.
        selected = raw_url.split(
            "://",
            1,
        )[-1]

        selected = selected.split(
            "/",
            1,
        )[0]

        selected = selected.rsplit(
            "@",
            1,
        )[-1]

        url_host = selected[
            :4096
        ]

    ca_bundle = client_config.get(
        "caBundle"
    )

    ca_bundle_length = (
        len(str(ca_bundle))
        if ca_bundle
        is not None
        else 0
    )

    return KubernetesWebhook(
        name=name,
        failure_policy=_text(
            value.get(
                "failurePolicy"
            )
        ),
        match_policy=_text(
            value.get(
                "matchPolicy"
            )
        ),
        side_effects=_text(
            value.get(
                "sideEffects"
            )
        ),
        timeout_seconds=_integer(
            value.get(
                "timeoutSeconds"
            )
        ),
        admission_review_versions=tuple(
            str(item)
            for item
            in _sequence(
                value.get(
                    "admissionReviewVersions"
                )
            )
            if item
            is not None
        ),
        service_name=_text(
            service.get("name")
        ),
        service_namespace=_text(
            service.get(
                "namespace"
            )
        ),
        service_path=_text(
            service.get("path")
        ),
        service_port=_integer(
            service.get("port")
        ),
        url_host=url_host,
        ca_bundle_present=(
            ca_bundle_length > 0
        ),
        ca_bundle_encoded_length=(
            ca_bundle_length
        ),
        rules=_webhook_rules(
            value.get("rules")
        ),
        namespace_selector=dict(
            _selector(
                value.get(
                    "namespaceSelector"
                )
            )
        ),
        object_selector=dict(
            _selector(
                value.get(
                    "objectSelector"
                )
            )
        ),
    )


def webhook_configuration_from_object(
    value: Mapping[str, Any],
    *,
    mutating: bool,
    observed_at: Any | None = None,
) -> KubernetesWebhookConfiguration | None:
    """Parse admission webhook configuration."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    webhooks: list[
        KubernetesWebhook
    ] = []

    for item in _sequence(
        value.get("webhooks")
    )[
        :MAX_WEBHOOK_COUNT
    ]:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        webhook = (
            _webhook_from_object(
                item
            )
        )

        if webhook is not None:
            webhooks.append(
                webhook
            )

    return KubernetesWebhookConfiguration(
        name=metadata.name,
        uid=metadata.uid,
        kubernetes_kind=(
            "MutatingWebhookConfiguration"
            if mutating
            else "ValidatingWebhookConfiguration"
        ),
        resource_kind=(
            KubernetesResourceKind.MUTATING_WEBHOOK_CONFIGURATION
            if mutating
            else KubernetesResourceKind.VALIDATING_WEBHOOK_CONFIGURATION
        ),
        webhooks=tuple(
            webhooks
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# ValidatingAdmissionPolicy
# ---------------------------------------------------------------------------

def validating_admission_policy_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesValidatingAdmissionPolicy | None:
    """Parse ValidatingAdmissionPolicy safely."""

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

    validations = tuple(
        expression
        for expression
        in (
            _text(
                item.get(
                    "expression"
                )
            )
            for item
            in _sequence(
                spec.get(
                    "validations"
                )
            )[
                :MAX_EXPRESSION_COUNT
            ]
            if isinstance(
                item,
                Mapping,
            )
        )
        if expression
    )

    audit_annotation_keys = tuple(
        selected
        for selected
        in (
            _text(
                item.get("key")
            )
            for item
            in _sequence(
                spec.get(
                    "auditAnnotations"
                )
            )[
                :MAX_EXPRESSION_COUNT
            ]
            if isinstance(
                item,
                Mapping,
            )
        )
        if selected
    )

    variable_names = tuple(
        selected
        for selected
        in (
            _text(
                item.get("name")
            )
            for item
            in _sequence(
                spec.get(
                    "variables"
                )
            )[
                :MAX_EXPRESSION_COUNT
            ]
            if isinstance(
                item,
                Mapping,
            )
        )
        if selected
    )

    return KubernetesValidatingAdmissionPolicy(
        name=metadata.name,
        uid=metadata.uid,
        failure_policy=_text(
            spec.get(
                "failurePolicy"
            )
        ),
        match_constraints=dict(
            _mapping(
                spec.get(
                    "matchConstraints"
                )
            )
        ),
        validation_expressions=(
            validations
        ),
        audit_annotation_keys=(
            audit_annotation_keys
        ),
        variable_names=(
            variable_names
        ),
        observed_at=observed_at,
    )


def validating_admission_policy_binding_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesValidatingAdmissionPolicyBinding | None:
    """Parse ValidatingAdmissionPolicyBinding."""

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

    policy_name = _text(
        spec.get(
            "policyName"
        )
    )

    if policy_name is None:
        return None

    return KubernetesValidatingAdmissionPolicyBinding(
        name=metadata.name,
        uid=metadata.uid,
        policy_name=policy_name,
        validation_actions=tuple(
            str(item)
            for item
            in _sequence(
                spec.get(
                    "validationActions"
                )
            )
            if item
            is not None
        ),
        match_resources=dict(
            _mapping(
                spec.get(
                    "matchResources"
                )
            )
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# APIService
# ---------------------------------------------------------------------------

def api_service_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesAPIService | None:
    """Parse apiregistration.k8s.io APIService."""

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

    service = _mapping(
        spec.get("service")
    )

    available: bool | None = None
    reason: str | None = None

    for condition in _sequence(
        status.get(
            "conditions"
        )
    ):
        if not isinstance(
            condition,
            Mapping,
        ):
            continue

        if (
            _text(
                condition.get(
                    "type"
                )
            )
            != "Available"
        ):
            continue

        selected_status = _text(
            condition.get(
                "status"
            )
        )

        if selected_status:
            available = (
                selected_status.lower()
                == "true"
            )

        reason = _text(
            condition.get(
                "reason"
            )
        )

        break

    ca_bundle = spec.get(
        "caBundle"
    )

    ca_length = (
        len(str(ca_bundle))
        if ca_bundle
        is not None
        else 0
    )

    return KubernetesAPIService(
        name=metadata.name,
        uid=metadata.uid,
        group=_text(
            spec.get("group")
        ),
        version=_text(
            spec.get("version")
        ),
        group_priority_minimum=(
            _integer(
                spec.get(
                    "groupPriorityMinimum"
                )
            )
        ),
        version_priority=_integer(
            spec.get(
                "versionPriority"
            )
        ),
        service_namespace=_text(
            service.get(
                "namespace"
            )
        ),
        service_name=_text(
            service.get("name")
        ),
        service_port=_integer(
            service.get("port")
        ),
        insecure_skip_tls_verify=bool(
            spec.get(
                "insecureSkipTLSVerify",
                False,
            )
        ),
        ca_bundle_present=(
            ca_length > 0
        ),
        ca_bundle_encoded_length=(
            ca_length
        ),
        available=available,
        availability_reason=(
            reason
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Resource IDs
# ---------------------------------------------------------------------------

def config_map_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="ConfigMap",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def secret_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="Secret",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def runtime_class_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "node.k8s.io/v1"
        ),
        kind="RuntimeClass",
        name=name,
        uid=uid,
    )


def priority_class_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "scheduling.k8s.io/v1"
        ),
        kind="PriorityClass",
        name=name,
        uid=uid,
    )


def pod_disruption_budget_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="policy/v1",
        kind=(
            "PodDisruptionBudget"
        ),
        namespace=namespace,
        name=name,
        uid=uid,
    )


def hpa_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "autoscaling/v2"
        ),
        kind=(
            "HorizontalPodAutoscaler"
        ),
        namespace=namespace,
        name=name,
        uid=uid,
    )


def webhook_configuration_resource_id(
    cluster_id: str,
    kind: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "admissionregistration.k8s.io/v1"
        ),
        kind=kind,
        name=name,
        uid=uid,
    )


def validating_admission_policy_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "admissionregistration.k8s.io/v1"
        ),
        kind=(
            "ValidatingAdmissionPolicy"
        ),
        name=name,
        uid=uid,
    )


def validating_admission_policy_binding_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "admissionregistration.k8s.io/v1"
        ),
        kind=(
            "ValidatingAdmissionPolicyBinding"
        ),
        name=name,
        uid=uid,
    )


def api_service_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "apiregistration.k8s.io/v1"
        ),
        kind="APIService",
        name=name,
        uid=uid,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def config_map_resource(
    cluster: KubernetesClusterIdentity,
    config_map: KubernetesConfigMap,
) -> KubernetesResource:
    """Build safe ConfigMap resource."""

    return KubernetesResource(
        resource_id=(
            config_map_resource_id(
                cluster.cluster_id,
                config_map.namespace,
                config_map.name,
                uid=config_map.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.CONFIG_MAP
        ),
        name=config_map.name,
        namespace=(
            config_map.namespace
        ),
        uid=config_map.uid,
        api_version="v1",
        kubernetes_kind=(
            "ConfigMap"
        ),
        state=(
            KubernetesState.DELETING
            if config_map.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            config_map.creation_timestamp
        ),
        deletion_timestamp=(
            config_map.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                config_map.namespace,
            )
        ),
        labels=config_map.labels,
        annotations=(
            config_map.annotations
        ),
        attributes={
            "immutable": (
                config_map.immutable
            ),
            "data_keys": (
                config_map.data_keys
            ),
            "data_key_count": (
                len(
                    config_map.data_keys
                )
            ),
            "binary_data_keys": (
                config_map.binary_data_keys
            ),
            "binary_data_key_count": (
                len(
                    config_map.binary_data_keys
                )
            ),
            "values_collected": False,
        },
        observed_at=(
            config_map.observed_at
        ),
    )


def secret_resource(
    cluster: KubernetesClusterIdentity,
    secret: KubernetesSecretMetadata,
) -> KubernetesResource:
    """Build Secret metadata resource."""

    return KubernetesResource(
        resource_id=(
            secret_resource_id(
                cluster.cluster_id,
                secret.namespace,
                secret.name,
                uid=secret.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.SECRET
        ),
        name=secret.name,
        namespace=secret.namespace,
        uid=secret.uid,
        api_version="v1",
        kubernetes_kind="Secret",
        state=(
            KubernetesState.DELETING
            if secret.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            secret.creation_timestamp
        ),
        deletion_timestamp=(
            secret.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                secret.namespace,
            )
        ),
        labels=secret.labels,
        annotations=(
            secret.annotations
        ),
        attributes={
            "type": (
                secret.secret_type
            ),
            "immutable": (
                secret.immutable
            ),
            "data_keys": (
                secret.data_keys
            ),
            "data_key_count": (
                len(
                    secret.data_keys
                )
            ),
            "string_data_keys": (
                secret.string_data_keys
            ),
            "string_data_key_count": (
                len(
                    secret.string_data_keys
                )
            ),
            "values_collected": False,
        },
        observed_at=(
            secret.observed_at
        ),
    )


def _generic_resource(
    *,
    cluster: KubernetesClusterIdentity,
    resource_id: str,
    kind: KubernetesResourceKind,
    name: str,
    api_version: str,
    kubernetes_kind: str,
    observed_at: Any,
    namespace: str | None = None,
    uid: str | None = None,
    attributes: Mapping[
        str,
        Any,
    ] | None = None,
) -> KubernetesResource:
    """Build a compact configuration resource."""

    return KubernetesResource(
        resource_id=resource_id,
        cluster_id=(
            cluster.cluster_id
        ),
        kind=kind,
        name=name,
        namespace=namespace,
        uid=uid,
        api_version=api_version,
        kubernetes_kind=(
            kubernetes_kind
        ),
        state=(
            KubernetesState.ACTIVE
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
            if namespace
            else KubernetesResourceScope.CLUSTER
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                namespace,
            )
            if namespace
            else cluster_resource_id(
                cluster.cluster_id
            )
        ),
        attributes=dict(
            attributes or {}
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def config_relationships(
    cluster: KubernetesClusterIdentity,
    *,
    hpas: tuple[
        KubernetesHorizontalPodAutoscaler,
        ...
    ],
    webhooks: tuple[
        KubernetesWebhookConfiguration,
        ...
    ],
    policy_bindings: tuple[
        KubernetesValidatingAdmissionPolicyBinding,
        ...
    ],
    api_services: tuple[
        KubernetesAPIService,
        ...
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build configuration topology."""

    output: list[
        KubernetesRelationship
    ] = []

    for hpa in hpas:
        hpa_id = hpa_resource_id(
            cluster.cluster_id,
            hpa.namespace,
            hpa.name,
            uid=hpa.uid,
        )

        target_id = (
            kubernetes_resource_id(
                cluster_id=(
                    cluster.cluster_id
                ),
                api_version=(
                    hpa.scale_target_api_version
                ),
                kind=(
                    hpa.scale_target_kind
                ),
                namespace=(
                    hpa.namespace
                ),
                name=(
                    hpa.scale_target_name
                ),
            )
        )

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    hpa_id
                ),
                target_resource_id=(
                    target_id
                ),
                relationship=(
                    KubernetesRelationshipType.TARGETS
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    hpa.observed_at
                ),
                attributes={
                    "relationship_role": (
                        "scale_target"
                    ),
                },
            )
        )

    for configuration in webhooks:
        configuration_id = (
            webhook_configuration_resource_id(
                cluster.cluster_id,
                configuration.kubernetes_kind,
                configuration.name,
                uid=configuration.uid,
            )
        )

        for webhook in (
            configuration.webhooks
        ):
            if (
                webhook.service_name
                and webhook.service_namespace
            ):
                output.append(
                    KubernetesRelationship(
                        source_resource_id=(
                            configuration_id
                        ),
                        target_resource_id=(
                            kubernetes_resource_id(
                                cluster_id=(
                                    cluster.cluster_id
                                ),
                                api_version="v1",
                                kind="Service",
                                namespace=(
                                    webhook.service_namespace
                                ),
                                name=(
                                    webhook.service_name
                                ),
                            )
                        ),
                        relationship=(
                            KubernetesRelationshipType.USES
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        observed_at=(
                            configuration.observed_at
                        ),
                        attributes={
                            "usage_type": (
                                "admission_webhook"
                            ),
                            "webhook": (
                                webhook.name
                            ),
                        },
                    )
                )

    for binding in policy_bindings:
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    validating_admission_policy_binding_resource_id(
                        cluster.cluster_id,
                        binding.name,
                        uid=binding.uid,
                    )
                ),
                target_resource_id=(
                    validating_admission_policy_resource_id(
                        cluster.cluster_id,
                        binding.policy_name,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.USES
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    binding.observed_at
                ),
                attributes={
                    "usage_type": (
                        "admission_policy"
                    ),
                },
            )
        )

    for api_service in (
        api_services
    ):
        if (
            api_service.service_name
            and api_service.service_namespace
        ):
            output.append(
                KubernetesRelationship(
                    source_resource_id=(
                        api_service_resource_id(
                            cluster.cluster_id,
                            api_service.name,
                            uid=api_service.uid,
                        )
                    ),
                    target_resource_id=(
                        kubernetes_resource_id(
                            cluster_id=(
                                cluster.cluster_id
                            ),
                            api_version="v1",
                            kind="Service",
                            namespace=(
                                api_service.service_namespace
                            ),
                            name=(
                                api_service.service_name
                            ),
                        )
                    ),
                    relationship=(
                        KubernetesRelationshipType.USES
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        api_service.observed_at
                    ),
                    attributes={
                        "usage_type": (
                            "aggregated_api_backend"
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Collection API definitions
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class _ConfigAPI:
    group: str
    resource: str
    required: bool = False


_CONFIG_APIS = (
    _ConfigAPI(
        group="",
        resource="configmaps",
    ),
    _ConfigAPI(
        group="",
        resource="secrets",
    ),
    _ConfigAPI(
        group="node.k8s.io",
        resource="runtimeclasses",
    ),
    _ConfigAPI(
        group="scheduling.k8s.io",
        resource="priorityclasses",
    ),
    _ConfigAPI(
        group="policy",
        resource=(
            "poddisruptionbudgets"
        ),
    ),
    _ConfigAPI(
        group="autoscaling",
        resource=(
            "horizontalpodautoscalers"
        ),
    ),
    _ConfigAPI(
        group=(
            "admissionregistration.k8s.io"
        ),
        resource=(
            "mutatingwebhookconfigurations"
        ),
    ),
    _ConfigAPI(
        group=(
            "admissionregistration.k8s.io"
        ),
        resource=(
            "validatingwebhookconfigurations"
        ),
    ),
    _ConfigAPI(
        group=(
            "admissionregistration.k8s.io"
        ),
        resource=(
            "validatingadmissionpolicies"
        ),
    ),
    _ConfigAPI(
        group=(
            "admissionregistration.k8s.io"
        ),
        resource=(
            "validatingadmissionpolicybindings"
        ),
    ),
    _ConfigAPI(
        group=(
            "apiregistration.k8s.io"
        ),
        resource="apiservices",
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
    """Collect discovered configuration APIs."""

    results: dict[
        str,
        KubernetesListResult
    ] = {}

    issues: list[
        KubernetesCollectorIssue
    ] = []

    for api in _CONFIG_APIS:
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
                        KubernetesDomain.CONFIG
                    ),
                    code=(
                        api.resource
                        + "_api_not_discovered"
                    ),
                    message=(
                        "The Kubernetes "
                        + api.resource
                        + " API was not present "
                        "in discovery."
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
                    KubernetesDomain.CONFIG
                ),
            )
        )

    return (
        MappingProxyType(results),
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_config_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesConfigCollection:
    """Collect safe Kubernetes configuration inventory."""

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
            if result
            is not None
            else ()
        )

    config_maps = tuple(
        selected
        for item in items(
            "",
            "configmaps",
        )
        if (
            selected
            := config_map_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    secrets = tuple(
        selected
        for item in items(
            "",
            "secrets",
        )
        if (
            selected
            := secret_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    runtime_classes = tuple(
        selected
        for item in items(
            "node.k8s.io",
            "runtimeclasses",
        )
        if (
            selected
            := runtime_class_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    priority_classes = tuple(
        selected
        for item in items(
            "scheduling.k8s.io",
            "priorityclasses",
        )
        if (
            selected
            := priority_class_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    pdbs = tuple(
        selected
        for item in items(
            "policy",
            "poddisruptionbudgets",
        )
        if (
            selected
            := pod_disruption_budget_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    hpas = tuple(
        selected
        for item in items(
            "autoscaling",
            "horizontalpodautoscalers",
        )
        if (
            selected
            := horizontal_pod_autoscaler_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    mutating_webhooks = tuple(
        selected
        for item in items(
            "admissionregistration.k8s.io",
            "mutatingwebhookconfigurations",
        )
        if (
            selected
            := webhook_configuration_from_object(
                item,
                mutating=True,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    validating_webhooks = tuple(
        selected
        for item in items(
            "admissionregistration.k8s.io",
            "validatingwebhookconfigurations",
        )
        if (
            selected
            := webhook_configuration_from_object(
                item,
                mutating=False,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    webhooks = (
        *mutating_webhooks,
        *validating_webhooks,
    )

    policies = tuple(
        selected
        for item in items(
            "admissionregistration.k8s.io",
            "validatingadmissionpolicies",
        )
        if (
            selected
            := validating_admission_policy_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    policy_bindings = tuple(
        selected
        for item in items(
            "admissionregistration.k8s.io",
            "validatingadmissionpolicybindings",
        )
        if (
            selected
            := validating_admission_policy_binding_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    api_services = tuple(
        selected
        for item in items(
            "apiregistration.k8s.io",
            "apiservices",
        )
        if (
            selected
            := api_service_from_object(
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
        config_map_resource(
            cluster,
            item,
        )
        for item
        in config_maps
    )

    resources.extend(
        secret_resource(
            cluster,
            item,
        )
        for item
        in secrets
    )

    for item in runtime_classes:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    runtime_class_resource_id(
                        cluster.cluster_id,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.RUNTIME_CLASS
                ),
                name=item.name,
                uid=item.uid,
                api_version=(
                    "node.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "RuntimeClass"
                ),
                attributes={
                    "handler": (
                        item.handler
                    ),
                    "overhead": dict(
                        item.overhead
                    ),
                    "scheduling_node_selector": dict(
                        item.scheduling_node_selector
                    ),
                    "scheduling_tolerations": tuple(
                        dict(selected)
                        for selected
                        in item.scheduling_tolerations
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in priority_classes:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    priority_class_resource_id(
                        cluster.cluster_id,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.PRIORITY_CLASS
                ),
                name=item.name,
                uid=item.uid,
                api_version=(
                    "scheduling.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "PriorityClass"
                ),
                attributes={
                    "value": item.value,
                    "global_default": (
                        item.global_default
                    ),
                    "preemption_policy": (
                        item.preemption_policy
                    ),
                    "description": (
                        item.description
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in pdbs:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    pod_disruption_budget_resource_id(
                        cluster.cluster_id,
                        item.namespace,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.POD_DISRUPTION_BUDGET
                ),
                name=item.name,
                namespace=(
                    item.namespace
                ),
                uid=item.uid,
                api_version="policy/v1",
                kubernetes_kind=(
                    "PodDisruptionBudget"
                ),
                attributes={
                    "selector": dict(
                        item.selector
                    ),
                    "min_available": (
                        item.min_available
                    ),
                    "max_unavailable": (
                        item.max_unavailable
                    ),
                    "unhealthy_pod_eviction_policy": (
                        item.unhealthy_pod_eviction_policy
                    ),
                    "current_healthy": (
                        item.current_healthy
                    ),
                    "desired_healthy": (
                        item.desired_healthy
                    ),
                    "disruptions_allowed": (
                        item.disruptions_allowed
                    ),
                    "expected_pods": (
                        item.expected_pods
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in hpas:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    hpa_resource_id(
                        cluster.cluster_id,
                        item.namespace,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.HORIZONTAL_POD_AUTOSCALER
                ),
                name=item.name,
                namespace=(
                    item.namespace
                ),
                uid=item.uid,
                api_version=(
                    "autoscaling/v2"
                ),
                kubernetes_kind=(
                    "HorizontalPodAutoscaler"
                ),
                attributes={
                    "scale_target_api_version": (
                        item.scale_target_api_version
                    ),
                    "scale_target_kind": (
                        item.scale_target_kind
                    ),
                    "scale_target_name": (
                        item.scale_target_name
                    ),
                    "min_replicas": (
                        item.min_replicas
                    ),
                    "max_replicas": (
                        item.max_replicas
                    ),
                    "current_replicas": (
                        item.current_replicas
                    ),
                    "desired_replicas": (
                        item.desired_replicas
                    ),
                    "metric_types": (
                        item.metric_types
                    ),
                    "behavior": dict(
                        item.behavior
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in webhooks:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    webhook_configuration_resource_id(
                        cluster.cluster_id,
                        item.kubernetes_kind,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=item.resource_kind,
                name=item.name,
                uid=item.uid,
                api_version=(
                    "admissionregistration.k8s.io/v1"
                ),
                kubernetes_kind=(
                    item.kubernetes_kind
                ),
                attributes={
                    "webhook_count": (
                        len(
                            item.webhooks
                        )
                    ),
                    "webhooks": tuple(
                        {
                            "name": (
                                webhook.name
                            ),
                            "failure_policy": (
                                webhook.failure_policy
                            ),
                            "match_policy": (
                                webhook.match_policy
                            ),
                            "side_effects": (
                                webhook.side_effects
                            ),
                            "timeout_seconds": (
                                webhook.timeout_seconds
                            ),
                            "admission_review_versions": (
                                webhook.admission_review_versions
                            ),
                            "service_name": (
                                webhook.service_name
                            ),
                            "service_namespace": (
                                webhook.service_namespace
                            ),
                            "service_path": (
                                webhook.service_path
                            ),
                            "service_port": (
                                webhook.service_port
                            ),
                            "url_host": (
                                webhook.url_host
                            ),
                            "ca_bundle_present": (
                                webhook.ca_bundle_present
                            ),
                            "ca_bundle_encoded_length": (
                                webhook.ca_bundle_encoded_length
                            ),
                            "rules": tuple(
                                dict(rule)
                                for rule
                                in webhook.rules
                            ),
                            "namespace_selector": dict(
                                webhook.namespace_selector
                            ),
                            "object_selector": dict(
                                webhook.object_selector
                            ),
                        }
                        for webhook
                        in item.webhooks
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in policies:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    validating_admission_policy_resource_id(
                        cluster.cluster_id,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.VALIDATING_ADMISSION_POLICY
                ),
                name=item.name,
                uid=item.uid,
                api_version=(
                    "admissionregistration.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "ValidatingAdmissionPolicy"
                ),
                attributes={
                    "failure_policy": (
                        item.failure_policy
                    ),
                    "match_constraints": dict(
                        item.match_constraints
                    ),
                    "validation_expressions": (
                        item.validation_expressions
                    ),
                    "audit_annotation_keys": (
                        item.audit_annotation_keys
                    ),
                    "variable_names": (
                        item.variable_names
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in policy_bindings:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    validating_admission_policy_binding_resource_id(
                        cluster.cluster_id,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.VALIDATING_ADMISSION_POLICY_BINDING
                ),
                name=item.name,
                uid=item.uid,
                api_version=(
                    "admissionregistration.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "ValidatingAdmissionPolicyBinding"
                ),
                attributes={
                    "policy_name": (
                        item.policy_name
                    ),
                    "validation_actions": (
                        item.validation_actions
                    ),
                    "match_resources": dict(
                        item.match_resources
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    for item in api_services:
        resources.append(
            _generic_resource(
                cluster=cluster,
                resource_id=(
                    api_service_resource_id(
                        cluster.cluster_id,
                        item.name,
                        uid=item.uid,
                    )
                ),
                kind=(
                    KubernetesResourceKind.API_SERVICE
                ),
                name=item.name,
                uid=item.uid,
                api_version=(
                    "apiregistration.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "APIService"
                ),
                attributes={
                    "group": item.group,
                    "version": (
                        item.version
                    ),
                    "group_priority_minimum": (
                        item.group_priority_minimum
                    ),
                    "version_priority": (
                        item.version_priority
                    ),
                    "service_namespace": (
                        item.service_namespace
                    ),
                    "service_name": (
                        item.service_name
                    ),
                    "service_port": (
                        item.service_port
                    ),
                    "insecure_skip_tls_verify": (
                        item.insecure_skip_tls_verify
                    ),
                    "ca_bundle_present": (
                        item.ca_bundle_present
                    ),
                    "ca_bundle_encoded_length": (
                        item.ca_bundle_encoded_length
                    ),
                    "available": (
                        item.available
                    ),
                    "availability_reason": (
                        item.availability_reason
                    ),
                },
                observed_at=(
                    item.observed_at
                ),
            )
        )

    relationships = (
        config_relationships(
            cluster,
            hpas=hpas,
            webhooks=webhooks,
            policy_bindings=(
                policy_bindings
            ),
            api_services=(
                api_services
            ),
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
        == len(_CONFIG_APIS)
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

    unavailable_api_services = tuple(
        item
        for item
        in api_services
        if item.available
        is False
    )

    insecure_api_services = tuple(
        item
        for item
        in api_services
        if (
            item.insecure_skip_tls_verify
        )
    )

    fail_open_webhooks = tuple(
        (
            configuration,
            webhook,
        )
        for configuration
        in webhooks
        for webhook
        in configuration.webhooks
        if webhook.failure_policy
        == "Ignore"
    )

    webhook_urls = tuple(
        (
            configuration,
            webhook,
        )
        for configuration
        in webhooks
        for webhook
        in configuration.webhooks
        if webhook.url_host
    )

    if unavailable_api_services:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONFIG
                ),
                code=(
                    "api_services_unavailable"
                ),
                message=(
                    f"{len(unavailable_api_services)} "
                    "APIService(s) report Available=False."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=(
                    observed_at
                ),
                attributes={
                    "api_services": tuple(
                        {
                            "name": (
                                item.name
                            ),
                            "reason": (
                                item.availability_reason
                            ),
                        }
                        for item
                        in unavailable_api_services[
                            :1000
                        ]
                    ),
                },
            )
        )

    if insecure_api_services:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONFIG
                ),
                code=(
                    "api_services_skip_tls_verification"
                ),
                message=(
                    f"{len(insecure_api_services)} "
                    "APIService(s) disable upstream "
                    "TLS certificate verification."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=(
                    observed_at
                ),
                attributes={
                    "api_services": tuple(
                        item.name
                        for item
                        in insecure_api_services[
                            :1000
                        ]
                    ),
                },
            )
        )

    if fail_open_webhooks:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONFIG
                ),
                code=(
                    "admission_webhooks_fail_open"
                ),
                message=(
                    f"{len(fail_open_webhooks)} admission "
                    "webhook(s) use failurePolicy=Ignore."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=(
                    observed_at
                ),
                attributes={
                    "webhooks": tuple(
                        {
                            "configuration": (
                                configuration.name
                            ),
                            "webhook": (
                                webhook.name
                            ),
                        }
                        for (
                            configuration,
                            webhook,
                        )
                        in fail_open_webhooks[
                            :1000
                        ]
                    ),
                },
            )
        )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    metrics = (
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.configmaps"
            ),
            value=float(
                len(config_maps)
            ),
            unit="{configmap}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.secrets"
            ),
            value=float(
                len(secrets)
            ),
            unit="{secret}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.runtime_classes"
            ),
            value=float(
                len(
                    runtime_classes
                )
            ),
            unit="{runtimeclass}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.priority_classes"
            ),
            value=float(
                len(
                    priority_classes
                )
            ),
            unit="{priorityclass}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.pod_disruption_budgets"
            ),
            value=float(
                len(pdbs)
            ),
            unit="{pdb}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.horizontal_pod_autoscalers"
            ),
            value=float(
                len(hpas)
            ),
            unit="{hpa}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.admission_webhooks"
            ),
            value=float(
                sum(
                    len(
                        item.webhooks
                    )
                    for item
                    in webhooks
                )
            ),
            unit="{webhook}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.config.api_services"
            ),
            value=float(
                len(api_services)
            ),
            unit="{apiservice}",
            timestamp=observed_at,
        ),
    )

    secret_type_counts = Counter(
        secret.secret_type
        or "Opaque"
        for secret
        in secrets
    )

    runtime_handler_counts = Counter(
        item.handler
        for item
        in runtime_classes
    )

    return KubernetesConfigCollection(
        cluster=cluster,
        config_maps=config_maps,
        secrets=secrets,
        runtime_classes=(
            runtime_classes
        ),
        priority_classes=(
            priority_classes
        ),
        pod_disruption_budgets=(
            pdbs
        ),
        horizontal_pod_autoscalers=(
            hpas
        ),
        webhook_configurations=(
            webhooks
        ),
        validating_admission_policies=(
            policies
        ),
        validating_admission_policy_bindings=(
            policy_bindings
        ),
        api_services=api_services,
        resources=tuple(resources),
        relationships=(
            relationships
        ),
        metrics=metrics,
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "config_map_count": (
                len(config_maps)
            ),
            "secret_count": (
                len(secrets)
            ),
            "runtime_class_count": (
                len(
                    runtime_classes
                )
            ),
            "priority_class_count": (
                len(
                    priority_classes
                )
            ),
            "pod_disruption_budget_count": (
                len(pdbs)
            ),
            "horizontal_pod_autoscaler_count": (
                len(hpas)
            ),
            "webhook_configuration_count": (
                len(webhooks)
            ),
            "webhook_count": sum(
                len(item.webhooks)
                for item
                in webhooks
            ),
            "validating_admission_policy_count": (
                len(policies)
            ),
            "validating_admission_policy_binding_count": (
                len(
                    policy_bindings
                )
            ),
            "api_service_count": (
                len(api_services)
            ),
            "unavailable_api_service_count": (
                len(
                    unavailable_api_services
                )
            ),
            "insecure_api_service_count": (
                len(
                    insecure_api_services
                )
            ),
            "fail_open_webhook_count": (
                len(
                    fail_open_webhooks
                )
            ),
            "external_url_webhook_count": (
                len(webhook_urls)
            ),
            "secret_type_counts": dict(
                sorted(
                    secret_type_counts.items()
                )
            ),
            "runtime_handler_counts": dict(
                sorted(
                    runtime_handler_counts.items()
                )
            ),
            "values_collected": False,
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


def collect_config_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect configuration through the shared result contract."""

    collected = collect_config_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.CONFIG,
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
    "KubernetesAPIService",
    "KubernetesConfigCollection",
    "KubernetesConfigMap",
    "KubernetesHorizontalPodAutoscaler",
    "KubernetesPodDisruptionBudget",
    "KubernetesPriorityClass",
    "KubernetesRuntimeClass",
    "KubernetesSecretMetadata",
    "KubernetesValidatingAdmissionPolicy",
    "KubernetesValidatingAdmissionPolicyBinding",
    "KubernetesWebhook",
    "KubernetesWebhookConfiguration",
    "api_service_from_object",
    "api_service_resource_id",
    "collect_config_domain",
    "collect_config_result",
    "config_map_from_object",
    "config_map_resource",
    "config_map_resource_id",
    "config_relationships",
    "horizontal_pod_autoscaler_from_object",
    "hpa_resource_id",
    "pod_disruption_budget_from_object",
    "pod_disruption_budget_resource_id",
    "priority_class_from_object",
    "priority_class_resource_id",
    "runtime_class_from_object",
    "runtime_class_resource_id",
    "secret_from_object",
    "secret_resource",
    "secret_resource_id",
    "validating_admission_policy_binding_from_object",
    "validating_admission_policy_binding_resource_id",
    "validating_admission_policy_from_object",
    "validating_admission_policy_resource_id",
    "webhook_configuration_from_object",
    "webhook_configuration_resource_id",
]
