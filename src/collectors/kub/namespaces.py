"""
Kubernetes Namespace policy and lifecycle collector.

Coverage:

- Namespace identity, phase, labels, annotations, and finalizers
- active and terminating Namespace state
- Pod Security Admission enforce, audit, and warn labels
- ResourceQuota hard limits, current usage, and utilization
- ResourceQuota scope and scope-selector metadata
- LimitRange defaults, requests, minimums, maximums, and ratios
- cluster-to-Namespace relationships
- Namespace-to-ResourceQuota relationships
- Namespace-to-LimitRange relationships
- Namespace and quota metrics
- RBAC-aware partial collection

Security boundary:

This collector does not retrieve Secret values, ConfigMap values, admission
credentials, or workload environment values. Labels and annotations are
filtered by kub/client.py before they reach this collector.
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
    utc_now,
)


# ---------------------------------------------------------------------------
# Pod Security Admission labels
# ---------------------------------------------------------------------------

POD_SECURITY_ENFORCE = (
    "pod-security.kubernetes.io/enforce"
)

POD_SECURITY_ENFORCE_VERSION = (
    "pod-security.kubernetes.io/enforce-version"
)

POD_SECURITY_AUDIT = (
    "pod-security.kubernetes.io/audit"
)

POD_SECURITY_AUDIT_VERSION = (
    "pod-security.kubernetes.io/audit-version"
)

POD_SECURITY_WARN = (
    "pod-security.kubernetes.io/warn"
)

POD_SECURITY_WARN_VERSION = (
    "pod-security.kubernetes.io/warn-version"
)

POD_SECURITY_LEVELS = frozenset(
    {
        "privileged",
        "baseline",
        "restricted",
    }
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodSecurityAdmission:
    """Namespace Pod Security Admission posture."""

    enforce: str | None = None
    enforce_version: str | None = None

    audit: str | None = None
    audit_version: str | None = None

    warn: str | None = None
    warn_version: str | None = None

    @property
    def configured(
        self,
    ) -> bool:
        """Return whether any PSA mode is configured."""

        return any(
            value is not None
            for value in (
                self.enforce,
                self.enforce_version,
                self.audit,
                self.audit_version,
                self.warn,
                self.warn_version,
            )
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNamespace:
    """One Kubernetes Namespace."""

    name: str
    uid: str | None

    phase: str | None
    state: KubernetesState

    finalizers: tuple[str, ...] = ()

    pod_security: KubernetesPodSecurityAdmission = field(
        default_factory=KubernetesPodSecurityAdmission
    )

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    creation_timestamp: Any | None = None
    deletion_timestamp: Any | None = None

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "finalizers",
            tuple(self.finalizers),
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

        object.__setattr__(
            self,
            "owner_references",
            tuple(
                self.owner_references
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesQuotaValue:
    """One ResourceQuota hard/used value."""

    resource_name: str

    hard: str | None = None
    used: str | None = None

    hard_numeric: Decimal | None = None
    used_numeric: Decimal | None = None

    utilization_percent: float | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesResourceQuota:
    """One Kubernetes ResourceQuota."""

    name: str
    namespace: str
    uid: str | None

    scopes: tuple[str, ...] = ()
    scope_selector: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    values: tuple[
        KubernetesQuotaValue,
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

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "scopes",
            tuple(self.scopes),
        )

        object.__setattr__(
            self,
            "scope_selector",
            MappingProxyType(
                dict(
                    self.scope_selector
                )
            ),
        )

        object.__setattr__(
            self,
            "values",
            tuple(self.values),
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

        object.__setattr__(
            self,
            "owner_references",
            tuple(
                self.owner_references
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLimitRangeItem:
    """One LimitRange item."""

    limit_type: str

    default: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    default_request: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    minimum: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    maximum: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    max_limit_request_ratio: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "default",
            "default_request",
            "minimum",
            "maximum",
            "max_limit_request_ratio",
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
class KubernetesLimitRange:
    """One Kubernetes LimitRange."""

    name: str
    namespace: str
    uid: str | None

    limits: tuple[
        KubernetesLimitRangeItem,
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

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "limits",
            tuple(self.limits),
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

        object.__setattr__(
            self,
            "owner_references",
            tuple(
                self.owner_references
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesNamespacesCollection:
    """Detailed Namespace-domain result."""

    cluster: KubernetesClusterIdentity

    namespaces: tuple[
        KubernetesNamespace,
        ...
    ] = ()

    resource_quotas: tuple[
        KubernetesResourceQuota,
        ...
    ] = ()

    limit_ranges: tuple[
        KubernetesLimitRange,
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
            "namespaces",
            "resource_quotas",
            "limit_ranges",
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

    return selected if selected else None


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


def _safe_scope_selector(
    value: Any,
) -> Mapping[str, Any]:
    """Normalize safe ResourceQuota scope-selector metadata."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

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

        expressions.append(
            MappingProxyType(
                {
                    "scope_name": _text(
                        item.get(
                            "scopeName"
                        )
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
                        if selected is not None
                    ),
                }
            )
        )

    return MappingProxyType(
        {
            "match_expressions": tuple(
                expressions
            ),
        }
    )


# ---------------------------------------------------------------------------
# Namespace parsing
# ---------------------------------------------------------------------------

def parse_pod_security_admission(
    labels: Mapping[str, str],
) -> KubernetesPodSecurityAdmission:
    """Parse Pod Security Admission Namespace labels."""

    return KubernetesPodSecurityAdmission(
        enforce=_text(
            labels.get(
                POD_SECURITY_ENFORCE
            )
        ),
        enforce_version=_text(
            labels.get(
                POD_SECURITY_ENFORCE_VERSION
            )
        ),
        audit=_text(
            labels.get(
                POD_SECURITY_AUDIT
            )
        ),
        audit_version=_text(
            labels.get(
                POD_SECURITY_AUDIT_VERSION
            )
        ),
        warn=_text(
            labels.get(
                POD_SECURITY_WARN
            )
        ),
        warn_version=_text(
            labels.get(
                POD_SECURITY_WARN_VERSION
            )
        ),
    )


def namespace_state(
    phase: str | None,
    *,
    deleting: bool = False,
) -> KubernetesState:
    """Normalize Namespace lifecycle state."""

    if deleting:
        return KubernetesState.TERMINATING

    normalized = (
        phase
        or ""
    ).lower()

    return {
        "active":
            KubernetesState.ACTIVE,
        "terminating":
            KubernetesState.TERMINATING,
    }.get(
        normalized,
        KubernetesState.UNKNOWN,
    )


def namespace_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesNamespace | None:
    """Convert one Namespace API object."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    status = _mapping(
        value.get("status")
    )

    phase = _text(
        status.get("phase")
    )

    return KubernetesNamespace(
        name=metadata.name,
        uid=metadata.uid,
        phase=phase,
        state=namespace_state(
            phase,
            deleting=(
                metadata.deletion_timestamp
                is not None
            ),
        ),
        finalizers=(
            metadata.finalizers
        ),
        pod_security=(
            parse_pod_security_admission(
                metadata.labels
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
        owner_references=(
            metadata.owner_references
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# ResourceQuota parsing
# ---------------------------------------------------------------------------

def _quota_values(
    hard: Mapping[str, str],
    used: Mapping[str, str],
) -> tuple[
    KubernetesQuotaValue,
    ...
]:
    """Build normalized quota values."""

    output: list[
        KubernetesQuotaValue
    ] = []

    for resource_name in sorted(
        set(hard)
        | set(used)
    ):
        hard_text = hard.get(
            resource_name
        )

        used_text = used.get(
            resource_name
        )

        hard_numeric = (
            parse_quantity(
                hard_text
            )
            if hard_text is not None
            else None
        )

        used_numeric = (
            parse_quantity(
                used_text
            )
            if used_text is not None
            else None
        )

        utilization: float | None = None

        if (
            hard_numeric is not None
            and hard_numeric > 0
            and used_numeric is not None
        ):
            utilization = float(
                used_numeric
                / hard_numeric
                * Decimal(100)
            )

        output.append(
            KubernetesQuotaValue(
                resource_name=(
                    resource_name
                ),
                hard=hard_text,
                used=used_text,
                hard_numeric=(
                    hard_numeric
                ),
                used_numeric=(
                    used_numeric
                ),
                utilization_percent=(
                    utilization
                ),
            )
        )

    return tuple(output)


def resource_quota_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesResourceQuota | None:
    """Convert one ResourceQuota API object."""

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

    hard = _string_mapping(
        status.get("hard")
        or spec.get("hard")
    )

    used = _string_mapping(
        status.get("used")
    )

    return KubernetesResourceQuota(
        name=metadata.name,
        namespace=(
            metadata.namespace
        ),
        uid=metadata.uid,
        scopes=tuple(
            str(item)
            for item in _sequence(
                spec.get("scopes")
            )
            if item is not None
        ),
        scope_selector=(
            _safe_scope_selector(
                spec.get(
                    "scopeSelector"
                )
            )
        ),
        values=_quota_values(
            hard,
            used,
        ),
        labels=metadata.labels,
        annotations=metadata.annotations,
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        owner_references=(
            metadata.owner_references
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# LimitRange parsing
# ---------------------------------------------------------------------------

def parse_limit_range_items(
    value: Any,
) -> tuple[
    KubernetesLimitRangeItem,
    ...
]:
    """Parse LimitRange spec.limits entries."""

    output: list[
        KubernetesLimitRangeItem
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        limit_type = _text(
            item.get("type")
        )

        if limit_type is None:
            continue

        output.append(
            KubernetesLimitRangeItem(
                limit_type=limit_type,
                default=_string_mapping(
                    item.get("default")
                ),
                default_request=(
                    _string_mapping(
                        item.get(
                            "defaultRequest"
                        )
                    )
                ),
                minimum=_string_mapping(
                    item.get("min")
                ),
                maximum=_string_mapping(
                    item.get("max")
                ),
                max_limit_request_ratio=(
                    _string_mapping(
                        item.get(
                            "maxLimitRequestRatio"
                        )
                    )
                ),
            )
        )

    return tuple(output)


def limit_range_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesLimitRange | None:
    """Convert one LimitRange API object."""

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

    return KubernetesLimitRange(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        limits=parse_limit_range_items(
            spec.get("limits")
        ),
        labels=metadata.labels,
        annotations=metadata.annotations,
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        owner_references=(
            metadata.owner_references
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Resource IDs and transformations
# ---------------------------------------------------------------------------

def resource_quota_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build ResourceQuota resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="ResourceQuota",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def limit_range_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    """Build LimitRange resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="LimitRange",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def namespace_resource(
    cluster: KubernetesClusterIdentity,
    namespace: KubernetesNamespace,
) -> KubernetesResource:
    """Build normalized Namespace resource."""

    psa = namespace.pod_security

    return KubernetesResource(
        resource_id=namespace_resource_id(
            cluster.cluster_id,
            namespace.name,
            uid=namespace.uid,
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.NAMESPACE
        ),
        name=namespace.name,
        api_version="v1",
        kubernetes_kind="Namespace",
        state=namespace.state,
        uid=namespace.uid,
        creation_timestamp=(
            namespace.creation_timestamp
        ),
        deletion_timestamp=(
            namespace.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        parent_resource_id=(
            cluster_resource_id(
                cluster.cluster_id
            )
        ),
        owner_references=(
            namespace.owner_references
        ),
        labels=namespace.labels,
        annotations=namespace.annotations,
        attributes={
            "phase": namespace.phase,
            "finalizers": (
                namespace.finalizers
            ),
            "pod_security_admission": {
                "configured": (
                    psa.configured
                ),
                "enforce": (
                    psa.enforce
                ),
                "enforce_version": (
                    psa.enforce_version
                ),
                "audit": psa.audit,
                "audit_version": (
                    psa.audit_version
                ),
                "warn": psa.warn,
                "warn_version": (
                    psa.warn_version
                ),
            },
        },
        observed_at=(
            namespace.observed_at
        ),
    )


def resource_quota_resource(
    cluster: KubernetesClusterIdentity,
    quota: KubernetesResourceQuota,
) -> KubernetesResource:
    """Build normalized ResourceQuota resource."""

    namespace_id = (
        namespace_resource_id(
            cluster.cluster_id,
            quota.namespace,
        )
    )

    return KubernetesResource(
        resource_id=(
            resource_quota_resource_id(
                cluster.cluster_id,
                quota.namespace,
                quota.name,
                uid=quota.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.RESOURCE_QUOTA
        ),
        name=quota.name,
        namespace=quota.namespace,
        uid=quota.uid,
        api_version="v1",
        kubernetes_kind=(
            "ResourceQuota"
        ),
        state=(
            KubernetesState.DELETING
            if quota.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            quota.creation_timestamp
        ),
        deletion_timestamp=(
            quota.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_id
        ),
        owner_references=(
            quota.owner_references
        ),
        labels=quota.labels,
        annotations=quota.annotations,
        attributes={
            "scopes": quota.scopes,
            "scope_selector": dict(
                quota.scope_selector
            ),
            "values": tuple(
                {
                    "resource_name": (
                        item.resource_name
                    ),
                    "hard": item.hard,
                    "used": item.used,
                    "hard_numeric": (
                        str(
                            item.hard_numeric
                        )
                        if item.hard_numeric
                        is not None
                        else None
                    ),
                    "used_numeric": (
                        str(
                            item.used_numeric
                        )
                        if item.used_numeric
                        is not None
                        else None
                    ),
                    "utilization_percent": (
                        item.utilization_percent
                    ),
                }
                for item in quota.values
            ),
        },
        observed_at=(
            quota.observed_at
        ),
    )


def limit_range_resource(
    cluster: KubernetesClusterIdentity,
    limit_range: KubernetesLimitRange,
) -> KubernetesResource:
    """Build normalized LimitRange resource."""

    namespace_id = (
        namespace_resource_id(
            cluster.cluster_id,
            limit_range.namespace,
        )
    )

    return KubernetesResource(
        resource_id=(
            limit_range_resource_id(
                cluster.cluster_id,
                limit_range.namespace,
                limit_range.name,
                uid=limit_range.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.LIMIT_RANGE
        ),
        name=limit_range.name,
        namespace=(
            limit_range.namespace
        ),
        uid=limit_range.uid,
        api_version="v1",
        kubernetes_kind="LimitRange",
        state=(
            KubernetesState.DELETING
            if limit_range.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            limit_range.creation_timestamp
        ),
        deletion_timestamp=(
            limit_range.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_id
        ),
        owner_references=(
            limit_range.owner_references
        ),
        labels=limit_range.labels,
        annotations=(
            limit_range.annotations
        ),
        attributes={
            "limits": tuple(
                {
                    "type": (
                        item.limit_type
                    ),
                    "default": dict(
                        item.default
                    ),
                    "default_request": dict(
                        item.default_request
                    ),
                    "minimum": dict(
                        item.minimum
                    ),
                    "maximum": dict(
                        item.maximum
                    ),
                    "max_limit_request_ratio": dict(
                        item.max_limit_request_ratio
                    ),
                }
                for item
                in limit_range.limits
            ),
        },
        observed_at=(
            limit_range.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _metric_fragment(
    value: str,
) -> str:
    """Normalize a quota resource name for metric names."""

    return re.sub(
        r"[^a-zA-Z0-9_]+",
        "_",
        value,
    ).strip("_").lower()


def quota_metrics(
    cluster: KubernetesClusterIdentity,
    quota: KubernetesResourceQuota,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build ResourceQuota metrics."""

    resource_id = (
        resource_quota_resource_id(
            cluster.cluster_id,
            quota.namespace,
            quota.name,
            uid=quota.uid,
        )
    )

    output: list[
        KubernetesMetric
    ] = []

    dimensions = {
        "kubernetes.namespace.name": (
            quota.namespace
        ),
        "kubernetes.resourcequota.name": (
            quota.name
        ),
    }

    for value in quota.values:
        fragment = _metric_fragment(
            value.resource_name
        )

        if value.hard_numeric is not None:
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.resourcequota."
                        + fragment
                        + ".hard"
                    ),
                    value=float(
                        value.hard_numeric
                    ),
                    unit="{resource}",
                    timestamp=(
                        quota.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                    attributes={
                        "resource_name": (
                            value.resource_name
                        ),
                        "quantity": (
                            value.hard
                        ),
                    },
                )
            )

        if value.used_numeric is not None:
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.resourcequota."
                        + fragment
                        + ".used"
                    ),
                    value=float(
                        value.used_numeric
                    ),
                    unit="{resource}",
                    timestamp=(
                        quota.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                    attributes={
                        "resource_name": (
                            value.resource_name
                        ),
                        "quantity": (
                            value.used
                        ),
                    },
                )
            )

        if (
            value.utilization_percent
            is not None
        ):
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.resourcequota."
                        + fragment
                        + ".utilization"
                    ),
                    value=(
                        value.utilization_percent
                    ),
                    unit="%",
                    timestamp=(
                        quota.observed_at
                    ),
                    dimensions=(
                        dimensions
                    ),
                    attributes={
                        "resource_name": (
                            value.resource_name
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Collection helpers
# ---------------------------------------------------------------------------

def _empty_list_result(
    *,
    gvr: Any,
) -> KubernetesListResult | None:
    """Return None when the API was not discovered."""

    del gvr
    return None


def _list_optional_resource(
    *,
    client: KubernetesAPIClient,
    discovery: KubernetesDiscoveryResult,
    resource: str,
) -> KubernetesListResult | None:
    """List an optional core API resource."""

    gvr = discovery.preferred(
        group="",
        resource=resource,
    )

    if gvr is None:
        return _empty_list_result(
            gvr=gvr
        )

    return client.list_resources(
        gvr,
        domain=(
            KubernetesDomain.NAMESPACE
        ),
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_namespaces_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesNamespacesCollection:
    """Collect Namespaces, ResourceQuotas, and LimitRanges."""

    observed_at = utc_now()

    namespace_gvr = discovery.preferred(
        group="",
        resource="namespaces",
    )

    if namespace_gvr is None:
        issue = KubernetesCollectorIssue(
            domain=(
                KubernetesDomain.NAMESPACE
            ),
            code=(
                "namespaces_api_not_discovered"
            ),
            message=(
                "The Kubernetes Namespace API was not "
                "present in API discovery."
            ),
            severity=(
                KubernetesIssueSeverity.ERROR
            ),
            observed_at=observed_at,
            api_group="",
            api_version="v1",
            api_resource="namespaces",
        )

        return KubernetesNamespacesCollection(
            cluster=cluster,
            issues=(
                issue,
            ),
            attributes={
                "namespace_count": 0,
                "collection_complete": (
                    False
                ),
            },
        )

    namespace_listing = (
        client.list_resources(
            namespace_gvr,
            domain=(
                KubernetesDomain.NAMESPACE
            ),
        )
    )

    quota_listing = (
        _list_optional_resource(
            client=client,
            discovery=discovery,
            resource=(
                "resourcequotas"
            ),
        )
    )

    limit_listing = (
        _list_optional_resource(
            client=client,
            discovery=discovery,
            resource="limitranges",
        )
    )

    namespaces: list[
        KubernetesNamespace
    ] = []

    for item in namespace_listing.items:
        namespace = (
            namespace_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )

        if namespace is not None:
            namespaces.append(
                namespace
            )

    quotas: list[
        KubernetesResourceQuota
    ] = []

    if quota_listing is not None:
        for item in quota_listing.items:
            quota = (
                resource_quota_from_object(
                    item,
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if quota is not None:
                quotas.append(quota)

    limit_ranges: list[
        KubernetesLimitRange
    ] = []

    if limit_listing is not None:
        for item in limit_listing.items:
            limit_range = (
                limit_range_from_object(
                    item,
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if limit_range is not None:
                limit_ranges.append(
                    limit_range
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

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    namespace_ids: dict[
        str,
        str
    ] = {}

    for namespace in namespaces:
        resource = namespace_resource(
            cluster,
            namespace,
        )

        namespace_ids[
            namespace.name
        ] = resource.resource_id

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

    for quota in quotas:
        resource = (
            resource_quota_resource(
                cluster,
                quota,
            )
        )

        resources.append(resource)

        namespace_id = (
            namespace_ids.get(
                quota.namespace
            )
            or namespace_resource_id(
                cluster.cluster_id,
                quota.namespace,
            )
        )

        relationships.append(
            KubernetesRelationship(
                source_resource_id=(
                    namespace_id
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
                attributes={
                    "resource_type": (
                        "resource_quota"
                    ),
                },
            )
        )

        metrics.extend(
            quota_metrics(
                cluster,
                quota,
            )
        )

    for limit_range in limit_ranges:
        resource = (
            limit_range_resource(
                cluster,
                limit_range,
            )
        )

        resources.append(resource)

        namespace_id = (
            namespace_ids.get(
                limit_range.namespace
            )
            or namespace_resource_id(
                cluster.cluster_id,
                limit_range.namespace,
            )
        )

        relationships.append(
            KubernetesRelationship(
                source_resource_id=(
                    namespace_id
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
                attributes={
                    "resource_type": (
                        "limit_range"
                    ),
                },
            )
        )

    active_count = sum(
        1
        for namespace
        in namespaces
        if namespace.state
        == KubernetesState.ACTIVE
    )

    terminating = tuple(
        namespace.name
        for namespace
        in namespaces
        if namespace.state
        == KubernetesState.TERMINATING
    )

    psa_configured_count = sum(
        1
        for namespace
        in namespaces
        if namespace.pod_security.configured
    )

    restricted_count = sum(
        1
        for namespace
        in namespaces
        if (
            namespace.pod_security.enforce
            == "restricted"
        )
    )

    privileged_count = sum(
        1
        for namespace
        in namespaces
        if (
            namespace.pod_security.enforce
            == "privileged"
        )
    )

    quota_namespace_count = len(
        {
            quota.namespace
            for quota
            in quotas
        }
    )

    limit_range_namespace_count = len(
        {
            item.namespace
            for item
            in limit_ranges
        }
    )

    metrics.extend(
        (
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.namespaces"
                ),
                value=float(
                    len(namespaces)
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.namespaces.active"
                ),
                value=float(
                    active_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.namespaces.terminating"
                ),
                value=float(
                    len(terminating)
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.namespaces.psa_configured"
                ),
                value=float(
                    psa_configured_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.namespaces.psa_restricted"
                ),
                value=float(
                    restricted_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.resourcequotas"
                ),
                value=float(
                    len(quotas)
                ),
                unit="{resourcequota}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.limitranges"
                ),
                value=float(
                    len(
                        limit_ranges
                    )
                ),
                unit="{limitrange}",
                timestamp=observed_at,
            ),
        )
    )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        namespace_listing.issues
    )

    api_observations: list[
        KubernetesAPIObservation
    ] = list(
        namespace_listing.observations
    )

    collection_complete = (
        namespace_listing.complete
    )

    if quota_listing is not None:
        issues.extend(
            quota_listing.issues
        )

        api_observations.extend(
            quota_listing.observations
        )

        collection_complete = (
            collection_complete
            and quota_listing.complete
        )
    else:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NAMESPACE
                ),
                code=(
                    "resourcequotas_api_not_discovered"
                ),
                message=(
                    "The ResourceQuota API was not "
                    "present in API discovery."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                api_group="",
                api_version="v1",
                api_resource=(
                    "resourcequotas"
                ),
            )
        )

    if limit_listing is not None:
        issues.extend(
            limit_listing.issues
        )

        api_observations.extend(
            limit_listing.observations
        )

        collection_complete = (
            collection_complete
            and limit_listing.complete
        )
    else:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NAMESPACE
                ),
                code=(
                    "limitranges_api_not_discovered"
                ),
                message=(
                    "The LimitRange API was not "
                    "present in API discovery."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                api_group="",
                api_version="v1",
                api_resource="limitranges",
            )
        )

    if terminating:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.NAMESPACE
                ),
                code=(
                    "namespaces_terminating"
                ),
                message=(
                    f"{len(terminating)} Namespace(s) "
                    "are terminating."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "namespaces": (
                        terminating[:1000]
                    ),
                    "count": len(
                        terminating
                    ),
                },
            )
        )

    return KubernetesNamespacesCollection(
        cluster=cluster,
        namespaces=tuple(
            namespaces
        ),
        resource_quotas=tuple(
            quotas
        ),
        limit_ranges=tuple(
            limit_ranges
        ),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=tuple(
            api_observations
        ),
        attributes={
            "namespace_count": (
                len(namespaces)
            ),
            "active_namespace_count": (
                active_count
            ),
            "terminating_namespace_count": (
                len(terminating)
            ),
            "resource_quota_count": (
                len(quotas)
            ),
            "limit_range_count": (
                len(limit_ranges)
            ),
            "quota_namespace_count": (
                quota_namespace_count
            ),
            "limit_range_namespace_count": (
                limit_range_namespace_count
            ),
            "psa_configured_count": (
                psa_configured_count
            ),
            "psa_restricted_count": (
                restricted_count
            ),
            "psa_privileged_count": (
                privileged_count
            ),
            "collection_complete": (
                collection_complete
            ),
            "namespace_resource_version": (
                namespace_listing.metadata.resource_version
            ),
            "quota_resource_version": (
                quota_listing.metadata.resource_version
                if quota_listing
                is not None
                else None
            ),
            "limit_range_resource_version": (
                limit_listing.metadata.resource_version
                if limit_listing
                is not None
                else None
            ),
        },
    )


def collect_namespaces_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect Namespaces through the common result contract."""

    collected = (
        collect_namespaces_domain(
            client=client,
            cluster=cluster,
            discovery=discovery,
        )
    )

    return KubernetesCollectionResult(
        domain=(
            KubernetesDomain.NAMESPACE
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
    "KubernetesLimitRange",
    "KubernetesLimitRangeItem",
    "KubernetesNamespace",
    "KubernetesNamespacesCollection",
    "KubernetesPodSecurityAdmission",
    "KubernetesQuotaValue",
    "KubernetesResourceQuota",
    "collect_namespaces_domain",
    "collect_namespaces_result",
    "limit_range_from_object",
    "limit_range_resource",
    "limit_range_resource_id",
    "namespace_from_object",
    "namespace_resource",
    "namespace_state",
    "parse_limit_range_items",
    "parse_pod_security_admission",
    "quota_metrics",
    "resource_quota_from_object",
    "resource_quota_resource",
    "resource_quota_resource_id",
]
