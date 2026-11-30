"""
Final Kubernetes inventory assembly and serialization.

This module performs no Kubernetes API calls.

It consumes the normalized output produced by collector.py and creates a
stable inventory document containing:

- cluster identity
- canonical Kubernetes resources
- canonical relationships
- metrics
- Kubernetes Events
- security observations
- collector issues
- API observations
- per-domain collection status
- summary counts
- collection provenance
- partial-collection state

The inventory representation is intentionally independent of the detailed
domain result classes. This keeps the exported document stable even when
individual Kubernetes collectors evolve.

Security boundary:

Inventory serialization does not intentionally contain:

- bearer tokens
- kubeconfig authentication values
- client private keys
- Secret values
- ConfigMap values
- projected ServiceAccount token values
- image registry credentials
- probe HTTP-header values
- lifecycle command values

Earlier collectors are responsible for excluding these values before
inventory assembly. This module applies a final defensive key-name filter
during generic attribute serialization.
"""

from __future__ import annotations

import dataclasses
import hashlib
import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import date, datetime
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import (
    KubernetesAPIObservation,
    KubernetesClusterIdentity,
    KubernetesCollectorIssue,
    KubernetesEventRecord,
    KubernetesMetric,
    KubernetesRelationship,
    KubernetesResource,
    KubernetesSecurityObservation,
    utc_now,
)


# ---------------------------------------------------------------------------
# Schema version
# ---------------------------------------------------------------------------

KUBERNETES_INVENTORY_SCHEMA = (
    "microsoft.collector.kubernetes.inventory"
)

KUBERNETES_INVENTORY_VERSION = "1.0"


# ---------------------------------------------------------------------------
# Serialization limits
# ---------------------------------------------------------------------------

MAX_STRING_LENGTH = 256 * 1024
MAX_COLLECTION_ITEMS = 1_000_000
MAX_MAPPING_ITEMS = 1_000_000
MAX_SERIALIZATION_DEPTH = 64


# ---------------------------------------------------------------------------
# Defensive redaction
# ---------------------------------------------------------------------------

# These names identify values that should never be serialized by a generic
# inventory exporter. Names such as "secret_name", "secret_references", and
# "token_request_audiences" are intentionally not matched because they are
# safe topology metadata rather than secret values.
_SENSITIVE_EXACT_KEYS = frozenset(
    {
        "token",
        "bearer_token",
        "access_token",
        "refresh_token",
        "id_token",
        "client_secret",
        "private_key",
        "private_key_data",
        "password",
        "passwd",
        "passphrase",
        "credential",
        "credentials",
        "authorization",
        "proxy_authorization",
        "kubeconfig",
        "client_key",
        "client_key_data",
        "certificate_authority_data",
        "dockerconfigjson",
        ".dockerconfigjson",
    }
)

_SENSITIVE_SUFFIXES = (
    "_password",
    "_passwd",
    "_passphrase",
    "_private_key",
    "_private_key_data",
    "_client_secret",
    "_access_token",
    "_refresh_token",
    "_bearer_token",
    "_authorization",
    "_credential_value",
    "_secret_value",
)

_REDACTED = "[REDACTED]"


def _sensitive_key(
    value: Any,
) -> bool:
    """Return whether a mapping key represents credential content."""

    key = str(value).strip().lower()

    if key in _SENSITIVE_EXACT_KEYS:
        return True

    return any(
        key.endswith(suffix)
        for suffix
        in _SENSITIVE_SUFFIXES
    )


# ---------------------------------------------------------------------------
# Inventory models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesInventorySummary:
    """Inventory count and quality summary."""

    resource_count: int = 0
    relationship_count: int = 0
    metric_count: int = 0
    event_count: int = 0
    security_observation_count: int = 0
    issue_count: int = 0
    api_observation_count: int = 0

    resource_kind_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    relationship_type_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    metric_name_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    event_severity_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    security_severity_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    issue_severity_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    domain_status_counts: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resource_kind_counts",
            "relationship_type_counts",
            "metric_name_counts",
            "event_severity_counts",
            "security_severity_counts",
            "issue_severity_counts",
            "domain_status_counts",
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
class KubernetesInventory:
    """Final normalized Kubernetes inventory."""

    inventory_id: str

    schema: str = (
        KUBERNETES_INVENTORY_SCHEMA
    )

    schema_version: str = (
        KUBERNETES_INVENTORY_VERSION
    )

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
        Any,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    summary: KubernetesInventorySummary = field(
        default_factory=KubernetesInventorySummary
    )

    collected_at: datetime = field(
        default_factory=utc_now
    )

    collection_started_at: datetime | None = None
    collection_finished_at: datetime | None = None

    collection_duration_seconds: float | None = None

    complete: bool = True

    source: str = "kubernetes"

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
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _enum_value(
    value: Any,
) -> Any:
    """Convert Enum values to their serialized value."""

    if isinstance(
        value,
        Enum,
    ):
        return value.value

    return value


def inventory_value(
    value: Any,
    *,
    depth: int = 0,
) -> Any:
    """
    Convert an object to a JSON-compatible value.

    The conversion is deterministic and applies final defensive filtering to
    generic mappings.
    """

    if depth > MAX_SERIALIZATION_DEPTH:
        return "[MAX_DEPTH]"

    value = _enum_value(value)

    if value is None:
        return None

    if isinstance(
        value,
        (
            bool,
            int,
            float,
        ),
    ):
        return value

    if isinstance(
        value,
        str,
    ):
        return value[
            :MAX_STRING_LENGTH
        ]

    if isinstance(
        value,
        (
            datetime,
            date,
        ),
    ):
        return value.isoformat()

    if isinstance(
        value,
        Path,
    ):
        return str(value)

    if isinstance(
        value,
        bytes,
    ):
        # Binary object content has no place in inventory serialization.
        return {
            "binary": True,
            "length": len(value),
        }

    if dataclasses.is_dataclass(
        value
    ):
        output: dict[
            str,
            Any
        ] = {}

        for selected_field in (
            dataclasses.fields(
                value
            )
        ):
            name = selected_field.name

            selected = getattr(
                value,
                name,
            )

            if _sensitive_key(name):
                output[name] = (
                    _REDACTED
                )
                continue

            output[name] = (
                inventory_value(
                    selected,
                    depth=depth + 1,
                )
            )

        return output

    if isinstance(
        value,
        Mapping,
    ):
        output: dict[
            str,
            Any
        ] = {}

        for index, (
            key,
            selected,
        ) in enumerate(
            value.items()
        ):
            if (
                index
                >= MAX_MAPPING_ITEMS
            ):
                output[
                    "_truncated"
                ] = True

                output[
                    "_original_size"
                ] = len(value)

                break

            name = str(key)

            if _sensitive_key(name):
                output[name] = (
                    _REDACTED
                )
                continue

            output[name] = (
                inventory_value(
                    selected,
                    depth=depth + 1,
                )
            )

        return output

    if isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        output: list[Any] = []

        for index, selected in enumerate(
            value
        ):
            if (
                index
                >= MAX_COLLECTION_ITEMS
            ):
                output.append(
                    {
                        "_truncated": True,
                        "_original_size": (
                            len(value)
                        ),
                    }
                )

                break

            output.append(
                inventory_value(
                    selected,
                    depth=depth + 1,
                )
            )

        return output

    return str(value)[
        :MAX_STRING_LENGTH
    ]


def _inventory_id(
    cluster: KubernetesClusterIdentity,
    collected_at: datetime,
) -> str:
    """Build deterministic inventory-run identity."""

    value = (
        cluster.cluster_id
        + "|"
        + collected_at.isoformat()
    )

    digest = hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:24]

    return (
        cluster.cluster_id
        + "/inventory/"
        + digest
    )


# ---------------------------------------------------------------------------
# Deterministic deduplication
# ---------------------------------------------------------------------------

def _deduplicate_resources(
    resources: Sequence[
        KubernetesResource
    ],
) -> tuple[
    KubernetesResource,
    ...
]:
    """Deduplicate resources by resource ID."""

    selected: dict[
        str,
        KubernetesResource
    ] = {}

    for resource in resources:
        previous = selected.get(
            resource.resource_id
        )

        if previous is None:
            selected[
                resource.resource_id
            ] = resource
            continue

        previous_score = (
            len(previous.attributes)
            + len(previous.labels)
            + len(previous.annotations)
            + len(previous.conditions)
        )

        current_score = (
            len(resource.attributes)
            + len(resource.labels)
            + len(resource.annotations)
            + len(resource.conditions)
        )

        if (
            current_score
            > previous_score
            or (
                current_score
                == previous_score
                and resource.observed_at
                > previous.observed_at
            )
        ):
            selected[
                resource.resource_id
            ] = resource

    return tuple(
        sorted(
            selected.values(),
            key=lambda item:
                item.resource_id,
        )
    )


def _deduplicate_relationships(
    relationships: Sequence[
        KubernetesRelationship
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Deduplicate relationships by graph identity."""

    selected: dict[
        tuple[
            str,
            str,
            str,
        ],
        KubernetesRelationship,
    ] = {}

    for relationship in relationships:
        key = (
            relationship.source_resource_id,
            relationship.relationship.value,
            relationship.target_resource_id,
        )

        previous = selected.get(
            key
        )

        if (
            previous is None
            or len(
                relationship.attributes
            )
            > len(
                previous.attributes
            )
        ):
            selected[key] = (
                relationship
            )

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.source_resource_id,
                item.relationship.value,
                item.target_resource_id,
            ),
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
    """Deduplicate exact metric samples."""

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
                        (
                            str(name),
                            str(value),
                        )
                        for name, value
                        in item.dimensions.items()
                    )
                ),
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
    """Deduplicate events by event ID."""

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
            str,
            str,
            str,
        ],
        KubernetesCollectorIssue,
    ] = {}

    for issue in issues:
        key = (
            issue.domain.value,
            issue.code,
            issue.message,
        )

        previous = selected.get(
            key
        )

        if previous is None:
            selected[key] = issue
            continue

        if (
            issue.observed_at
            > previous.observed_at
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


def _deduplicate_api_observations(
    observations: Sequence[
        KubernetesAPIObservation
    ],
) -> tuple[
    KubernetesAPIObservation,
    ...
]:
    """Deduplicate API observations."""

    selected: dict[
        tuple[
            str,
            str,
            Any,
            Any,
        ],
        KubernetesAPIObservation,
    ] = {}

    for observation in observations:
        gvr_identity = (
            observation.gvr.identity
            if observation.gvr
            is not None
            else ""
        )

        key = (
            observation.operation,
            gvr_identity,
            observation.started_at,
            observation.finished_at,
        )

        selected[key] = (
            observation
        )

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.started_at,
                item.operation,
                (
                    item.gvr.identity
                    if item.gvr
                    is not None
                    else ""
                ),
            ),
        )
    )


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def inventory_summary(
    *,
    resources: Sequence[
        KubernetesResource
    ],
    relationships: Sequence[
        KubernetesRelationship
    ],
    metrics: Sequence[
        KubernetesMetric
    ],
    events: Sequence[
        KubernetesEventRecord
    ],
    security: Sequence[
        KubernetesSecurityObservation
    ],
    issues: Sequence[
        KubernetesCollectorIssue
    ],
    api_observations: Sequence[
        KubernetesAPIObservation
    ],
    domain_statuses: Mapping[
        str,
        Any,
    ],
) -> KubernetesInventorySummary:
    """Build inventory summary counts."""

    resource_kind_counts = Counter(
        resource.kind.value
        for resource
        in resources
    )

    relationship_type_counts = Counter(
        relationship.relationship.value
        for relationship
        in relationships
    )

    metric_name_counts = Counter(
        metric.name
        for metric
        in metrics
    )

    event_severity_counts = Counter(
        event.severity.value
        for event
        in events
    )

    security_severity_counts = Counter(
        observation.severity.value
        for observation
        in security
    )

    issue_severity_counts = Counter(
        issue.severity.value
        for issue
        in issues
    )

    domain_status_counts = Counter()

    for status in (
        domain_statuses.values()
    ):
        enabled = bool(
            getattr(
                status,
                "enabled",
                False,
            )
        )

        attempted = bool(
            getattr(
                status,
                "attempted",
                False,
            )
        )

        succeeded = bool(
            getattr(
                status,
                "succeeded",
                False,
            )
        )

        if not enabled:
            domain_status_counts[
                "disabled"
            ] += 1

        elif succeeded:
            domain_status_counts[
                "succeeded"
            ] += 1

        elif attempted:
            domain_status_counts[
                "failed"
            ] += 1

        else:
            domain_status_counts[
                "skipped"
            ] += 1

    return KubernetesInventorySummary(
        resource_count=len(resources),
        relationship_count=(
            len(relationships)
        ),
        metric_count=len(metrics),
        event_count=len(events),
        security_observation_count=(
            len(security)
        ),
        issue_count=len(issues),
        api_observation_count=(
            len(api_observations)
        ),
        resource_kind_counts=dict(
            sorted(
                resource_kind_counts.items()
            )
        ),
        relationship_type_counts=dict(
            sorted(
                relationship_type_counts.items()
            )
        ),
        metric_name_counts=dict(
            sorted(
                metric_name_counts.items()
            )
        ),
        event_severity_counts=dict(
            sorted(
                event_severity_counts.items()
            )
        ),
        security_severity_counts=dict(
            sorted(
                security_severity_counts.items()
            )
        ),
        issue_severity_counts=dict(
            sorted(
                issue_severity_counts.items()
            )
        ),
        domain_status_counts=dict(
            sorted(
                domain_status_counts.items()
            )
        ),
    )


# ---------------------------------------------------------------------------
# Assembly
# ---------------------------------------------------------------------------

def build_kubernetes_inventory(
    result: Any,
    *,
    collected_at: datetime | None = None,
    attributes: Mapping[
        str,
        Any,
    ] | None = None,
) -> KubernetesInventory:
    """
    Build final inventory from KubernetesCollectorResult-like output.

    The function intentionally accepts a structural result rather than
    importing collector.KubernetesCollectorResult. This avoids a circular
    import when collector.py uses inventory.py as its final assembly step.
    """

    cluster = getattr(
        result,
        "cluster",
        None,
    )

    if not isinstance(
        cluster,
        KubernetesClusterIdentity,
    ):
        raise TypeError(
            "result.cluster must be a "
            "KubernetesClusterIdentity"
        )

    collected_at = (
        collected_at
        or getattr(
            result,
            "finished_at",
            None,
        )
        or utc_now()
    )

    resources = (
        _deduplicate_resources(
            getattr(
                result,
                "resources",
                (),
            )
        )
    )

    relationships = (
        _deduplicate_relationships(
            getattr(
                result,
                "relationships",
                (),
            )
        )
    )

    metrics = _deduplicate_metrics(
        getattr(
            result,
            "metrics",
            (),
        )
    )

    events = _deduplicate_events(
        getattr(
            result,
            "events",
            (),
        )
    )

    security = (
        _deduplicate_security(
            getattr(
                result,
                "security",
                (),
            )
        )
    )

    issues = _deduplicate_issues(
        getattr(
            result,
            "issues",
            (),
        )
    )

    api_observations = (
        _deduplicate_api_observations(
            getattr(
                result,
                "api_observations",
                (),
            )
        )
    )

    domain_statuses = dict(
        getattr(
            result,
            "domain_statuses",
            {},
        )
    )

    summary = inventory_summary(
        resources=resources,
        relationships=relationships,
        metrics=metrics,
        events=events,
        security=security,
        issues=issues,
        api_observations=(
            api_observations
        ),
        domain_statuses=(
            domain_statuses
        ),
    )

    source_attributes = dict(
        getattr(
            result,
            "attributes",
            {},
        )
    )

    return KubernetesInventory(
        inventory_id=_inventory_id(
            cluster,
            collected_at,
        ),
        cluster=cluster,
        resources=resources,
        relationships=relationships,
        metrics=metrics,
        events=events,
        security=security,
        issues=issues,
        api_observations=(
            api_observations
        ),
        domain_statuses=(
            domain_statuses
        ),
        summary=summary,
        collected_at=collected_at,
        collection_started_at=(
            getattr(
                result,
                "started_at",
                None,
            )
        ),
        collection_finished_at=(
            getattr(
                result,
                "finished_at",
                None,
            )
        ),
        collection_duration_seconds=(
            getattr(
                result,
                "duration_seconds",
                None,
            )
        ),
        complete=bool(
            getattr(
                result,
                "complete",
                True,
            )
        ),
        attributes={
            **source_attributes,
            **dict(
                attributes
                or {}
            ),
            "inventory_schema": (
                KUBERNETES_INVENTORY_SCHEMA
            ),
            "inventory_schema_version": (
                KUBERNETES_INVENTORY_VERSION
            ),
        },
    )


# ---------------------------------------------------------------------------
# Dictionary serialization
# ---------------------------------------------------------------------------

def inventory_to_dict(
    inventory: KubernetesInventory,
    *,
    include_metrics: bool = True,
    include_events: bool = True,
    include_security: bool = True,
    include_issues: bool = True,
    include_api_observations: bool = True,
    include_domain_statuses: bool = True,
) -> Mapping[str, Any]:
    """Serialize inventory to a JSON-compatible dictionary."""

    output: dict[
        str,
        Any
    ] = {
        "schema": (
            inventory.schema
        ),
        "schema_version": (
            inventory.schema_version
        ),
        "inventory_id": (
            inventory.inventory_id
        ),
        "source": inventory.source,
        "complete": (
            inventory.complete
        ),
        "collected_at": (
            inventory_value(
                inventory.collected_at
            )
        ),
        "collection": {
            "started_at": (
                inventory_value(
                    inventory.collection_started_at
                )
            ),
            "finished_at": (
                inventory_value(
                    inventory.collection_finished_at
                )
            ),
            "duration_seconds": (
                inventory.collection_duration_seconds
            ),
        },
        "cluster": inventory_value(
            inventory.cluster
        ),
        "summary": inventory_value(
            inventory.summary
        ),
        "resources": inventory_value(
            inventory.resources
        ),
        "relationships": (
            inventory_value(
                inventory.relationships
            )
        ),
        "attributes": inventory_value(
            inventory.attributes
        ),
    }

    if include_metrics:
        output["metrics"] = (
            inventory_value(
                inventory.metrics
            )
        )

    if include_events:
        output["events"] = (
            inventory_value(
                inventory.events
            )
        )

    if include_security:
        output["security"] = (
            inventory_value(
                inventory.security
            )
        )

    if include_issues:
        output["issues"] = (
            inventory_value(
                inventory.issues
            )
        )

    if include_api_observations:
        output[
            "api_observations"
        ] = inventory_value(
            inventory.api_observations
        )

    if include_domain_statuses:
        output[
            "domain_statuses"
        ] = inventory_value(
            inventory.domain_statuses
        )

    return MappingProxyType(
        output
    )


# ---------------------------------------------------------------------------
# JSON serialization
# ---------------------------------------------------------------------------

def inventory_to_json(
    inventory: KubernetesInventory,
    *,
    pretty: bool = False,
    include_metrics: bool = True,
    include_events: bool = True,
    include_security: bool = True,
    include_issues: bool = True,
    include_api_observations: bool = True,
    include_domain_statuses: bool = True,
) -> str:
    """Serialize Kubernetes inventory to JSON."""

    value = inventory_to_dict(
        inventory,
        include_metrics=(
            include_metrics
        ),
        include_events=(
            include_events
        ),
        include_security=(
            include_security
        ),
        include_issues=(
            include_issues
        ),
        include_api_observations=(
            include_api_observations
        ),
        include_domain_statuses=(
            include_domain_statuses
        ),
    )

    return json.dumps(
        dict(value),
        ensure_ascii=False,
        allow_nan=False,
        indent=(
            2
            if pretty
            else None
        ),
        separators=(
            None
            if pretty
            else (
                ",",
                ":",
            )
        ),
        sort_keys=True,
    )


def write_inventory_json(
    inventory: KubernetesInventory,
    path: str | Path,
    *,
    pretty: bool = True,
    include_metrics: bool = True,
    include_events: bool = True,
    include_security: bool = True,
    include_issues: bool = True,
    include_api_observations: bool = True,
    include_domain_statuses: bool = True,
) -> Path:
    """
    Write Kubernetes inventory JSON atomically.

    The file is first written next to the destination and then replaced.
    """

    destination = Path(path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary = destination.with_name(
        destination.name
        + ".tmp"
    )

    temporary.write_text(
        inventory_to_json(
            inventory,
            pretty=pretty,
            include_metrics=(
                include_metrics
            ),
            include_events=(
                include_events
            ),
            include_security=(
                include_security
            ),
            include_issues=(
                include_issues
            ),
            include_api_observations=(
                include_api_observations
            ),
            include_domain_statuses=(
                include_domain_statuses
            ),
        )
        + "\n",
        encoding="utf-8",
    )

    temporary.replace(
        destination
    )

    return destination


# ---------------------------------------------------------------------------
# JSON Lines export
# ---------------------------------------------------------------------------

def inventory_json_lines(
    inventory: KubernetesInventory,
) -> tuple[str, ...]:
    """
    Serialize inventory as typed JSON Lines.

    This format is useful for streaming ingestion. Each line contains a
    `record_type` field.
    """

    lines: list[str] = []

    def append(
        record_type: str,
        value: Any,
    ) -> None:
        lines.append(
            json.dumps(
                {
                    "record_type": (
                        record_type
                    ),
                    "inventory_id": (
                        inventory.inventory_id
                    ),
                    "cluster_id": (
                        inventory.cluster.cluster_id
                    ),
                    "value": (
                        inventory_value(
                            value
                        )
                    ),
                },
                ensure_ascii=False,
                allow_nan=False,
                separators=(
                    ",",
                    ":",
                ),
                sort_keys=True,
            )
        )

    append(
        "inventory",
        {
            "schema": (
                inventory.schema
            ),
            "schema_version": (
                inventory.schema_version
            ),
            "source": (
                inventory.source
            ),
            "complete": (
                inventory.complete
            ),
            "collected_at": (
                inventory.collected_at
            ),
            "summary": (
                inventory.summary
            ),
            "attributes": (
                inventory.attributes
            ),
        },
    )

    append(
        "cluster",
        inventory.cluster,
    )

    for resource in (
        inventory.resources
    ):
        append(
            "resource",
            resource,
        )

    for relationship in (
        inventory.relationships
    ):
        append(
            "relationship",
            relationship,
        )

    for metric in inventory.metrics:
        append(
            "metric",
            metric,
        )

    for event in inventory.events:
        append(
            "event",
            event,
        )

    for observation in (
        inventory.security
    ):
        append(
            "security",
            observation,
        )

    for issue in inventory.issues:
        append(
            "issue",
            issue,
        )

    for observation in (
        inventory.api_observations
    ):
        append(
            "api_observation",
            observation,
        )

    for name, status in (
        inventory.domain_statuses.items()
    ):
        append(
            "domain_status",
            {
                "domain": name,
                "status": status,
            },
        )

    return tuple(lines)


def write_inventory_json_lines(
    inventory: KubernetesInventory,
    path: str | Path,
) -> Path:
    """Write inventory in JSON Lines format atomically."""

    destination = Path(path)

    destination.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    temporary = destination.with_name(
        destination.name
        + ".tmp"
    )

    lines = inventory_json_lines(
        inventory
    )

    temporary.write_text(
        (
            "\n".join(lines)
            + (
                "\n"
                if lines
                else ""
            )
        ),
        encoding="utf-8",
    )

    temporary.replace(
        destination
    )

    return destination


# ---------------------------------------------------------------------------
# Inventory validation
# ---------------------------------------------------------------------------

def validate_inventory(
    inventory: KubernetesInventory,
) -> tuple[str, ...]:
    """
    Validate internal inventory references.

    Relationships to external Linux or runtime resources are allowed even
    when those resources are not part of the Kubernetes inventory.
    """

    problems: list[str] = []

    if not inventory.cluster.cluster_id:
        problems.append(
            "cluster.cluster_id is empty"
        )

    if not inventory.inventory_id:
        problems.append(
            "inventory_id is empty"
        )

    resource_ids = {
        resource.resource_id
        for resource
        in inventory.resources
    }

    if len(resource_ids) != len(
        inventory.resources
    ):
        problems.append(
            "duplicate resource IDs remain"
        )

    relationship_ids = {
        (
            relationship.source_resource_id,
            relationship.relationship.value,
            relationship.target_resource_id,
        )
        for relationship
        in inventory.relationships
    }

    if len(relationship_ids) != len(
        inventory.relationships
    ):
        problems.append(
            "duplicate relationships remain"
        )

    if (
        inventory.summary.resource_count
        != len(inventory.resources)
    ):
        problems.append(
            "summary.resource_count does not "
            "match resources"
        )

    if (
        inventory.summary.relationship_count
        != len(
            inventory.relationships
        )
    ):
        problems.append(
            "summary.relationship_count does not "
            "match relationships"
        )

    if (
        inventory.summary.metric_count
        != len(inventory.metrics)
    ):
        problems.append(
            "summary.metric_count does not "
            "match metrics"
        )

    if (
        inventory.summary.event_count
        != len(inventory.events)
    ):
        problems.append(
            "summary.event_count does not "
            "match events"
        )

    if (
        inventory.summary.security_observation_count
        != len(inventory.security)
    ):
        problems.append(
            "summary.security_observation_count does "
            "not match security observations"
        )

    root_id = cluster_resource_id(
        inventory.cluster.cluster_id
    )

    if (
        inventory.resources
        and root_id
        not in resource_ids
    ):
        problems.append(
            "cluster root resource is missing"
        )

    return tuple(problems)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KUBERNETES_INVENTORY_SCHEMA",
    "KUBERNETES_INVENTORY_VERSION",
    "KubernetesInventory",
    "KubernetesInventorySummary",
    "build_kubernetes_inventory",
    "inventory_json_lines",
    "inventory_summary",
    "inventory_to_dict",
    "inventory_to_json",
    "inventory_value",
    "validate_inventory",
    "write_inventory_json",
    "write_inventory_json_lines",
]
