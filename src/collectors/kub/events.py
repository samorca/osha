"""
Kubernetes Event collector.

Coverage:

- events.k8s.io/v1 Events
- core/v1 Events as a compatibility fallback
- Normal and Warning event types
- event reason, action, note/message, and reporting identity
- regarding/involvedObject references
- related object references
- first/last/event timestamps
- EventSeries count and lastObservedTime
- deprecated core Event count/source fields
- resourceVersion provenance
- per-object event relationships
- cluster, namespace, severity, and reason metrics
- repeated Warning-event diagnostics
- RBAC-aware partial collection

Collection strategy:

1. Prefer events.k8s.io/v1 when it is discovered and listable.
2. Fall back to core/v1 Events only when the preferred API is unavailable or
   the preferred list operation is incomplete.
3. Do not blindly merge both APIs because the same underlying event can be
   represented through both endpoints.

Kubernetes Events are transient diagnostic records rather than a durable
audit log. Absence of an Event must never be interpreted as proof that an
event did not occur.

Security boundary:

Event messages are operational text and can contain application-generated
content. They are therefore bounded before retention. This collector does
not retrieve Secret values, ConfigMap values, Pod logs, audit logs, bearer
tokens, or object specifications referenced by Events.
"""

from __future__ import annotations

import hashlib
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .client import (
    KubernetesAPIClient,
    KubernetesDiscoveryResult,
    KubernetesListResult,
)
from .schema import (
    KubernetesAPIObservation,
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesEventRecord,
    KubernetesEventSeverity,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesObjectReference,
    KubernetesRelationship,
    KubernetesRelationshipType,
    KubernetesResource,
    KubernetesResourceKind,
    KubernetesResourceScope,
    KubernetesState,
    bounded_text,
    cluster_resource_id,
    kubernetes_resource_id,
    namespace_resource_id,
    parse_kubernetes_timestamp,
    utc_now,
)


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_EVENT_MESSAGE_LENGTH = 64 * 1024
MAX_EVENT_REASON_LENGTH = 4096
MAX_EVENT_ACTION_LENGTH = 4096
MAX_REPORTING_IDENTITY_LENGTH = 4096
MAX_ISSUE_EVIDENCE = 1000

# A repeated Warning is useful to surface without implying a specific
# incident-response severity.
REPEATED_WARNING_THRESHOLD = 5


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesEventsCollection:
    """Detailed Event-domain collection."""

    cluster: KubernetesClusterIdentity

    events: tuple[
        KubernetesEventRecord,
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
            "events",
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


def _text(
    value: Any,
    *,
    maximum_length: int = 16 * 1024,
) -> str | None:
    """Return bounded optional text."""

    return bounded_text(
        value,
        maximum_length=maximum_length,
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


def event_severity(
    value: str | None,
) -> KubernetesEventSeverity:
    """Normalize Kubernetes Event type."""

    normalized = (
        value
        or ""
    ).strip().lower()

    if normalized == "normal":
        return (
            KubernetesEventSeverity.NORMAL
        )

    if normalized == "warning":
        return (
            KubernetesEventSeverity.WARNING
        )

    if normalized == "error":
        return (
            KubernetesEventSeverity.ERROR
        )

    return KubernetesEventSeverity.UNKNOWN


def _object_reference(
    value: Any,
    *,
    default_namespace: str | None = None,
) -> KubernetesObjectReference | None:
    """Parse an Event object reference."""

    selected = _mapping(value)

    api_version = _text(
        selected.get(
            "apiVersion"
        ),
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
        resource_version=_text(
            selected.get(
                "resourceVersion"
            )
        ),
    )


def _metadata(
    value: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Return Event ObjectMeta safely."""

    return _mapping(
        value.get("metadata")
    )


def _event_timestamp(
    value: Mapping[str, Any],
    *,
    event_series: Mapping[str, Any],
    deprecated_first_timestamp: Any = None,
    deprecated_last_timestamp: Any = None,
) -> Any:
    """
    Select the best available Event timestamp.

    Preference:
      1. eventTime
      2. series.lastObservedTime
      3. deprecatedLastTimestamp / lastTimestamp
      4. deprecatedFirstTimestamp / firstTimestamp
      5. metadata.creationTimestamp
      6. collection time
    """

    metadata = _metadata(value)

    candidates = (
        value.get("eventTime"),
        event_series.get(
            "lastObservedTime"
        ),
        value.get(
            "deprecatedLastTimestamp"
        ),
        deprecated_last_timestamp,
        value.get(
            "deprecatedFirstTimestamp"
        ),
        deprecated_first_timestamp,
        metadata.get(
            "creationTimestamp"
        ),
    )

    for candidate in candidates:
        selected = (
            parse_kubernetes_timestamp(
                candidate
            )
        )

        if selected is not None:
            return selected

    return utc_now()


def _event_identity(
    *,
    cluster_id: str,
    uid: str | None,
    namespace: str | None,
    name: str | None,
    regarding: KubernetesObjectReference | None,
    reason: str,
    timestamp: Any,
) -> str:
    """Build stable Event identity."""

    if uid:
        return (
            cluster_id
            + "/event/uid/"
            + uid
        )

    material = "|".join(
        (
            cluster_id,
            namespace or "",
            name or "",
            (
                regarding.uid
                if regarding
                and regarding.uid
                else ""
            ),
            reason,
            str(timestamp),
        )
    )

    digest = hashlib.sha256(
        material.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]

    return (
        cluster_id
        + "/event/"
        + digest
    )


# ---------------------------------------------------------------------------
# Event parsing
# ---------------------------------------------------------------------------

def event_from_object(
    value: Mapping[str, Any],
    *,
    cluster_id: str,
) -> KubernetesEventRecord | None:
    """
    Convert events.k8s.io/v1 or core/v1 Event.

    The two APIs use different field names. This function normalizes both.
    """

    metadata = _metadata(value)

    namespace = _text(
        metadata.get(
            "namespace"
        )
    )

    name = _text(
        metadata.get("name")
    )

    uid = _text(
        metadata.get("uid")
    )

    resource_version = _text(
        metadata.get(
            "resourceVersion"
        )
    )

    # events.k8s.io/v1
    regarding = _object_reference(
        value.get("regarding"),
        default_namespace=namespace,
    )

    related = _object_reference(
        value.get("related"),
        default_namespace=namespace,
    )

    note = _text(
        value.get("note"),
        maximum_length=(
            MAX_EVENT_MESSAGE_LENGTH
        ),
    )

    reporting_controller = _text(
        value.get(
            "reportingController"
        ),
        maximum_length=(
            MAX_REPORTING_IDENTITY_LENGTH
        ),
    )

    reporting_instance = _text(
        value.get(
            "reportingInstance"
        ),
        maximum_length=(
            MAX_REPORTING_IDENTITY_LENGTH
        ),
    )

    action = _text(
        value.get("action"),
        maximum_length=(
            MAX_EVENT_ACTION_LENGTH
        ),
    )

    reason = _text(
        value.get("reason"),
        maximum_length=(
            MAX_EVENT_REASON_LENGTH
        ),
    )

    series = _mapping(
        value.get("series")
    )

    series_count = _integer(
        series.get("count")
    )

    series_last_observed_time = (
        parse_kubernetes_timestamp(
            series.get(
                "lastObservedTime"
            )
        )
    )

    # core/v1 compatibility
    involved_object = (
        _object_reference(
            value.get(
                "involvedObject"
            ),
            default_namespace=(
                namespace
            ),
        )
    )

    if regarding is None:
        regarding = involved_object

    message = (
        note
        or _text(
            value.get("message"),
            maximum_length=(
                MAX_EVENT_MESSAGE_LENGTH
            ),
        )
        or ""
    )

    source = _mapping(
        value.get("source")
    )

    deprecated_source = _mapping(
        value.get(
            "deprecatedSource"
        )
    )

    source_component = (
        _text(
            deprecated_source.get(
                "component"
            )
        )
        or _text(
            source.get("component")
        )
    )

    source_host = (
        _text(
            deprecated_source.get(
                "host"
            )
        )
        or _text(
            source.get("host")
        )
    )

    deprecated_count = (
        _integer(
            value.get(
                "deprecatedCount"
            )
        )
    )

    core_count = _integer(
        value.get("count")
    )

    count = (
        series_count
        or deprecated_count
        or core_count
    )

    first_timestamp = (
        parse_kubernetes_timestamp(
            value.get(
                "deprecatedFirstTimestamp"
            )
        )
        or parse_kubernetes_timestamp(
            value.get(
                "firstTimestamp"
            )
        )
    )

    last_timestamp = (
        parse_kubernetes_timestamp(
            value.get(
                "deprecatedLastTimestamp"
            )
        )
        or parse_kubernetes_timestamp(
            value.get(
                "lastTimestamp"
            )
        )
    )

    timestamp = _event_timestamp(
        value,
        event_series=series,
        deprecated_first_timestamp=(
            first_timestamp
        ),
        deprecated_last_timestamp=(
            last_timestamp
        ),
    )

    if reason is None:
        # Reason is required by our common schema. Preserve malformed or
        # unusual Events rather than discarding them.
        reason = "Unknown"

    event_id = _event_identity(
        cluster_id=cluster_id,
        uid=uid,
        namespace=namespace,
        name=name,
        regarding=regarding,
        reason=reason,
        timestamp=timestamp,
    )

    severity = event_severity(
        _text(
            value.get("type")
        )
    )

    return KubernetesEventRecord(
        event_id=event_id,
        cluster_id=cluster_id,
        timestamp=timestamp,
        reason=reason,
        message=message,
        severity=severity,
        regarding=regarding,
        related=related,
        reporting_controller=(
            reporting_controller
        ),
        reporting_instance=(
            reporting_instance
        ),
        action=action,
        count=count,
        first_timestamp=(
            first_timestamp
        ),
        last_timestamp=(
            last_timestamp
        ),
        series_count=(
            series_count
        ),
        series_last_observed_time=(
            series_last_observed_time
        ),
        source_component=(
            source_component
        ),
        source_host=source_host,
        resource_version=(
            resource_version
        ),
        attributes={
            "metadata_name": name,
            "namespace": namespace,
            "uid": uid,
            "api_version": _text(
                value.get(
                    "apiVersion"
                )
            ),
            "event_type": _text(
                value.get("type")
            ),
        },
    )


# ---------------------------------------------------------------------------
# Event resources and relationships
# ---------------------------------------------------------------------------

def event_resource_id(
    cluster_id: str,
    event: KubernetesEventRecord,
) -> str:
    """Return the Event record's canonical resource ID."""

    del cluster_id

    return event.event_id


def event_resource(
    cluster: KubernetesClusterIdentity,
    event: KubernetesEventRecord,
) -> KubernetesResource:
    """Represent an Event as a graph resource."""

    namespace = _text(
        event.attributes.get(
            "namespace"
        )
    )

    metadata_name = (
        _text(
            event.attributes.get(
                "metadata_name"
            )
        )
        or event.reason
    )

    state = (
        KubernetesState.DEGRADED
        if event.severity
        in {
            KubernetesEventSeverity.WARNING,
            KubernetesEventSeverity.ERROR,
        }
        else KubernetesState.ACTIVE
    )

    return KubernetesResource(
        resource_id=event.event_id,
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.EVENT
        ),
        name=metadata_name,
        namespace=namespace,
        api_version=(
            _text(
                event.attributes.get(
                    "api_version"
                )
            )
            or "events.k8s.io/v1"
        ),
        kubernetes_kind="Event",
        state=state,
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
        attributes={
            "reason": event.reason,
            "message": event.message,
            "severity": (
                event.severity.value
            ),
            "action": event.action,
            "count": event.count,
            "first_timestamp": (
                event.first_timestamp
            ),
            "last_timestamp": (
                event.last_timestamp
            ),
            "series_count": (
                event.series_count
            ),
            "series_last_observed_time": (
                event.series_last_observed_time
            ),
            "reporting_controller": (
                event.reporting_controller
            ),
            "reporting_instance": (
                event.reporting_instance
            ),
            "source_component": (
                event.source_component
            ),
            "source_host": (
                event.source_host
            ),
            "resource_version": (
                event.resource_version
            ),
        },
        observed_at=event.timestamp,
    )


def _reference_resource_id(
    cluster: KubernetesClusterIdentity,
    reference: KubernetesObjectReference,
) -> str:
    """Build referenced object identity."""

    return kubernetes_resource_id(
        cluster_id=cluster.cluster_id,
        api_version=(
            reference.api_version
        ),
        kind=reference.kind,
        namespace=(
            reference.namespace
        ),
        name=reference.name,
        uid=reference.uid,
    )


def event_relationships(
    cluster: KubernetesClusterIdentity,
    event: KubernetesEventRecord,
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build Event-to-object topology."""

    output: list[
        KubernetesRelationship
    ] = []

    if event.regarding is not None:
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    event.event_id
                ),
                target_resource_id=(
                    _reference_resource_id(
                        cluster,
                        event.regarding,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.RELATED_TO
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    event.timestamp
                ),
                attributes={
                    "reference_type": (
                        "regarding"
                    ),
                    "reason": (
                        event.reason
                    ),
                },
            )
        )

    if event.related is not None:
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    event.event_id
                ),
                target_resource_id=(
                    _reference_resource_id(
                        cluster,
                        event.related,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.RELATED_TO
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    event.timestamp
                ),
                attributes={
                    "reference_type": (
                        "related"
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def event_metrics(
    cluster: KubernetesClusterIdentity,
    events: tuple[
        KubernetesEventRecord,
        ...
    ],
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build cluster Event metrics."""

    observed_at = utc_now()

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    severity_counts = Counter(
        event.severity.value
        for event
        in events
    )

    reason_counts = Counter(
        event.reason
        for event
        in events
    )

    namespace_counts = Counter(
        _text(
            event.attributes.get(
                "namespace"
            )
        )
        or "_cluster"
        for event
        in events
    )

    repeated_count = sum(
        max(
            1,
            event.count or 1,
        )
        for event
        in events
    )

    output: list[
        KubernetesMetric
    ] = [
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name="kubernetes.events",
            value=float(
                len(events)
            ),
            unit="{event}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.events.occurrences"
            ),
            value=float(
                repeated_count
            ),
            unit="{event}",
            timestamp=observed_at,
        ),
    ]

    for severity, count in sorted(
        severity_counts.items()
    ):
        output.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.events.by_severity"
                ),
                value=float(count),
                unit="{event}",
                timestamp=observed_at,
                dimensions={
                    "kubernetes.event.severity": (
                        severity
                    ),
                },
            )
        )

    for reason, count in sorted(
        reason_counts.items()
    ):
        output.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.events.by_reason"
                ),
                value=float(count),
                unit="{event}",
                timestamp=observed_at,
                dimensions={
                    "kubernetes.event.reason": (
                        reason
                    ),
                },
            )
        )

    for namespace, count in sorted(
        namespace_counts.items()
    ):
        output.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.events.by_namespace"
                ),
                value=float(count),
                unit="{event}",
                timestamp=observed_at,
                dimensions={
                    "kubernetes.namespace.name": (
                        namespace
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Collection strategy
# ---------------------------------------------------------------------------

def _preferred_events_gvr(
    discovery: KubernetesDiscoveryResult,
) -> tuple[
    Any | None,
    str | None,
]:
    """Select preferred Event API."""

    modern = discovery.preferred(
        group="events.k8s.io",
        resource="events",
    )

    if modern is not None:
        return (
            modern,
            "events.k8s.io",
        )

    core = discovery.preferred(
        group="",
        resource="events",
    )

    if core is not None:
        return (
            core,
            "",
        )

    return (
        None,
        None,
    )


def _deduplicate_events(
    events: Sequence[
        KubernetesEventRecord
    ],
) -> tuple[
    KubernetesEventRecord,
    ...
]:
    """Deduplicate Event records by stable event ID."""

    selected = {
        event.event_id:
            event
        for event
        in events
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


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_events_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesEventsCollection:
    """Collect Kubernetes Events."""

    observed_at = utc_now()

    gvr, selected_group = (
        _preferred_events_gvr(
            discovery
        )
    )

    if gvr is None:
        issue = KubernetesCollectorIssue(
            domain=(
                KubernetesDomain.EVENT
            ),
            code=(
                "events_api_not_discovered"
            ),
            message=(
                "Neither events.k8s.io Events nor "
                "core/v1 Events were present in API discovery."
            ),
            severity=(
                KubernetesIssueSeverity.WARNING
            ),
            observed_at=observed_at,
            api_resource="events",
        )

        return KubernetesEventsCollection(
            cluster=cluster,
            issues=(issue,),
            attributes={
                "event_count": 0,
                "collection_complete": (
                    False
                ),
                "selected_api_group": (
                    None
                ),
            },
        )

    primary = client.list_resources(
        gvr,
        domain=(
            KubernetesDomain.EVENT
        ),
    )

    listings: list[
        KubernetesListResult
    ] = [
        primary
    ]

    selected_api_group = (
        selected_group
    )

    # If the preferred events.k8s.io endpoint cannot be fully listed, try
    # core/v1 as a compatibility fallback. We do not query both when the
    # preferred endpoint succeeds.
    if (
        not primary.complete
        and selected_group
        == "events.k8s.io"
    ):
        core_gvr = (
            discovery.preferred(
                group="",
                resource="events",
            )
        )

        if core_gvr is not None:
            fallback = (
                client.list_resources(
                    core_gvr,
                    domain=(
                        KubernetesDomain.EVENT
                    ),
                )
            )

            listings.append(
                fallback
            )

            if fallback.complete:
                selected_api_group = ""
                primary = fallback

    raw_events: list[
        KubernetesEventRecord
    ] = []

    for item in primary.items:
        event = event_from_object(
            item,
            cluster_id=(
                cluster.cluster_id
            ),
        )

        if event is not None:
            raw_events.append(
                event
            )

    events = _deduplicate_events(
        raw_events
    )

    resources: list[
        KubernetesResource
    ] = []

    relationships: list[
        KubernetesRelationship
    ] = []

    for event in events:
        resources.append(
            event_resource(
                cluster,
                event,
            )
        )

        relationships.extend(
            event_relationships(
                cluster,
                event,
            )
        )

    metrics = event_metrics(
        cluster,
        events,
    )

    issues: list[
        KubernetesCollectorIssue
    ] = []

    observations: list[
        KubernetesAPIObservation
    ] = []

    for listing in listings:
        issues.extend(
            listing.issues
        )

        observations.extend(
            listing.observations
        )

    warning_events = tuple(
        event
        for event
        in events
        if event.severity
        == KubernetesEventSeverity.WARNING
    )

    error_events = tuple(
        event
        for event
        in events
        if event.severity
        == KubernetesEventSeverity.ERROR
    )

    repeated_warnings = tuple(
        event
        for event
        in warning_events
        if (
            event.count
            or event.series_count
            or 1
        )
        >= REPEATED_WARNING_THRESHOLD
    )

    if repeated_warnings:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.EVENT
                ),
                code=(
                    "repeated_warning_events"
                ),
                message=(
                    f"{len(repeated_warnings)} Kubernetes "
                    f"Warning Event(s) occurred at least "
                    f"{REPEATED_WARNING_THRESHOLD} times."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "threshold": (
                        REPEATED_WARNING_THRESHOLD
                    ),
                    "events": tuple(
                        {
                            "reason": (
                                event.reason
                            ),
                            "namespace": (
                                event.attributes.get(
                                    "namespace"
                                )
                            ),
                            "count": (
                                event.count
                                or event.series_count
                                or 1
                            ),
                            "regarding": (
                                {
                                    "kind": (
                                        event.regarding.kind
                                    ),
                                    "name": (
                                        event.regarding.name
                                    ),
                                    "namespace": (
                                        event.regarding.namespace
                                    ),
                                }
                                if event.regarding
                                is not None
                                else None
                            ),
                        }
                        for event
                        in repeated_warnings[
                            :MAX_ISSUE_EVIDENCE
                        ]
                    ),
                },
            )
        )

    severity_counts = Counter(
        event.severity.value
        for event
        in events
    )

    reason_counts = Counter(
        event.reason
        for event
        in events
    )

    namespace_counts = Counter(
        _text(
            event.attributes.get(
                "namespace"
            )
        )
        or "_cluster"
        for event
        in events
    )

    regarded_kind_counts = Counter(
        event.regarding.kind
        if event.regarding
        is not None
        else "unknown"
        for event
        in events
    )

    reporting_controller_counts = (
        Counter(
            event.reporting_controller
            or event.source_component
            or "unknown"
            for event
            in events
        )
    )

    return KubernetesEventsCollection(
        cluster=cluster,
        events=events,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=metrics,
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "event_count": len(events),
            "warning_event_count": (
                len(warning_events)
            ),
            "error_event_count": (
                len(error_events)
            ),
            "repeated_warning_count": (
                len(
                    repeated_warnings
                )
            ),
            "severity_counts": dict(
                sorted(
                    severity_counts.items()
                )
            ),
            "reason_counts": dict(
                sorted(
                    reason_counts.items()
                )
            ),
            "namespace_counts": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
            "regarding_kind_counts": dict(
                sorted(
                    regarded_kind_counts.items()
                )
            ),
            "reporting_controller_counts": dict(
                sorted(
                    reporting_controller_counts.items()
                )
            ),
            "selected_api_group": (
                selected_api_group
            ),
            "selected_api_version": (
                primary.gvr.version
            ),
            "resource_version": (
                primary.metadata.resource_version
            ),
            "collection_complete": (
                primary.complete
            ),
            "fallback_attempted": (
                len(listings) > 1
            ),
            "api_listing_count": (
                len(listings)
            ),
        },
    )


def collect_events_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect Events through the shared result contract."""

    collected = collect_events_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.EVENT,
        cluster=cluster,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
        metrics=collected.metrics,
        events=collected.events,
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
    "KubernetesEventsCollection",
    "REPEATED_WARNING_THRESHOLD",
    "collect_events_domain",
    "collect_events_result",
    "event_from_object",
    "event_metrics",
    "event_relationships",
    "event_resource",
    "event_resource_id",
    "event_severity",
]
