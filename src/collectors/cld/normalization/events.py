"""
Canonical event normalization for the OSHA cloud collector.

This module converts provider-native audit, lifecycle, health, configuration,
identity, security, and operational events into provider-neutral CloudEvent
objects.

Potential upstream sources include:

- AWS CloudTrail
- AWS EventBridge
- AWS Health
- Azure Activity Log
- Azure Resource Health
- Microsoft Entra audit logs
- Google Cloud Audit Logs
- Google Cloud asset events
- IBM Activity Tracker
- OpenStack notifications
- Kubernetes events
- provider-native deployment and scaling systems

Examples of normalized events:

- resource created, updated, started, stopped, or deleted
- database failover
- snapshot created
- scaling action
- deployment completed or failed
- policy modified
- role assigned
- credential rotated
- firewall rule changed
- provider health incident
- backup completed
- replication state changed
- authorization denied

Security boundary:

Event attributes must never retain passwords, private keys, access tokens,
refresh tokens, session tokens, API keys, client secrets, authorization
headers, cookies, raw request bodies, raw response bodies, or customer
payloads.

This module is observational and does not alter provider resources.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudResource,
    ResourceRef,
)
from .context import (
    NormalizationContext,
    NormalizationInputKind,
    NormalizationWarning,
    NormalizationWarningCode,
)
from .values import (
    normalize_datetime,
    normalize_safe_attributes,
    normalize_string,
    normalize_string_tuple,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required non-empty text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _optional_text(
    value: str | None,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    value = value.strip()

    return (
        value
        if value
        else None
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Event category
# ---------------------------------------------------------------------------

class CloudEventCategory(StrEnum):
    """High-level event category."""

    AUDIT = "audit"

    LIFECYCLE = "lifecycle"

    CONFIGURATION = "configuration"

    HEALTH = "health"

    DEPLOYMENT = "deployment"

    SCALING = "scaling"

    BACKUP = "backup"

    RESTORE = "restore"

    REPLICATION = "replication"

    IDENTITY = "identity"

    AUTHENTICATION = "authentication"

    AUTHORIZATION = "authorization"

    SECURITY = "security"

    NETWORK = "network"

    STORAGE = "storage"

    DATABASE = "database"

    SERVICE = "service"

    COMPUTE = "compute"

    PROVIDER = "provider"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Event action
# ---------------------------------------------------------------------------

class CloudEventAction(StrEnum):
    """Normalized action represented by an event."""

    CREATE = "create"

    UPDATE = "update"

    DELETE = "delete"

    START = "start"

    STOP = "stop"

    RESTART = "restart"

    ENABLE = "enable"

    DISABLE = "disable"

    ATTACH = "attach"

    DETACH = "detach"

    ASSIGN = "assign"

    UNASSIGN = "unassign"

    GRANT = "grant"

    REVOKE = "revoke"

    LOGIN = "login"

    LOGOUT = "logout"

    AUTHENTICATE = "authenticate"

    AUTHORIZE = "authorize"

    DEPLOY = "deploy"

    ROLLBACK = "rollback"

    SCALE_OUT = "scale_out"

    SCALE_IN = "scale_in"

    FAILOVER = "failover"

    BACKUP = "backup"

    RESTORE = "restore"

    SNAPSHOT = "snapshot"

    REPLICATE = "replicate"

    ROTATE = "rotate"

    READ = "read"

    WRITE = "write"

    INVOKE = "invoke"

    PUBLISH = "publish"

    CONSUME = "consume"

    MODIFY_POLICY = "modify_policy"

    MODIFY_NETWORK = "modify_network"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Event outcome
# ---------------------------------------------------------------------------

class CloudEventOutcome(StrEnum):
    """Normalized event outcome."""

    SUCCESS = "success"

    FAILURE = "failure"

    DENIED = "denied"

    CANCELLED = "cancelled"

    PENDING = "pending"

    IN_PROGRESS = "in_progress"

    PARTIAL = "partial"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Event severity
# ---------------------------------------------------------------------------

class CloudEventSeverity(StrEnum):
    """Normalized event severity."""

    INFO = "info"

    LOW = "low"

    MEDIUM = "medium"

    HIGH = "high"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Event source
# ---------------------------------------------------------------------------

class CloudEventSourceType(StrEnum):
    """Origin of a normalized event."""

    AUDIT_LOG = "audit_log"

    ACTIVITY_LOG = "activity_log"

    HEALTH_SERVICE = "health_service"

    EVENT_BUS = "event_bus"

    ORCHESTRATOR = "orchestrator"

    SCHEDULER = "scheduler"

    DEPLOYMENT_SYSTEM = "deployment_system"

    IDENTITY_PROVIDER = "identity_provider"

    SECURITY_SERVICE = "security_service"

    APPLICATION = "application"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Aliases
# ---------------------------------------------------------------------------

EVENT_CATEGORY_ALIASES: Mapping[
    str,
    CloudEventCategory,
] = MappingProxyType(
    {
        "audit":
            CloudEventCategory.AUDIT,
        "activity":
            CloudEventCategory.AUDIT,
        "lifecycle":
            CloudEventCategory.LIFECYCLE,
        "configuration":
            CloudEventCategory.CONFIGURATION,
        "config":
            CloudEventCategory.CONFIGURATION,
        "health":
            CloudEventCategory.HEALTH,
        "deployment":
            CloudEventCategory.DEPLOYMENT,
        "scaling":
            CloudEventCategory.SCALING,
        "autoscaling":
            CloudEventCategory.SCALING,
        "backup":
            CloudEventCategory.BACKUP,
        "restore":
            CloudEventCategory.RESTORE,
        "replication":
            CloudEventCategory.REPLICATION,
        "identity":
            CloudEventCategory.IDENTITY,
        "authentication":
            CloudEventCategory.AUTHENTICATION,
        "authorization":
            CloudEventCategory.AUTHORIZATION,
        "security":
            CloudEventCategory.SECURITY,
        "network":
            CloudEventCategory.NETWORK,
        "storage":
            CloudEventCategory.STORAGE,
        "database":
            CloudEventCategory.DATABASE,
        "service":
            CloudEventCategory.SERVICE,
        "compute":
            CloudEventCategory.COMPUTE,
        "provider":
            CloudEventCategory.PROVIDER,
    }
)


EVENT_ACTION_ALIASES: Mapping[
    str,
    CloudEventAction,
] = MappingProxyType(
    {
        "create":
            CloudEventAction.CREATE,
        "created":
            CloudEventAction.CREATE,
        "provision":
            CloudEventAction.CREATE,

        "update":
            CloudEventAction.UPDATE,
        "updated":
            CloudEventAction.UPDATE,
        "modify":
            CloudEventAction.UPDATE,
        "modified":
            CloudEventAction.UPDATE,
        "change":
            CloudEventAction.UPDATE,
        "changed":
            CloudEventAction.UPDATE,

        "delete":
            CloudEventAction.DELETE,
        "deleted":
            CloudEventAction.DELETE,
        "remove":
            CloudEventAction.DELETE,
        "removed":
            CloudEventAction.DELETE,

        "start":
            CloudEventAction.START,
        "started":
            CloudEventAction.START,

        "stop":
            CloudEventAction.STOP,
        "stopped":
            CloudEventAction.STOP,

        "restart":
            CloudEventAction.RESTART,
        "reboot":
            CloudEventAction.RESTART,

        "enable":
            CloudEventAction.ENABLE,
        "enabled":
            CloudEventAction.ENABLE,

        "disable":
            CloudEventAction.DISABLE,
        "disabled":
            CloudEventAction.DISABLE,

        "attach":
            CloudEventAction.ATTACH,
        "attached":
            CloudEventAction.ATTACH,

        "detach":
            CloudEventAction.DETACH,
        "detached":
            CloudEventAction.DETACH,

        "assign":
            CloudEventAction.ASSIGN,
        "assigned":
            CloudEventAction.ASSIGN,

        "unassign":
            CloudEventAction.UNASSIGN,

        "grant":
            CloudEventAction.GRANT,
        "granted":
            CloudEventAction.GRANT,

        "revoke":
            CloudEventAction.REVOKE,
        "revoked":
            CloudEventAction.REVOKE,

        "login":
            CloudEventAction.LOGIN,
        "sign in":
            CloudEventAction.LOGIN,
        "signin":
            CloudEventAction.LOGIN,

        "logout":
            CloudEventAction.LOGOUT,
        "sign out":
            CloudEventAction.LOGOUT,

        "authenticate":
            CloudEventAction.AUTHENTICATE,

        "authorize":
            CloudEventAction.AUTHORIZE,

        "deploy":
            CloudEventAction.DEPLOY,
        "deployed":
            CloudEventAction.DEPLOY,

        "rollback":
            CloudEventAction.ROLLBACK,

        "scale out":
            CloudEventAction.SCALE_OUT,
        "scale_out":
            CloudEventAction.SCALE_OUT,
        "scale up":
            CloudEventAction.SCALE_OUT,

        "scale in":
            CloudEventAction.SCALE_IN,
        "scale_in":
            CloudEventAction.SCALE_IN,
        "scale down":
            CloudEventAction.SCALE_IN,

        "failover":
            CloudEventAction.FAILOVER,

        "backup":
            CloudEventAction.BACKUP,

        "restore":
            CloudEventAction.RESTORE,

        "snapshot":
            CloudEventAction.SNAPSHOT,

        "replicate":
            CloudEventAction.REPLICATE,

        "rotate":
            CloudEventAction.ROTATE,

        "read":
            CloudEventAction.READ,
        "get":
            CloudEventAction.READ,
        "list":
            CloudEventAction.READ,

        "write":
            CloudEventAction.WRITE,
        "put":
            CloudEventAction.WRITE,

        "invoke":
            CloudEventAction.INVOKE,

        "publish":
            CloudEventAction.PUBLISH,

        "consume":
            CloudEventAction.CONSUME,

        "modify policy":
            CloudEventAction.MODIFY_POLICY,
        "policy change":
            CloudEventAction.MODIFY_POLICY,

        "modify network":
            CloudEventAction.MODIFY_NETWORK,
        "network change":
            CloudEventAction.MODIFY_NETWORK,
    }
)


EVENT_OUTCOME_ALIASES: Mapping[
    str,
    CloudEventOutcome,
] = MappingProxyType(
    {
        "success":
            CloudEventOutcome.SUCCESS,
        "succeeded":
            CloudEventOutcome.SUCCESS,
        "successful":
            CloudEventOutcome.SUCCESS,
        "completed":
            CloudEventOutcome.SUCCESS,
        "ok":
            CloudEventOutcome.SUCCESS,

        "failure":
            CloudEventOutcome.FAILURE,
        "failed":
            CloudEventOutcome.FAILURE,
        "error":
            CloudEventOutcome.FAILURE,

        "denied":
            CloudEventOutcome.DENIED,
        "forbidden":
            CloudEventOutcome.DENIED,
        "unauthorized":
            CloudEventOutcome.DENIED,

        "cancelled":
            CloudEventOutcome.CANCELLED,
        "canceled":
            CloudEventOutcome.CANCELLED,

        "pending":
            CloudEventOutcome.PENDING,
        "queued":
            CloudEventOutcome.PENDING,

        "in progress":
            CloudEventOutcome.IN_PROGRESS,
        "in_progress":
            CloudEventOutcome.IN_PROGRESS,
        "running":
            CloudEventOutcome.IN_PROGRESS,

        "partial":
            CloudEventOutcome.PARTIAL,
        "partially successful":
            CloudEventOutcome.PARTIAL,
    }
)


EVENT_SEVERITY_ALIASES: Mapping[
    str,
    CloudEventSeverity,
] = MappingProxyType(
    {
        "info":
            CloudEventSeverity.INFO,
        "information":
            CloudEventSeverity.INFO,
        "notice":
            CloudEventSeverity.INFO,

        "low":
            CloudEventSeverity.LOW,

        "medium":
            CloudEventSeverity.MEDIUM,
        "moderate":
            CloudEventSeverity.MEDIUM,
        "warning":
            CloudEventSeverity.MEDIUM,
        "warn":
            CloudEventSeverity.MEDIUM,

        "high":
            CloudEventSeverity.HIGH,
        "error":
            CloudEventSeverity.HIGH,

        "critical":
            CloudEventSeverity.CRITICAL,
        "fatal":
            CloudEventSeverity.CRITICAL,
        "emergency":
            CloudEventSeverity.CRITICAL,
    }
)


# ---------------------------------------------------------------------------
# Resource index
# ---------------------------------------------------------------------------

class EventResourceIndex:
    """Resolve canonical/native resource identifiers for events."""

    __slots__ = (
        "_canonical",
        "_native",
        "_ambiguous_native",
    )

    def __init__(
        self,
        resources: Iterable[
            CloudResource
        ] = (),
    ) -> None:
        self._canonical: dict[
            str,
            CloudResource,
        ] = {}

        self._native: dict[
            str,
            CloudResource,
        ] = {}

        self._ambiguous_native: set[
            str
        ] = set()

        for resource in resources:
            self.add(
                resource
            )

    def add(
        self,
        resource: CloudResource,
    ) -> None:
        """Register one resource."""

        self._canonical[
            resource.resource_id
        ] = resource

        existing = self._native.get(
            resource.native_id
        )

        if (
            existing is not None
            and existing.resource_id
            != resource.resource_id
        ):
            self._ambiguous_native.add(
                resource.native_id
            )

            return

        self._native[
            resource.native_id
        ] = resource

    def resolve(
        self,
        identifier: str,
    ) -> CloudResource | None:
        """Resolve canonical or unambiguous native ID."""

        resource = self._canonical.get(
            identifier
        )

        if resource is not None:
            return resource

        if (
            identifier
            in self._ambiguous_native
        ):
            return None

        return self._native.get(
            identifier
        )

    def ambiguous(
        self,
        identifier: str,
    ) -> bool:
        """Return whether native identifier is ambiguous."""

        return (
            identifier
            in self._ambiguous_native
        )


# ---------------------------------------------------------------------------
# Actor
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudEventActor:
    """Safe identity metadata for the actor responsible for an event."""

    resource: ResourceRef | None = None

    actor_id: str | None = None

    actor_type: str | None = None

    display_name: str | None = None

    source_ip: str | None = None

    user_agent_family: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "actor_id",
            "actor_type",
            "display_name",
            "source_ip",
            "user_agent_family",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        if (
            self.resource is None
            and self.actor_id is None
        ):
            raise ValueError(
                "event actor requires resource "
                "or actor_id"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Canonical event
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CloudEvent:
    """Provider-neutral cloud event."""

    event_id: str

    timestamp: datetime

    observed_timestamp: datetime

    event_type: str

    category: CloudEventCategory

    action: CloudEventAction

    outcome: CloudEventOutcome

    severity: CloudEventSeverity

    source_type: CloudEventSourceType

    resource: ResourceRef | None = None

    related_resources: tuple[
        ResourceRef,
        ...
    ] = ()

    actor: CloudEventActor | None = None

    name: str | None = None

    message: str | None = None

    reason_code: str | None = None

    trace_id: str | None = None

    span_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    provider_event_id: str | None = None

    def __post_init__(self) -> None:
        for name in (
            "event_id",
            "event_type",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        for name in (
            "timestamp",
            "observed_timestamp",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value.tzinfo is None
                or value.utcoffset() is None
            ):
                raise ValueError(
                    f"{name} must be timezone-aware"
                )

            object.__setattr__(
                self,
                name,
                value.astimezone(
                    timezone.utc
                ),
            )

        for name in (
            "name",
            "message",
            "reason_code",
            "trace_id",
            "span_id",
            "provider_event_id",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "related_resources",
            tuple(
                dict.fromkeys(
                    self.related_resources
                )
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Inputs
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class EventActorInput:
    """Provider-neutral actor input."""

    resource: ResourceRef | None = None

    resource_id: str | None = None

    actor_id: Any = None

    actor_type: Any = None

    display_name: Any = None

    source_ip: Any = None

    user_agent_family: Any = None

    attributes: Any = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _optional_text(
                self.resource_id
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class EventNormalizationInput:
    """Provider-neutral input for one cloud event."""

    event_id: Any

    event_type: Any

    timestamp: Any

    observed_timestamp: Any = None

    resource: ResourceRef | None = None

    resource_id: str | None = None

    related_resource_ids: tuple[
        str,
        ...
    ] = ()

    category: (
        CloudEventCategory
        | str
        | None
    ) = None

    action: (
        CloudEventAction
        | str
        | None
    ) = None

    outcome: (
        CloudEventOutcome
        | str
        | None
    ) = None

    severity: (
        CloudEventSeverity
        | str
        | None
    ) = None

    source_type: (
        CloudEventSourceType
        | str
        | None
    ) = None

    actor: EventActorInput | None = None

    name: Any = None

    message: Any = None

    reason_code: Any = None

    trace_id: Any = None

    span_id: Any = None

    attributes: Any = None

    provider_event_id: Any = None

    source_operation: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _optional_text(
                self.resource_id
            ),
        )

        object.__setattr__(
            self,
            "related_resource_ids",
            tuple(
                self.related_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "source_operation",
            _optional_text(
                self.source_operation
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class EventNormalizationResult:
    """Result of normalizing one provider event."""

    event: CloudEvent | None

    context: NormalizationContext

    duplicate: bool = False

    dropped: bool = False

    unresolved_resource_ids: tuple[
        str,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "unresolved_resource_ids",
            tuple(
                dict.fromkeys(
                    self.unresolved_resource_ids
                )
            ),
        )

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return normalization warnings."""

        return self.context.warnings


# ---------------------------------------------------------------------------
# Normalizer
# ---------------------------------------------------------------------------

class EventNormalizer:
    """Normalize provider-native cloud events."""

    __slots__ = (
        "_context",
        "_resources",
        "_seen",
    )

    def __init__(
        self,
        context: NormalizationContext,
        *,
        resources: Iterable[
            CloudResource
        ] = (),
        index: EventResourceIndex | None = None,
    ) -> None:
        self._context = context.child(
            input_kind=(
                NormalizationInputKind.EVENT
            ),
        )

        self._resources = (
            index
            if index is not None
            else EventResourceIndex(
                resources
            )
        )

        self._seen: set[
            tuple[
                str,
                str,
            ]
        ] = set()

    @property
    def context(
        self,
    ) -> NormalizationContext:
        """Return root event normalization context."""

        return self._context

    # ------------------------------------------------------------------
    # Main normalization
    # ------------------------------------------------------------------

    def normalize(
        self,
        item: EventNormalizationInput,
    ) -> EventNormalizationResult:
        """Normalize one provider event."""

        context = self._context

        if item.source_operation:
            context = context.with_provenance(
                source_operation=(
                    item.source_operation
                ),
            )

        event_id, context = normalize_string(
            item.event_id,
            context=context,
            field="event.event_id",
            required=True,
            max_length=2048,
        )

        event_type, context = normalize_string(
            item.event_type,
            context=context,
            field="event.event_type",
            required=True,
            lower=True,
            max_length=1024,
        )

        timestamp, context = (
            normalize_datetime(
                item.timestamp,
                context=context,
                field="event.timestamp",
                default=None,
            )
        )

        observed_timestamp, context = (
            normalize_datetime(
                (
                    item.observed_timestamp
                    if item.observed_timestamp
                    is not None
                    else context.collected_at
                ),
                context=context,
                field=(
                    "event.observed_timestamp"
                ),
                default=(
                    context.collected_at
                ),
            )
        )

        resource, unresolved, context = (
            self._resolve_resource(
                item.resource,
                item.resource_id,
                context=context,
                field="event.resource_id",
            )
        )

        related_resources: list[
            ResourceRef
        ] = []

        unresolved_ids: list[
            str
        ] = []

        if unresolved is not None:
            unresolved_ids.append(
                unresolved
            )

        for identifier in (
            item.related_resource_ids
        ):
            related, unresolved_related, context = (
                self._resolve_resource(
                    None,
                    identifier,
                    context=context,
                    field=(
                        "event.related_resource_id"
                    ),
                )
            )

            if related is not None:
                related_resources.append(
                    related
                )

            elif unresolved_related is not None:
                unresolved_ids.append(
                    unresolved_related
                )

        category, context = self._normalize_category(
            item.category,
            context=context,
        )

        action, context = self._normalize_action(
            item.action,
            context=context,
        )

        outcome, context = self._normalize_outcome(
            item.outcome,
            context=context,
        )

        severity, context = self._normalize_severity(
            item.severity,
            context=context,
        )

        source_type, context = self._normalize_source_type(
            item.source_type,
            context=context,
        )

        actor, context = self._normalize_actor(
            item.actor,
            context=context,
        )

        name, context = normalize_string(
            item.name,
            context=context,
            field="event.name",
            max_length=2048,
        )

        message, context = normalize_string(
            item.message,
            context=context,
            field="event.message",
            max_length=16 * 1024,
        )

        reason_code, context = normalize_string(
            item.reason_code,
            context=context,
            field="event.reason_code",
            max_length=1024,
        )

        trace_id, context = self._normalize_hex_id(
            item.trace_id,
            length=32,
            context=context,
            field="event.trace_id",
        )

        span_id, context = self._normalize_hex_id(
            item.span_id,
            length=16,
            context=context,
            field="event.span_id",
        )

        provider_event_id, context = normalize_string(
            item.provider_event_id,
            context=context,
            field="event.provider_event_id",
            max_length=2048,
        )

        attributes, context = (
            normalize_safe_attributes(
                item.attributes,
                context=context,
                field="event.attributes",
            )
        )

        metadata, context = (
            normalize_safe_attributes(
                item.metadata,
                context=context,
                field="event.metadata",
            )
        )

        canonical_attributes = {
            **dict(
                attributes
            ),
            "normalization.collection_id": (
                context.collection_id
            ),
            "normalization.event.category": (
                category.value
            ),
            "normalization.event.action": (
                action.value
            ),
            "normalization.event.outcome": (
                outcome.value
            ),
        }

        for key, value in metadata.items():
            canonical_attributes[
                "normalization."
                + key
            ] = value

        required = (
            event_id,
            event_type,
            timestamp,
            observed_timestamp,
        )

        if any(
            value is None
            for value
            in required
        ):
            context = context.warn(
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    "Cloud event was dropped because "
                    "one or more required fields "
                    "could not be normalized."
                ),
                field="event",
            )

            return EventNormalizationResult(
                event=None,
                context=context,
                dropped=True,
                unresolved_resource_ids=(
                    tuple(
                        unresolved_ids
                    )
                ),
            )

        assert event_id is not None
        assert event_type is not None
        assert timestamp is not None
        assert observed_timestamp is not None

        duplicate_key = (
            event_id,
            timestamp.isoformat(),
        )

        if duplicate_key in self._seen:
            context = context.warn(
                NormalizationWarningCode.DUPLICATE,
                (
                    "Duplicate cloud event "
                    "was not emitted."
                ),
                attributes={
                    "event_id": (
                        event_id
                    ),
                },
            )

            return EventNormalizationResult(
                event=None,
                context=context,
                duplicate=True,
                unresolved_resource_ids=(
                    tuple(
                        unresolved_ids
                    )
                ),
            )

        self._seen.add(
            duplicate_key
        )

        return EventNormalizationResult(
            event=CloudEvent(
                event_id=event_id,
                timestamp=timestamp,
                observed_timestamp=(
                    observed_timestamp
                ),
                event_type=event_type,
                category=category,
                action=action,
                outcome=outcome,
                severity=severity,
                source_type=source_type,
                resource=resource,
                related_resources=tuple(
                    dict.fromkeys(
                        related_resources
                    )
                ),
                actor=actor,
                name=name,
                message=message,
                reason_code=reason_code,
                trace_id=trace_id,
                span_id=span_id,
                attributes=(
                    canonical_attributes
                ),
                provider_event_id=(
                    provider_event_id
                ),
            ),
            context=context,
            unresolved_resource_ids=(
                tuple(
                    unresolved_ids
                )
            ),
        )

    # ------------------------------------------------------------------
    # Resource resolution
    # ------------------------------------------------------------------

    def _resolve_resource(
        self,
        resource: ResourceRef | None,
        identifier: str | None,
        *,
        context: NormalizationContext,
        field: str,
    ) -> tuple[
        ResourceRef | None,
        str | None,
        NormalizationContext,
    ]:
        """Resolve event resource reference."""

        if resource is not None:
            return (
                resource,
                None,
                context,
            )

        if identifier is None:
            return (
                None,
                None,
                context,
            )

        resolved = self._resources.resolve(
            identifier
        )

        if resolved is not None:
            return (
                resolved.ref,
                None,
                context,
            )

        if self._resources.ambiguous(
            identifier
        ):
            context = context.warn(
                NormalizationWarningCode.AMBIGUOUS_VALUE,
                (
                    "Event resource identifier "
                    "matched multiple resources."
                ),
                field=field,
                native_value=identifier,
            )

        else:
            context = context.warn(
                NormalizationWarningCode.UNRESOLVED_REFERENCE,
                (
                    "Event resource could not "
                    "be resolved."
                ),
                field=field,
                native_value=identifier,
            )

        return (
            None,
            identifier,
            context,
        )

    # ------------------------------------------------------------------
    # Actor
    # ------------------------------------------------------------------

    def _normalize_actor(
        self,
        value: EventActorInput | None,
        *,
        context: NormalizationContext,
    ) -> tuple[
        CloudEventActor | None,
        NormalizationContext,
    ]:
        """Normalize safe event actor metadata."""

        if value is None:
            return (
                None,
                context,
            )

        resource, _, context = self._resolve_resource(
            value.resource,
            value.resource_id,
            context=context,
            field="event.actor.resource_id",
        )

        actor_id, context = normalize_string(
            value.actor_id,
            context=context,
            field="event.actor.actor_id",
            max_length=2048,
        )

        actor_type, context = normalize_string(
            value.actor_type,
            context=context,
            field="event.actor.actor_type",
            lower=True,
            max_length=256,
        )

        display_name, context = normalize_string(
            value.display_name,
            context=context,
            field="event.actor.display_name",
            max_length=1024,
        )

        source_ip, context = normalize_string(
            value.source_ip,
            context=context,
            field="event.actor.source_ip",
            max_length=128,
        )

        user_agent_family, context = normalize_string(
            value.user_agent_family,
            context=context,
            field=(
                "event.actor.user_agent_family"
            ),
            max_length=512,
        )

        attributes, context = (
            normalize_safe_attributes(
                value.attributes,
                context=context,
                field="event.actor.attributes",
            )
        )

        if (
            resource is None
            and actor_id is None
        ):
            context = context.warn(
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    "Event actor contained no usable "
                    "identity and was omitted."
                ),
                field="event.actor",
            )

            return (
                None,
                context,
            )

        return (
            CloudEventActor(
                resource=resource,
                actor_id=actor_id,
                actor_type=actor_type,
                display_name=display_name,
                source_ip=source_ip,
                user_agent_family=(
                    user_agent_family
                ),
                attributes=attributes,
            ),
            context,
        )

    # ------------------------------------------------------------------
    # Enum normalization
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_category(
        value: CloudEventCategory | str | None,
        *,
        context: NormalizationContext,
    ) -> tuple[
        CloudEventCategory,
        NormalizationContext,
    ]:
        """Normalize event category."""

        return EventNormalizer._normalize_alias_enum(
            value,
            enum_type=CloudEventCategory,
            aliases=EVENT_CATEGORY_ALIASES,
            default=CloudEventCategory.UNKNOWN,
            field="event.category",
            context=context,
        )

    @staticmethod
    def _normalize_action(
        value: CloudEventAction | str | None,
        *,
        context: NormalizationContext,
    ) -> tuple[
        CloudEventAction,
        NormalizationContext,
    ]:
        """Normalize event action."""

        return EventNormalizer._normalize_alias_enum(
            value,
            enum_type=CloudEventAction,
            aliases=EVENT_ACTION_ALIASES,
            default=CloudEventAction.UNKNOWN,
            field="event.action",
            context=context,
        )

    @staticmethod
    def _normalize_outcome(
        value: CloudEventOutcome | str | None,
        *,
        context: NormalizationContext,
    ) -> tuple[
        CloudEventOutcome,
        NormalizationContext,
    ]:
        """Normalize event outcome."""

        return EventNormalizer._normalize_alias_enum(
            value,
            enum_type=CloudEventOutcome,
            aliases=EVENT_OUTCOME_ALIASES,
            default=CloudEventOutcome.UNKNOWN,
            field="event.outcome",
            context=context,
        )

    @staticmethod
    def _normalize_severity(
        value: CloudEventSeverity | str | None,
        *,
        context: NormalizationContext,
    ) -> tuple[
        CloudEventSeverity,
        NormalizationContext,
    ]:
        """Normalize event severity."""

        return EventNormalizer._normalize_alias_enum(
            value,
            enum_type=CloudEventSeverity,
            aliases=EVENT_SEVERITY_ALIASES,
            default=CloudEventSeverity.UNKNOWN,
            field="event.severity",
            context=context,
        )

    @staticmethod
    def _normalize_source_type(
        value: CloudEventSourceType | str | None,
        *,
        context: NormalizationContext,
    ) -> tuple[
        CloudEventSourceType,
        NormalizationContext,
    ]:
        """Normalize event source type."""

        aliases = {
            "audit":
                CloudEventSourceType.AUDIT_LOG,
            "audit log":
                CloudEventSourceType.AUDIT_LOG,
            "activity":
                CloudEventSourceType.ACTIVITY_LOG,
            "activity log":
                CloudEventSourceType.ACTIVITY_LOG,
            "health":
                CloudEventSourceType.HEALTH_SERVICE,
            "health service":
                CloudEventSourceType.HEALTH_SERVICE,
            "event bus":
                CloudEventSourceType.EVENT_BUS,
            "orchestrator":
                CloudEventSourceType.ORCHESTRATOR,
            "scheduler":
                CloudEventSourceType.SCHEDULER,
            "deployment":
                CloudEventSourceType.DEPLOYMENT_SYSTEM,
            "deployment system":
                CloudEventSourceType.DEPLOYMENT_SYSTEM,
            "identity provider":
                CloudEventSourceType.IDENTITY_PROVIDER,
            "idp":
                CloudEventSourceType.IDENTITY_PROVIDER,
            "security service":
                CloudEventSourceType.SECURITY_SERVICE,
            "application":
                CloudEventSourceType.APPLICATION,
            "provider":
                CloudEventSourceType.PROVIDER,
        }

        return EventNormalizer._normalize_alias_enum(
            value,
            enum_type=CloudEventSourceType,
            aliases=aliases,
            default=CloudEventSourceType.UNKNOWN,
            field="event.source_type",
            context=context,
        )

    @staticmethod
    def _normalize_alias_enum(
        value: Any,
        *,
        enum_type: type[StrEnum],
        aliases: Mapping[str, Any],
        default: Any,
        field: str,
        context: NormalizationContext,
    ) -> tuple[
        Any,
        NormalizationContext,
    ]:
        """Normalize a string enum using values and aliases."""

        if value is None:
            return (
                default,
                context,
            )

        if isinstance(
            value,
            enum_type,
        ):
            return (
                value,
                context,
            )

        normalized = (
            str(
                value
            )
            .strip()
            .lower()
            .replace(
                "-",
                "_",
            )
        )

        for member in enum_type:
            if normalized in {
                member.value,
                member.name.lower(),
            }:
                return (
                    member,
                    context,
                )

        alias_key = normalized.replace(
            "_",
            " ",
        )

        selected = aliases.get(
            alias_key
        )

        if selected is None:
            selected = aliases.get(
                normalized
            )

        if selected is None:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_VALUE,
                (
                    f"{field} could not be mapped."
                ),
                field=field,
                native_value=value,
            )

            selected = default

        return (
            selected,
            context,
        )

    # ------------------------------------------------------------------
    # Trace IDs
    # ------------------------------------------------------------------

    @staticmethod
    def _normalize_hex_id(
        value: Any,
        *,
        length: int,
        context: NormalizationContext,
        field: str,
    ) -> tuple[
        str | None,
        NormalizationContext,
    ]:
        """Normalize optional trace/span hexadecimal identifier."""

        if value is None:
            return (
                None,
                context,
            )

        text = "".join(
            character
            for character
            in str(
                value
            ).lower()
            if character
            in "0123456789abcdef"
        )

        if (
            len(
                text
            )
            != length
            or set(
                text
            )
            == {
                "0"
            }
        ):
            context = context.warn(
                NormalizationWarningCode.INVALID_VALUE,
                (
                    f"{field} is not a valid "
                    f"{length * 4}-bit hexadecimal ID."
                ),
                field=field,
            )

            return (
                None,
                context,
            )

        return (
            text,
            context,
        )


# ---------------------------------------------------------------------------
# Batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class EventNormalizationBatch:
    """Immutable normalized cloud-event batch."""

    results: tuple[
        EventNormalizationResult,
        ...
    ]

    context: NormalizationContext

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "results",
            tuple(
                self.results
            ),
        )

    @property
    def events(
        self,
    ) -> tuple[
        CloudEvent,
        ...
    ]:
        """Return emitted canonical events."""

        return tuple(
            result.event
            for result
            in self.results
            if result.event
            is not None
        )

    @property
    def unresolved_resource_ids(
        self,
    ) -> tuple[
        str,
        ...
    ]:
        """Return unresolved resource IDs."""

        return tuple(
            dict.fromkeys(
                resource_id
                for result
                in self.results
                for resource_id
                in result.unresolved_resource_ids
            )
        )

    @property
    def duplicate_count(
        self,
    ) -> int:
        """Return duplicate event count."""

        return sum(
            1
            for result
            in self.results
            if result.duplicate
        )

    @property
    def dropped_count(
        self,
    ) -> int:
        """Return dropped event count."""

        return sum(
            1
            for result
            in self.results
            if result.dropped
        )

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return deduplicated warnings."""

        selected: list[
            NormalizationWarning
        ] = []

        seen: set[
            tuple[
                str,
                str,
                str | None,
                str | None,
            ]
        ] = set()

        for result in self.results:
            for warning in result.warnings:
                key = (
                    warning.code.value,
                    warning.message,
                    warning.field,
                    warning.resource_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                selected.append(
                    warning
                )

        return tuple(
            selected
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return event-normalization summary."""

        categories = Counter(
            event.category.value
            for event
            in self.events
        )

        actions = Counter(
            event.action.value
            for event
            in self.events
        )

        outcomes = Counter(
            event.outcome.value
            for event
            in self.events
        )

        severities = Counter(
            event.severity.value
            for event
            in self.events
        )

        resources = {
            event.resource.resource_id
            for event
            in self.events
            if event.resource
            is not None
        }

        return {
            "input_count": (
                len(
                    self.results
                )
            ),
            "event_count": (
                len(
                    self.events
                )
            ),
            "resource_count": (
                len(
                    resources
                )
            ),
            "unresolved_resource_count": (
                len(
                    self.unresolved_resource_ids
                )
            ),
            "duplicate_count": (
                self.duplicate_count
            ),
            "dropped_count": (
                self.dropped_count
            ),
            "warning_count": (
                len(
                    self.warnings
                )
            ),
            "by_category": dict(
                sorted(
                    categories.items()
                )
            ),
            "by_action": dict(
                sorted(
                    actions.items()
                )
            ),
            "by_outcome": dict(
                sorted(
                    outcomes.items()
                )
            ),
            "by_severity": dict(
                sorted(
                    severities.items()
                )
            ),
            "collection_id": (
                self.context.collection_id
            ),
        }


# ---------------------------------------------------------------------------
# Convenience functions
# ---------------------------------------------------------------------------

def normalize_event(
    context: NormalizationContext,
    *,
    resources: Iterable[
        CloudResource
    ] = (),
    event_id: Any,
    event_type: Any,
    timestamp: Any,
    observed_timestamp: Any = None,
    resource: ResourceRef | None = None,
    resource_id: str | None = None,
    related_resource_ids: Iterable[
        str
    ] = (),
    category: (
        CloudEventCategory
        | str
        | None
    ) = None,
    action: (
        CloudEventAction
        | str
        | None
    ) = None,
    outcome: (
        CloudEventOutcome
        | str
        | None
    ) = None,
    severity: (
        CloudEventSeverity
        | str
        | None
    ) = None,
    source_type: (
        CloudEventSourceType
        | str
        | None
    ) = None,
    actor: EventActorInput | None = None,
    name: Any = None,
    message: Any = None,
    reason_code: Any = None,
    trace_id: Any = None,
    span_id: Any = None,
    attributes: Any = None,
    provider_event_id: Any = None,
    source_operation: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> EventNormalizationResult:
    """Normalize one provider cloud event."""

    return EventNormalizer(
        context,
        resources=resources,
    ).normalize(
        EventNormalizationInput(
            event_id=event_id,
            event_type=event_type,
            timestamp=timestamp,
            observed_timestamp=(
                observed_timestamp
            ),
            resource=resource,
            resource_id=resource_id,
            related_resource_ids=tuple(
                related_resource_ids
            ),
            category=category,
            action=action,
            outcome=outcome,
            severity=severity,
            source_type=source_type,
            actor=actor,
            name=name,
            message=message,
            reason_code=reason_code,
            trace_id=trace_id,
            span_id=span_id,
            attributes=attributes,
            provider_event_id=(
                provider_event_id
            ),
            source_operation=(
                source_operation
            ),
            metadata=(
                metadata
                or {}
            ),
        )
    )


def normalize_events(
    context: NormalizationContext,
    values: Iterable[
        EventNormalizationInput
    ],
    *,
    resources: Iterable[
        CloudResource
    ] = (),
) -> EventNormalizationBatch:
    """Normalize several provider events."""

    normalizer = EventNormalizer(
        context,
        resources=resources,
    )

    results = tuple(
        normalizer.normalize(
            value
        )
        for value
        in values
    )

    return EventNormalizationBatch(
        results=results,
        context=(
            normalizer.context
        ),
    )


# ---------------------------------------------------------------------------
# Diagnostic representation
# ---------------------------------------------------------------------------

def event_normalization_data(
    batch: EventNormalizationBatch,
) -> dict[str, Any]:
    """Return safe event-normalization output."""

    return {
        "summary": (
            batch.summary()
        ),
        "events": [
            {
                "event_id": (
                    event.event_id
                ),
                "provider_event_id": (
                    event.provider_event_id
                ),
                "event_type": (
                    event.event_type
                ),
                "category": (
                    event.category.value
                ),
                "action": (
                    event.action.value
                ),
                "outcome": (
                    event.outcome.value
                ),
                "severity": (
                    event.severity.value
                ),
                "source_type": (
                    event.source_type.value
                ),
                "resource_id": (
                    event.resource.resource_id
                    if event.resource
                    else None
                ),
                "related_resource_ids": [
                    resource.resource_id
                    for resource
                    in event.related_resources
                ],
                "actor_resource_id": (
                    event.actor.resource.resource_id
                    if (
                        event.actor
                        and event.actor.resource
                    )
                    else None
                ),
                "actor_id": (
                    event.actor.actor_id
                    if event.actor
                    else None
                ),
                "name": (
                    event.name
                ),
                "message": (
                    event.message
                ),
                "reason_code": (
                    event.reason_code
                ),
                "trace_id": (
                    event.trace_id
                ),
                "span_id": (
                    event.span_id
                ),
                "timestamp": (
                    event.timestamp.isoformat()
                ),
                "observed_timestamp": (
                    event.observed_timestamp.isoformat()
                ),
                "attributes": dict(
                    event.attributes
                ),
            }
            for event
            in batch.events
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CloudEvent",
    "CloudEventAction",
    "CloudEventActor",
    "CloudEventCategory",
    "CloudEventOutcome",
    "CloudEventSeverity",
    "CloudEventSourceType",
    "EVENT_ACTION_ALIASES",
    "EVENT_CATEGORY_ALIASES",
    "EVENT_OUTCOME_ALIASES",
    "EVENT_SEVERITY_ALIASES",
    "EventActorInput",
    "EventNormalizationBatch",
    "EventNormalizationInput",
    "EventNormalizationResult",
    "EventNormalizer",
    "EventResourceIndex",
    "event_normalization_data",
    "normalize_event",
    "normalize_events",
]
