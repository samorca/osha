"""
Serverless function modeling and analysis for the OSHA cloud collector.

This module provides provider-neutral serverless function intelligence for
services such as:

- AWS Lambda
- Azure Functions
- Google Cloud Functions
- Google Cloud Run functions
- IBM Cloud Functions
- IBM Code Engine functions
- other function-as-a-service platforms

It models:

- function runtime
- architecture
- memory allocation
- timeout configuration
- ephemeral storage
- concurrency
- reserved concurrency
- provisioned concurrency
- versions
- aliases
- event sources
- destinations
- dead-letter destinations
- network attachment
- cold starts
- invocation latency
- invocation failures
- asynchronous event age
- throttling
- timeout pressure
- concurrency pressure

The module is observational. It does not invoke functions, retrieve secret
environment variables, alter concurrency, publish versions, move aliases,
or change event-source configuration.

Secret environment values, credentials, tokens, request bodies, event
payloads, function source code, and customer data must never be stored here.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    HealthStatus,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    ManagedService,
    ServiceClass,
)
from .metrics import (
    ServiceMetricBatch,
    ServiceMetricIndex,
    ServiceMetricName,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        timezone.utc
    )


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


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
# Invocation model
# ---------------------------------------------------------------------------

class ServerlessInvocationMode(StrEnum):
    """Function invocation model."""

    SYNCHRONOUS = "synchronous"

    ASYNCHRONOUS = "asynchronous"

    STREAMING = "streaming"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Event source type
# ---------------------------------------------------------------------------

class ServerlessEventSourceType(StrEnum):
    """Normalized function trigger type."""

    HTTP = "http"

    API_GATEWAY = "api_gateway"

    QUEUE = "queue"

    TOPIC = "topic"

    STREAM = "stream"

    EVENT_BUS = "event_bus"

    OBJECT_STORAGE = "object_storage"

    DATABASE = "database"

    SCHEDULE = "schedule"

    TIMER = "timer"

    WEBSOCKET = "websocket"

    PROVIDER = "provider"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Destination type
# ---------------------------------------------------------------------------

class ServerlessDestinationType(StrEnum):
    """Function output/destination classification."""

    SUCCESS = "success"

    FAILURE = "failure"

    DEAD_LETTER = "dead_letter"

    ASYNC = "async"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Performance state
# ---------------------------------------------------------------------------

class ServerlessPerformanceState(StrEnum):
    """Policy-derived serverless performance state."""

    HEALTHY = "healthy"

    DEGRADED = "degraded"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Function version
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessVersion:
    """Published serverless function version."""

    version: str

    resource: ResourceRef | None = None

    code_hash: str | None = None

    runtime_version: str | None = None

    created_at: datetime | None = None

    traffic_percent: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "version",
            _require_text(
                "version",
                self.version,
            ),
        )

        if self.created_at is not None:
            object.__setattr__(
                self,
                "created_at",
                _as_utc(
                    "created_at",
                    self.created_at,
                ),
            )

        if self.traffic_percent is not None:
            if not (
                0.0
                <= self.traffic_percent
                <= 100.0
            ):
                raise ValueError(
                    "traffic_percent must be "
                    "between 0 and 100"
                )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Alias
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessAlias:
    """Stable alias pointing to one or more function versions."""

    name: str

    primary_version: str

    secondary_version: str | None = None

    secondary_weight_percent: float | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        object.__setattr__(
            self,
            "primary_version",
            _require_text(
                "primary_version",
                self.primary_version,
            ),
        )

        if (
            self.secondary_weight_percent
            is not None
        ):
            if not (
                0.0
                <= self.secondary_weight_percent
                <= 100.0
            ):
                raise ValueError(
                    "secondary_weight_percent "
                    "must be between 0 and 100"
                )

            if self.secondary_version is None:
                raise ValueError(
                    "secondary_version is required "
                    "when secondary traffic weight "
                    "is configured"
                )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Event source
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessEventSource:
    """Normalized serverless trigger/event source."""

    source_id: str

    source_type: ServerlessEventSourceType

    resource: ResourceRef | None = None

    enabled: bool = True

    invocation_mode: ServerlessInvocationMode = (
        ServerlessInvocationMode.UNKNOWN
    )

    batch_size: int | None = None

    maximum_batching_window_seconds: float | None = None

    maximum_retry_attempts: int | None = None

    maximum_event_age_seconds: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "source_id",
            _require_text(
                "source_id",
                self.source_id,
            ),
        )

        for name in (
            "batch_size",
            "maximum_retry_attempts",
            "maximum_event_age_seconds",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        if (
            self.maximum_batching_window_seconds
            is not None
            and self.maximum_batching_window_seconds
            < 0
        ):
            raise ValueError(
                "maximum_batching_window_seconds "
                "must not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Destination
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessDestination:
    """Normalized serverless invocation destination."""

    destination_id: str

    destination_type: ServerlessDestinationType

    resource: ResourceRef | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "destination_id",
            _require_text(
                "destination_id",
                self.destination_id,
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
# Function configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessFunction:
    """Detailed provider-neutral serverless function."""

    service: ManagedService

    handler: str | None = None

    invocation_mode: ServerlessInvocationMode = (
        ServerlessInvocationMode.UNKNOWN
    )

    reserved_concurrency: int | None = None

    provisioned_concurrency: int | None = None

    environment_variable_names: tuple[
        str,
        ...
    ] = ()

    versions: tuple[
        ServerlessVersion,
        ...
    ] = ()

    aliases: tuple[
        ServerlessAlias,
        ...
    ] = ()

    event_sources: tuple[
        ServerlessEventSource,
        ...
    ] = ()

    destinations: tuple[
        ServerlessDestination,
        ...
    ] = ()

    dead_letter_resource_id: str | None = None

    tracing_enabled: bool | None = None

    network_attached: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.service.service_class
            != ServiceClass.SERVERLESS
        ):
            raise ValueError(
                "ServerlessFunction requires "
                "ServiceClass.SERVERLESS"
            )

        for name in (
            "reserved_concurrency",
            "provisioned_concurrency",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        # Names are allowed, values are deliberately not modeled.
        object.__setattr__(
            self,
            "environment_variable_names",
            tuple(
                dict.fromkeys(
                    str(name)
                    for name
                    in self.environment_variable_names
                    if str(name).strip()
                )
            ),
        )

        object.__setattr__(
            self,
            "versions",
            tuple(
                self.versions
            ),
        )

        object.__setattr__(
            self,
            "aliases",
            tuple(
                self.aliases
            ),
        )

        object.__setattr__(
            self,
            "event_sources",
            tuple(
                self.event_sources
            ),
        )

        object.__setattr__(
            self,
            "destinations",
            tuple(
                self.destinations
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def resource(
        self,
    ) -> ResourceRef:
        """Return canonical function resource reference."""

        return self.service.resource.ref


# ---------------------------------------------------------------------------
# Function metrics
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessTelemetry:
    """Latest normalized serverless telemetry snapshot."""

    invocations: float | None = None

    invocation_rate: float | None = None

    duration_ms: float | None = None

    error_rate: float | None = None

    throttle_rate: float | None = None

    concurrency: float | None = None

    concurrency_utilization: float | None = None

    timeouts_delta: float | None = None

    retries_delta: float | None = None

    observed_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in (
            "invocations",
            "invocation_rate",
            "duration_ms",
            "error_rate",
            "throttle_rate",
            "concurrency",
            "concurrency_utilization",
            "timeouts_delta",
            "retries_delta",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        for name in (
            "error_rate",
            "throttle_rate",
            "concurrency_utilization",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value > 100.0
            ):
                raise ValueError(
                    f"{name} must not "
                    "exceed 100"
                )

        if self.observed_at is not None:
            object.__setattr__(
                self,
                "observed_at",
                _as_utc(
                    "observed_at",
                    self.observed_at,
                ),
            )


# ---------------------------------------------------------------------------
# Function policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessPolicy:
    """Policy for interpreting serverless function telemetry."""

    duration_warning_ratio: float = 0.80

    duration_critical_ratio: float = 0.95

    error_warning_percent: float = 1.0

    error_critical_percent: float = 5.0

    throttle_warning_percent: float = 1.0

    throttle_critical_percent: float = 10.0

    concurrency_warning_percent: float = 80.0

    concurrency_critical_percent: float = 95.0

    timeout_warning_delta: float = 1.0

    timeout_critical_delta: float = 20.0

    require_tracing: bool = False

    def __post_init__(self) -> None:
        if not (
            0.0
            < self.duration_warning_ratio
            < 1.0
        ):
            raise ValueError(
                "duration_warning_ratio must "
                "be between 0 and 1"
            )

        if not (
            self.duration_warning_ratio
            < self.duration_critical_ratio
            <= 1.0
        ):
            raise ValueError(
                "duration_critical_ratio must "
                "exceed warning ratio and "
                "be no greater than 1"
            )

        pairs = (
            (
                self.error_warning_percent,
                self.error_critical_percent,
            ),
            (
                self.throttle_warning_percent,
                self.throttle_critical_percent,
            ),
            (
                self.concurrency_warning_percent,
                self.concurrency_critical_percent,
            ),
        )

        for warning, critical in pairs:
            if not (
                0.0
                <= warning
                < critical
                <= 100.0
            ):
                raise ValueError(
                    "percentage thresholds must "
                    "satisfy 0 <= warning < "
                    "critical <= 100"
                )

        if (
            self.timeout_warning_delta < 0
            or self.timeout_critical_delta
            < self.timeout_warning_delta
        ):
            raise ValueError(
                "invalid timeout thresholds"
            )


# ---------------------------------------------------------------------------
# Function assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServerlessAssessment:
    """Serverless function-specific health assessment."""

    resource: ResourceRef

    state: ServerlessPerformanceState

    health: HealthStatus

    telemetry: ServerlessTelemetry

    reasons: tuple[str, ...]

    evaluated_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
            ),
        )

        object.__setattr__(
            self,
            "evaluated_at",
            _as_utc(
                "evaluated_at",
                self.evaluated_at,
            ),
        )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class ServerlessAnalyzer:
    """Analyze serverless configuration and normalized service telemetry."""

    __slots__ = (
        "_function",
        "_metrics",
        "_policy",
    )

    def __init__(
        self,
        function: ServerlessFunction,
        metrics: ServiceMetricBatch | ServiceMetricIndex,
        *,
        policy: ServerlessPolicy | None = None,
    ) -> None:
        self._function = (
            function
        )

        self._metrics = (
            metrics
            if isinstance(
                metrics,
                ServiceMetricIndex,
            )
            else ServiceMetricIndex(
                metrics
            )
        )

        self._policy = (
            policy
            or ServerlessPolicy()
        )

    @property
    def function(
        self,
    ) -> ServerlessFunction:
        """Return analyzed function."""

        return self._function

    # ------------------------------------------------------------------
    # Latest metrics
    # ------------------------------------------------------------------

    def _latest(
        self,
        name: ServiceMetricName,
    ) -> float | None:
        """Return latest normalized metric."""

        point = (
            self._metrics.latest(
                resource_id=(
                    self._function.service.resource.resource_id
                ),
                name=name,
            )
        )

        if point is None:
            return None

        return float(
            point.value
        )

    def _counter_delta(
        self,
        name: ServiceMetricName,
    ) -> float | None:
        """Return aggregate delta between the latest two counter samples."""

        points = tuple(
            point
            for point
            in self._metrics.resource(
                self._function.service.resource.resource_id
            )
            if point.name
            == name
        )

        groups: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            list[Any],
        ] = defaultdict(
            list
        )

        for point in points:
            key = tuple(
                sorted(
                    point.dimensions.items()
                )
            )

            groups[
                key
            ].append(
                point
            )

        total = 0.0

        usable = False

        for series in groups.values():
            ordered = sorted(
                series,
                key=lambda point: (
                    point.timestamp
                ),
            )

            if len(ordered) < 2:
                continue

            usable = True

            previous = float(
                ordered[-2].value
            )

            current = float(
                ordered[-1].value
            )

            delta = (
                current - previous
            )

            if delta < 0:
                delta = max(
                    0.0,
                    current,
                )

            total += (
                delta
            )

        return (
            total
            if usable
            else None
        )

    # ------------------------------------------------------------------
    # Telemetry
    # ------------------------------------------------------------------

    def telemetry(
        self,
    ) -> ServerlessTelemetry:
        """Return current function-specific telemetry snapshot."""

        points = (
            self._metrics.resource(
                self._function.service.resource.resource_id
            )
        )

        observed_at = (
            max(
                (
                    point.timestamp
                    for point
                    in points
                ),
                default=None,
            )
        )

        return ServerlessTelemetry(
            invocations=(
                self._latest(
                    ServiceMetricName.INVOCATIONS
                )
            ),
            invocation_rate=(
                self._latest(
                    ServiceMetricName.INVOCATION_RATE
                )
            ),
            duration_ms=(
                self._latest(
                    ServiceMetricName.DURATION
                )
            ),
            error_rate=(
                self._latest(
                    ServiceMetricName.ERROR_RATE
                )
            ),
            throttle_rate=(
                self._latest(
                    ServiceMetricName.THROTTLE_RATE
                )
            ),
            concurrency=(
                self._latest(
                    ServiceMetricName.CONCURRENCY
                )
            ),
            concurrency_utilization=(
                self._latest(
                    ServiceMetricName.CONCURRENCY_UTILIZATION
                )
            ),
            timeouts_delta=(
                self._counter_delta(
                    ServiceMetricName.TIMEOUTS
                )
            ),
            retries_delta=(
                self._counter_delta(
                    ServiceMetricName.RETRIES
                )
            ),
            observed_at=(
                observed_at
            ),
        )

    # ------------------------------------------------------------------
    # Assessment
    # ------------------------------------------------------------------

    def assess(
        self,
        *,
        now: datetime | None = None,
    ) -> ServerlessAssessment:
        """Evaluate serverless-specific operational health."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        telemetry = (
            self.telemetry()
        )

        reasons: list[
            str
        ] = []

        state = (
            ServerlessPerformanceState.HEALTHY
        )

        health = (
            HealthStatus.HEALTHY
        )

        # Error rate.
        if (
            telemetry.error_rate
            is not None
            and telemetry.error_rate
            >= self._policy.error_critical_percent
        ):
            state = (
                ServerlessPerformanceState.CRITICAL
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "function error rate exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.error_rate
            is not None
            and telemetry.error_rate
            >= self._policy.error_warning_percent
        ):
            state = (
                ServerlessPerformanceState.DEGRADED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "function error rate exceeds "
                "warning policy threshold"
            )

        # Throttling.
        if (
            telemetry.throttle_rate
            is not None
            and telemetry.throttle_rate
            >= self._policy.throttle_critical_percent
        ):
            state = (
                ServerlessPerformanceState.CRITICAL
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "function throttling exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.throttle_rate
            is not None
            and telemetry.throttle_rate
            >= self._policy.throttle_warning_percent
            and health
            != HealthStatus.CRITICAL
        ):
            state = (
                ServerlessPerformanceState.DEGRADED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "function throttling exceeds "
                "warning policy threshold"
            )

        # Concurrency pressure.
        if (
            telemetry.concurrency_utilization
            is not None
            and telemetry.concurrency_utilization
            >= self._policy.concurrency_critical_percent
        ):
            state = (
                ServerlessPerformanceState.CRITICAL
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "function concurrency utilization "
                "exceeds critical policy threshold"
            )

        elif (
            telemetry.concurrency_utilization
            is not None
            and telemetry.concurrency_utilization
            >= self._policy.concurrency_warning_percent
            and health
            != HealthStatus.CRITICAL
        ):
            state = (
                ServerlessPerformanceState.DEGRADED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "function concurrency utilization "
                "exceeds warning policy threshold"
            )

        # Timeout growth.
        if (
            telemetry.timeouts_delta
            is not None
            and telemetry.timeouts_delta
            >= self._policy.timeout_critical_delta
        ):
            state = (
                ServerlessPerformanceState.CRITICAL
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "function timeout growth exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.timeouts_delta
            is not None
            and telemetry.timeouts_delta
            >= self._policy.timeout_warning_delta
            and health
            != HealthStatus.CRITICAL
        ):
            state = (
                ServerlessPerformanceState.DEGRADED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "function timeout growth exceeds "
                "warning policy threshold"
            )

        # Duration relative to configured timeout.
        runtime = (
            self._function.service.runtime
        )

        if (
            runtime is not None
            and runtime.timeout_seconds
            is not None
            and runtime.timeout_seconds > 0
            and telemetry.duration_ms
            is not None
        ):
            timeout_ms = (
                runtime.timeout_seconds
                * 1000.0
            )

            duration_ratio = (
                telemetry.duration_ms
                / timeout_ms
            )

            if (
                duration_ratio
                >= self._policy.duration_critical_ratio
            ):
                state = (
                    ServerlessPerformanceState.CRITICAL
                )

                health = (
                    HealthStatus.CRITICAL
                )

                reasons.append(
                    "function duration is close "
                    "to configured timeout"
                )

            elif (
                duration_ratio
                >= self._policy.duration_warning_ratio
                and health
                != HealthStatus.CRITICAL
            ):
                state = (
                    ServerlessPerformanceState.DEGRADED
                )

                health = (
                    HealthStatus.DEGRADED
                )

                reasons.append(
                    "function duration is approaching "
                    "configured timeout"
                )

        # Optional tracing policy.
        if (
            self._policy.require_tracing
            and self._function.tracing_enabled
            is False
            and health
            == HealthStatus.HEALTHY
        ):
            state = (
                ServerlessPerformanceState.DEGRADED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "distributed tracing is required "
                "by serverless policy"
            )

        if (
            telemetry.observed_at is None
            and not reasons
        ):
            state = (
                ServerlessPerformanceState.UNKNOWN
            )

            health = (
                HealthStatus.UNKNOWN
            )

            reasons.append(
                "no serverless telemetry "
                "is available"
            )

        elif not reasons:
            reasons.append(
                "serverless function is within "
                "configured operational policy"
            )

        return ServerlessAssessment(
            resource=(
                self._function.service.resource.ref
            ),
            state=state,
            health=health,
            telemetry=telemetry,
            reasons=tuple(
                reasons
            ),
            evaluated_at=(
                evaluated_at
            ),
        )

    # ------------------------------------------------------------------
    # Topology relationships
    # ------------------------------------------------------------------

    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Build serverless trigger/destination topology relationships."""

        relationships: list[
            CloudRelationship
        ] = []

        seen: set[
            tuple[
                str,
                str,
                RelationshipType,
            ]
        ] = set()

        function_ref = (
            self._function.service.resource.ref
        )

        def add(
            source: ResourceRef,
            target: ResourceRef,
            relationship: RelationshipType,
            evidence: str,
            *,
            attributes: Mapping[str, Any] | None = None,
        ) -> None:
            if (
                source.resource_id
                == target.resource_id
            ):
                return

            key = (
                source.resource_id,
                target.resource_id,
                relationship,
            )

            if key in seen:
                return

            seen.add(
                key
            )

            relationships.append(
                CloudRelationship(
                    source=source,
                    target=target,
                    relationship=(
                        relationship
                    ),
                    confidence=1.0,
                    evidence=(
                        evidence,
                    ),
                    attributes=(
                        attributes
                        or {}
                    ),
                )
            )

        for source in (
            self._function.event_sources
        ):
            if (
                source.resource
                is None
            ):
                continue

            add(
                source.resource,
                function_ref,
                RelationshipType.TRIGGERS,
                (
                    "normalized serverless "
                    "event source triggers function"
                ),
                attributes={
                    "serverless.event_source.type": (
                        source.source_type.value
                    ),
                    "serverless.invocation.mode": (
                        source.invocation_mode.value
                    ),
                },
            )

        for destination in (
            self._function.destinations
        ):
            if (
                destination.resource
                is None
            ):
                continue

            add(
                function_ref,
                destination.resource,
                RelationshipType.ROUTES_TO,
                (
                    "normalized serverless "
                    "destination"
                ),
                attributes={
                    "serverless.destination.type": (
                        destination.destination_type.value
                    ),
                },
            )

        # Versions may themselves be canonical resources when a provider
        # exposes version-level inventory.
        for version in (
            self._function.versions
        ):
            if version.resource is None:
                continue

            add(
                version.resource,
                function_ref,
                RelationshipType.BELONGS_TO,
                (
                    "serverless function version "
                    "belongs to function"
                ),
                attributes={
                    "serverless.version": (
                        version.version
                    ),
                    "serverless.traffic_percent": (
                        version.traffic_percent
                    ),
                },
            )

        return tuple(
            relationships
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Return serverless intelligence suitable for OSHA's console."""

        assessment = (
            self.assess(
                now=now
            )
        )

        telemetry = (
            assessment.telemetry
        )

        runtime = (
            self._function.service.runtime
        )

        return {
            "resource_id": (
                assessment.resource.resource_id
            ),
            "state": (
                assessment.state.value
            ),
            "health": (
                assessment.health.value
            ),
            "reasons": list(
                assessment.reasons
            ),
            "configuration": {
                "handler": (
                    self._function.handler
                ),
                "invocation_mode": (
                    self._function.invocation_mode.value
                ),
                "runtime": (
                    runtime.runtime
                    if runtime
                    else None
                ),
                "runtime_version": (
                    runtime.runtime_version
                    if runtime
                    else None
                ),
                "architecture": (
                    runtime.architecture
                    if runtime
                    else None
                ),
                "memory_bytes": (
                    runtime.memory_bytes
                    if runtime
                    else None
                ),
                "timeout_seconds": (
                    runtime.timeout_seconds
                    if runtime
                    else None
                ),
                "reserved_concurrency": (
                    self._function.reserved_concurrency
                ),
                "provisioned_concurrency": (
                    self._function.provisioned_concurrency
                ),
                "tracing_enabled": (
                    self._function.tracing_enabled
                ),
                "network_attached": (
                    self._function.network_attached
                ),
                "version_count": (
                    len(
                        self._function.versions
                    )
                ),
                "alias_count": (
                    len(
                        self._function.aliases
                    )
                ),
                "event_source_count": (
                    len(
                        self._function.event_sources
                    )
                ),
            },
            "telemetry": {
                "invocations": (
                    telemetry.invocations
                ),
                "invocation_rate": (
                    telemetry.invocation_rate
                ),
                "duration_ms": (
                    telemetry.duration_ms
                ),
                "error_rate": (
                    telemetry.error_rate
                ),
                "throttle_rate": (
                    telemetry.throttle_rate
                ),
                "concurrency": (
                    telemetry.concurrency
                ),
                "concurrency_utilization": (
                    telemetry.concurrency_utilization
                ),
                "timeouts_delta": (
                    telemetry.timeouts_delta
                ),
                "retries_delta": (
                    telemetry.retries_delta
                ),
                "observed_at": (
                    telemetry.observed_at.isoformat()
                    if telemetry.observed_at
                    else None
                ),
            },
            "versions": [
                {
                    "version": (
                        version.version
                    ),
                    "resource_id": (
                        version.resource.resource_id
                        if version.resource
                        else None
                    ),
                    "runtime_version": (
                        version.runtime_version
                    ),
                    "traffic_percent": (
                        version.traffic_percent
                    ),
                    "created_at": (
                        version.created_at.isoformat()
                        if version.created_at
                        else None
                    ),
                }
                for version
                in self._function.versions
            ],
            "aliases": [
                {
                    "name": (
                        alias.name
                    ),
                    "primary_version": (
                        alias.primary_version
                    ),
                    "secondary_version": (
                        alias.secondary_version
                    ),
                    "secondary_weight_percent": (
                        alias.secondary_weight_percent
                    ),
                }
                for alias
                in self._function.aliases
            ],
            "event_sources": [
                {
                    "source_id": (
                        source.source_id
                    ),
                    "type": (
                        source.source_type.value
                    ),
                    "resource_id": (
                        source.resource.resource_id
                        if source.resource
                        else None
                    ),
                    "enabled": (
                        source.enabled
                    ),
                    "invocation_mode": (
                        source.invocation_mode.value
                    ),
                    "batch_size": (
                        source.batch_size
                    ),
                }
                for source
                in self._function.event_sources
            ],
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "ServerlessAlias",
    "ServerlessAnalyzer",
    "ServerlessAssessment",
    "ServerlessDestination",
    "ServerlessDestinationType",
    "ServerlessEventSource",
    "ServerlessEventSourceType",
    "ServerlessFunction",
    "ServerlessInvocationMode",
    "ServerlessPerformanceState",
    "ServerlessPolicy",
    "ServerlessTelemetry",
    "ServerlessVersion",
]
