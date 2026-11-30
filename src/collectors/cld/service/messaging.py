"""
Messaging-service modeling and analysis for the OSHA cloud collector.

This module provides provider-neutral messaging intelligence for:

- queues
- topics
- publish/subscribe services
- event buses
- dead-letter queues
- subscriptions
- producers
- consumers
- delivery attempts
- queue backlog
- message age
- delivery failures
- consumer lag
- messaging topology

Examples of supported provider services include:

- AWS SQS
- AWS SNS
- AWS EventBridge
- Azure Service Bus
- Azure Event Grid
- Azure Queue Storage
- Google Pub/Sub
- Google Eventarc
- IBM Event Streams
- RabbitMQ
- Apache Kafka-compatible managed services

The module consumes normalized ManagedService and ServiceMetric telemetry.

It is observational. It does not publish, receive, acknowledge, delete,
replay, inspect, or modify messages.

Message bodies, headers containing secrets, credentials, authentication
tokens, connection strings, and customer payloads must never be stored.
"""

from __future__ import annotations

from collections import Counter, defaultdict, deque
from collections.abc import Mapping, Sequence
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
    DeliverySemantics,
    ManagedService,
    ServiceClass,
    ServiceInventory,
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
# Messaging resource type
# ---------------------------------------------------------------------------

class MessagingResourceType(StrEnum):
    """Normalized messaging resource type."""

    QUEUE = "queue"

    TOPIC = "topic"

    SUBSCRIPTION = "subscription"

    EVENT_BUS = "event_bus"

    STREAM = "stream"

    DEAD_LETTER_QUEUE = (
        "dead_letter_queue"
    )

    CONSUMER_GROUP = (
        "consumer_group"
    )

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Subscription protocol
# ---------------------------------------------------------------------------

class SubscriptionProtocol(StrEnum):
    """Normalized subscription delivery protocol."""

    QUEUE = "queue"

    HTTP = "http"

    HTTPS = "https"

    EMAIL = "email"

    SMS = "sms"

    FUNCTION = "function"

    STREAM = "stream"

    WEBHOOK = "webhook"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Delivery state
# ---------------------------------------------------------------------------

class MessagingDeliveryState(StrEnum):
    """Observed health of message delivery."""

    HEALTHY = "healthy"

    BACKLOGGED = "backlogged"

    DELAYED = "delayed"

    DEGRADED = "degraded"

    FAILED = "failed"

    IDLE = "idle"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Protection state
# ---------------------------------------------------------------------------

class MessagingProtectionState(StrEnum):
    """Dead-letter and retry protection state."""

    PROTECTED = "protected"

    PARTIAL = "partial"

    UNPROTECTED = "unprotected"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Producer
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessageProducer:
    """Resource that publishes messages or events."""

    producer_id: str

    resource: ResourceRef | None = None

    operation: str | None = None

    enabled: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "producer_id",
            _require_text(
                "producer_id",
                self.producer_id,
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
# Consumer
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessageConsumer:
    """Resource that consumes messages or events."""

    consumer_id: str

    resource: ResourceRef | None = None

    consumer_group: str | None = None

    enabled: bool = True

    batch_size: int | None = None

    maximum_concurrency: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "consumer_id",
            _require_text(
                "consumer_id",
                self.consumer_id,
            ),
        )

        for name in (
            "batch_size",
            "maximum_concurrency",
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

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Subscription
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessagingSubscription:
    """Normalized messaging subscription."""

    subscription_id: str

    destination: ResourceRef | None = None

    protocol: SubscriptionProtocol = (
        SubscriptionProtocol.UNKNOWN
    )

    enabled: bool = True

    filter_expression_id: str | None = None

    raw_delivery: bool | None = None

    retry_limit: int | None = None

    dead_letter_resource: ResourceRef | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "subscription_id",
            _require_text(
                "subscription_id",
                self.subscription_id,
            ),
        )

        if (
            self.retry_limit is not None
            and self.retry_limit < 0
        ):
            raise ValueError(
                "retry_limit must not "
                "be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Messaging service
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessagingService:
    """Detailed provider-neutral messaging service."""

    service: ManagedService

    resource_type: MessagingResourceType

    delivery_semantics: DeliverySemantics = (
        DeliverySemantics.UNKNOWN
    )

    producers: tuple[
        MessageProducer,
        ...
    ] = ()

    consumers: tuple[
        MessageConsumer,
        ...
    ] = ()

    subscriptions: tuple[
        MessagingSubscription,
        ...
    ] = ()

    dead_letter_resource: ResourceRef | None = None

    retry_limit: int | None = None

    message_retention_seconds: int | None = None

    visibility_timeout_seconds: int | None = None

    delivery_delay_seconds: int | None = None

    maximum_message_size_bytes: int | None = None

    fifo: bool | None = None

    content_based_deduplication: bool | None = None

    encryption_enabled: bool | None = None

    ordering_enabled: bool | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if self.service.service_class not in {
            ServiceClass.QUEUE,
            ServiceClass.TOPIC,
            ServiceClass.MESSAGING,
            ServiceClass.EVENT_BUS,
            ServiceClass.STREAM,
        }:
            raise ValueError(
                "MessagingService requires a "
                "messaging-related service class"
            )

        object.__setattr__(
            self,
            "producers",
            tuple(
                self.producers
            ),
        )

        object.__setattr__(
            self,
            "consumers",
            tuple(
                self.consumers
            ),
        )

        object.__setattr__(
            self,
            "subscriptions",
            tuple(
                self.subscriptions
            ),
        )

        for name in (
            "retry_limit",
            "message_retention_seconds",
            "visibility_timeout_seconds",
            "delivery_delay_seconds",
            "maximum_message_size_bytes",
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
        """Return messaging resource reference."""

        return self.service.resource.ref


# ---------------------------------------------------------------------------
# Messaging telemetry
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessagingTelemetry:
    """Latest normalized messaging telemetry."""

    queue_depth: float | None = None

    visible_messages: float | None = None

    inflight_messages: float | None = None

    delayed_messages: float | None = None

    oldest_message_age_seconds: float | None = None

    dead_letter_messages: float | None = None

    message_rate: float | None = None

    processing_latency_ms: float | None = None

    consumer_lag: float | None = None

    consumer_lag_seconds: float | None = None

    published_delta: float | None = None

    processed_delta: float | None = None

    failed_delta: float | None = None

    retry_delta: float | None = None

    observed_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in (
            "queue_depth",
            "visible_messages",
            "inflight_messages",
            "delayed_messages",
            "oldest_message_age_seconds",
            "dead_letter_messages",
            "message_rate",
            "processing_latency_ms",
            "consumer_lag",
            "consumer_lag_seconds",
            "published_delta",
            "processed_delta",
            "failed_delta",
            "retry_delta",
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
# Messaging policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessagingPolicy:
    """Policy used to evaluate messaging performance and protection."""

    queue_depth_warning: float = 1000.0

    queue_depth_critical: float = 10000.0

    message_age_warning_seconds: float = 60.0

    message_age_critical_seconds: float = 300.0

    dead_letter_warning: float = 1.0

    dead_letter_critical: float = 100.0

    consumer_lag_warning: float = 1000.0

    consumer_lag_critical: float = 10000.0

    consumer_lag_time_warning_seconds: float = 60.0

    consumer_lag_time_critical_seconds: float = 300.0

    processing_latency_warning_ms: float = 1000.0

    processing_latency_critical_ms: float = 5000.0

    minimum_processing_ratio: float = 0.90

    critical_processing_ratio: float = 0.50

    require_dead_letter: bool = False

    require_encryption: bool = False

    require_consumers: bool = False

    def __post_init__(self) -> None:
        pairs = (
            (
                "queue_depth",
                self.queue_depth_warning,
                self.queue_depth_critical,
            ),
            (
                "message_age",
                self.message_age_warning_seconds,
                self.message_age_critical_seconds,
            ),
            (
                "dead_letter",
                self.dead_letter_warning,
                self.dead_letter_critical,
            ),
            (
                "consumer_lag",
                self.consumer_lag_warning,
                self.consumer_lag_critical,
            ),
            (
                "consumer_lag_time",
                self.consumer_lag_time_warning_seconds,
                self.consumer_lag_time_critical_seconds,
            ),
            (
                "processing_latency",
                self.processing_latency_warning_ms,
                self.processing_latency_critical_ms,
            ),
        )

        for name, warning, critical in pairs:
            if warning < 0:
                raise ValueError(
                    f"{name} warning threshold "
                    "must not be negative"
                )

            if critical <= warning:
                raise ValueError(
                    f"{name} critical threshold "
                    "must exceed warning"
                )

        if not (
            0.0
            <= self.critical_processing_ratio
            < self.minimum_processing_ratio
            <= 1.0
        ):
            raise ValueError(
                "processing ratios must satisfy "
                "0 <= critical < minimum <= 1"
            )


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessagingAssessment:
    """Messaging service health and protection assessment."""

    resource: ResourceRef

    delivery_state: MessagingDeliveryState

    protection_state: MessagingProtectionState

    health: HealthStatus

    telemetry: MessagingTelemetry

    producer_count: int

    consumer_count: int

    subscription_count: int

    reasons: tuple[str, ...]

    evaluated_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "producer_count",
            "consumer_count",
            "subscription_count",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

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

class MessagingAnalyzer:
    """Analyze normalized messaging configuration and telemetry."""

    __slots__ = (
        "_messaging",
        "_metrics",
        "_policy",
    )

    def __init__(
        self,
        messaging: MessagingService,
        metrics: (
            ServiceMetricBatch
            | ServiceMetricIndex
        ),
        *,
        policy: MessagingPolicy | None = None,
    ) -> None:
        self._messaging = (
            messaging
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
            or MessagingPolicy()
        )

    @property
    def messaging(
        self,
    ) -> MessagingService:
        """Return analyzed messaging service."""

        return self._messaging

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------

    def _latest(
        self,
        name: ServiceMetricName,
    ) -> float | None:
        """Return latest normalized metric value."""

        point = self._metrics.latest(
            resource_id=(
                self._messaging.service.resource.resource_id
            ),
            name=name,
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
        """Return aggregate change across counter dimension series."""

        points = tuple(
            point
            for point
            in self._metrics.resource(
                self._messaging.service.resource.resource_id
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

            total += delta

        if not usable:
            return None

        return total

    def telemetry(
        self,
    ) -> MessagingTelemetry:
        """Return current normalized messaging telemetry."""

        points = self._metrics.resource(
            self._messaging.service.resource.resource_id
        )

        observed_at = max(
            (
                point.timestamp
                for point
                in points
            ),
            default=None,
        )

        failed_delta = self._counter_delta(
            ServiceMetricName.ERRORS
        )

        return MessagingTelemetry(
            queue_depth=self._latest(
                ServiceMetricName.QUEUE_DEPTH
            ),
            visible_messages=self._latest(
                ServiceMetricName.QUEUE_VISIBLE_MESSAGES
            ),
            inflight_messages=self._latest(
                ServiceMetricName.QUEUE_INFLIGHT_MESSAGES
            ),
            delayed_messages=self._latest(
                ServiceMetricName.QUEUE_DELAYED_MESSAGES
            ),
            oldest_message_age_seconds=self._latest(
                ServiceMetricName.OLDEST_MESSAGE_AGE
            ),
            dead_letter_messages=self._latest(
                ServiceMetricName.DEAD_LETTER_MESSAGES
            ),
            message_rate=self._latest(
                ServiceMetricName.MESSAGE_RATE
            ),
            processing_latency_ms=self._latest(
                ServiceMetricName.MESSAGE_PROCESSING_LATENCY
            ),
            consumer_lag=self._latest(
                ServiceMetricName.CONSUMER_LAG
            ),
            consumer_lag_seconds=self._latest(
                ServiceMetricName.CONSUMER_LAG_TIME
            ),
            published_delta=self._counter_delta(
                ServiceMetricName.MESSAGES_PUBLISHED
            ),
            processed_delta=self._counter_delta(
                ServiceMetricName.MESSAGES_PROCESSED
            ),
            failed_delta=failed_delta,
            retry_delta=self._counter_delta(
                ServiceMetricName.RETRIES
            ),
            observed_at=observed_at,
        )

    # ------------------------------------------------------------------
    # Assessment
    # ------------------------------------------------------------------

    def assess(
        self,
        *,
        now: datetime | None = None,
    ) -> MessagingAssessment:
        """Evaluate messaging delivery and protection."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        telemetry = self.telemetry()

        reasons: list[str] = []

        delivery_state = (
            MessagingDeliveryState.HEALTHY
        )

        health = (
            HealthStatus.HEALTHY
        )

        # Queue backlog.
        if (
            telemetry.queue_depth
            is not None
            and telemetry.queue_depth
            >= self._policy.queue_depth_critical
        ):
            delivery_state = (
                MessagingDeliveryState.BACKLOGGED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "queue depth exceeds critical "
                "policy threshold"
            )

        elif (
            telemetry.queue_depth
            is not None
            and telemetry.queue_depth
            >= self._policy.queue_depth_warning
        ):
            delivery_state = (
                MessagingDeliveryState.BACKLOGGED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "queue depth exceeds warning "
                "policy threshold"
            )

        # Message age.
        if (
            telemetry.oldest_message_age_seconds
            is not None
            and telemetry.oldest_message_age_seconds
            >= self._policy.message_age_critical_seconds
        ):
            delivery_state = (
                MessagingDeliveryState.DELAYED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "oldest message age exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.oldest_message_age_seconds
            is not None
            and telemetry.oldest_message_age_seconds
            >= self._policy.message_age_warning_seconds
            and health
            != HealthStatus.CRITICAL
        ):
            delivery_state = (
                MessagingDeliveryState.DELAYED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "oldest message age exceeds "
                "warning policy threshold"
            )

        # Dead-letter messages.
        if (
            telemetry.dead_letter_messages
            is not None
            and telemetry.dead_letter_messages
            >= self._policy.dead_letter_critical
        ):
            delivery_state = (
                MessagingDeliveryState.FAILED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "dead-letter message count exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.dead_letter_messages
            is not None
            and telemetry.dead_letter_messages
            >= self._policy.dead_letter_warning
            and health
            != HealthStatus.CRITICAL
        ):
            delivery_state = (
                MessagingDeliveryState.DEGRADED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "dead-letter messages are present"
            )

        # Consumer lag.
        if (
            telemetry.consumer_lag
            is not None
            and telemetry.consumer_lag
            >= self._policy.consumer_lag_critical
        ):
            delivery_state = (
                MessagingDeliveryState.BACKLOGGED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "consumer lag exceeds critical "
                "policy threshold"
            )

        elif (
            telemetry.consumer_lag
            is not None
            and telemetry.consumer_lag
            >= self._policy.consumer_lag_warning
            and health
            != HealthStatus.CRITICAL
        ):
            delivery_state = (
                MessagingDeliveryState.BACKLOGGED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "consumer lag exceeds warning "
                "policy threshold"
            )

        # Consumer lag time.
        if (
            telemetry.consumer_lag_seconds
            is not None
            and telemetry.consumer_lag_seconds
            >= self._policy.consumer_lag_time_critical_seconds
        ):
            delivery_state = (
                MessagingDeliveryState.DELAYED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "consumer lag time exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.consumer_lag_seconds
            is not None
            and telemetry.consumer_lag_seconds
            >= self._policy.consumer_lag_time_warning_seconds
            and health
            != HealthStatus.CRITICAL
        ):
            delivery_state = (
                MessagingDeliveryState.DELAYED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "consumer lag time exceeds "
                "warning policy threshold"
            )

        # Processing latency.
        if (
            telemetry.processing_latency_ms
            is not None
            and telemetry.processing_latency_ms
            >= self._policy.processing_latency_critical_ms
        ):
            delivery_state = (
                MessagingDeliveryState.DELAYED
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                "message processing latency exceeds "
                "critical policy threshold"
            )

        elif (
            telemetry.processing_latency_ms
            is not None
            and telemetry.processing_latency_ms
            >= self._policy.processing_latency_warning_ms
            and health
            != HealthStatus.CRITICAL
        ):
            delivery_state = (
                MessagingDeliveryState.DELAYED
            )

            health = (
                HealthStatus.DEGRADED
            )

            reasons.append(
                "message processing latency exceeds "
                "warning policy threshold"
            )

        # Published/processed throughput balance.
        if (
            telemetry.published_delta is not None
            and telemetry.published_delta > 0
            and telemetry.processed_delta is not None
        ):
            ratio = (
                telemetry.processed_delta
                / telemetry.published_delta
            )

            if (
                ratio
                <= self._policy.critical_processing_ratio
            ):
                delivery_state = (
                    MessagingDeliveryState.BACKLOGGED
                )

                health = (
                    HealthStatus.CRITICAL
                )

                reasons.append(
                    "processed-to-published ratio "
                    "is below critical policy"
                )

            elif (
                ratio
                < self._policy.minimum_processing_ratio
                and health
                != HealthStatus.CRITICAL
            ):
                delivery_state = (
                    MessagingDeliveryState.DEGRADED
                )

                health = (
                    HealthStatus.DEGRADED
                )

                reasons.append(
                    "processed-to-published ratio "
                    "is below expected policy"
                )

        protection_state = (
            self._protection_state(
                reasons
            )
        )

        if (
            self._policy.require_consumers
            and not self._messaging.consumers
        ):
            if health == HealthStatus.HEALTHY:
                health = (
                    HealthStatus.UNHEALTHY
                )

                delivery_state = (
                    MessagingDeliveryState.FAILED
                )

            reasons.append(
                "at least one consumer is "
                "required by policy"
            )

        if (
            telemetry.observed_at is None
            and not reasons
        ):
            delivery_state = (
                MessagingDeliveryState.UNKNOWN
            )

            health = (
                HealthStatus.UNKNOWN
            )

            reasons.append(
                "no messaging telemetry "
                "is available"
            )

        elif (
            telemetry.queue_depth == 0
            and telemetry.message_rate
            in {
                None,
                0,
            }
            and not reasons
        ):
            delivery_state = (
                MessagingDeliveryState.IDLE
            )

            reasons.append(
                "messaging service is idle "
                "without observed backlog"
            )

        elif not reasons:
            reasons.append(
                "messaging delivery is within "
                "configured policy"
            )

        return MessagingAssessment(
            resource=(
                self._messaging.service.resource.ref
            ),
            delivery_state=(
                delivery_state
            ),
            protection_state=(
                protection_state
            ),
            health=health,
            telemetry=telemetry,
            producer_count=(
                len(
                    self._messaging.producers
                )
            ),
            consumer_count=(
                len(
                    self._messaging.consumers
                )
            ),
            subscription_count=(
                len(
                    self._messaging.subscriptions
                )
            ),
            reasons=tuple(
                reasons
            ),
            evaluated_at=(
                evaluated_at
            ),
        )

    def _protection_state(
        self,
        reasons: list[str],
    ) -> MessagingProtectionState:
        """Evaluate dead-letter, retry, and encryption protection."""

        protected = True
        partial = False

        if (
            self._policy.require_dead_letter
            and self._messaging.dead_letter_resource
            is None
        ):
            protected = False

            reasons.append(
                "dead-letter destination is "
                "required by policy"
            )

        elif (
            self._messaging.dead_letter_resource
            is None
        ):
            partial = True

        if (
            self._policy.require_encryption
            and self._messaging.encryption_enabled
            is not True
        ):
            protected = False

            reasons.append(
                "messaging encryption is "
                "required by policy"
            )

        elif (
            self._messaging.encryption_enabled
            is None
        ):
            partial = True

        if not protected:
            return (
                MessagingProtectionState.UNPROTECTED
            )

        if partial:
            return (
                MessagingProtectionState.PARTIAL
            )

        return (
            MessagingProtectionState.PROTECTED
        )

    # ------------------------------------------------------------------
    # Topology
    # ------------------------------------------------------------------

    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Return producer, consumer, subscription, and DLQ relationships."""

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

        messaging_ref = (
            self._messaging.service.resource.ref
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

        for producer in (
            self._messaging.producers
        ):
            if producer.resource is None:
                continue

            add(
                producer.resource,
                messaging_ref,
                RelationshipType.PUBLISHES_TO,
                (
                    "normalized message producer "
                    "publishes to messaging service"
                ),
                attributes={
                    "messaging.producer.id": (
                        producer.producer_id
                    ),
                    "messaging.operation": (
                        producer.operation
                    ),
                },
            )

        for consumer in (
            self._messaging.consumers
        ):
            if consumer.resource is None:
                continue

            add(
                consumer.resource,
                messaging_ref,
                RelationshipType.CONSUMES_FROM,
                (
                    "normalized message consumer "
                    "consumes from messaging service"
                ),
                attributes={
                    "messaging.consumer.id": (
                        consumer.consumer_id
                    ),
                    "messaging.consumer.group": (
                        consumer.consumer_group
                    ),
                },
            )

        for subscription in (
            self._messaging.subscriptions
        ):
            if subscription.destination is not None:
                add(
                    messaging_ref,
                    subscription.destination,
                    RelationshipType.ROUTES_TO,
                    (
                        "messaging subscription "
                        "routes to destination"
                    ),
                    attributes={
                        "messaging.subscription.id": (
                            subscription.subscription_id
                        ),
                        "messaging.subscription.protocol": (
                            subscription.protocol.value
                        ),
                    },
                )

            if (
                subscription.dead_letter_resource
                is not None
            ):
                add(
                    messaging_ref,
                    subscription.dead_letter_resource,
                    RelationshipType.ROUTES_TO,
                    (
                        "messaging subscription "
                        "routes failures to dead-letter "
                        "resource"
                    ),
                    attributes={
                        "messaging.route.type": (
                            "dead_letter"
                        ),
                        "messaging.subscription.id": (
                            subscription.subscription_id
                        ),
                    },
                )

        if (
            self._messaging.dead_letter_resource
            is not None
        ):
            add(
                messaging_ref,
                self._messaging.dead_letter_resource,
                RelationshipType.ROUTES_TO,
                (
                    "messaging service references "
                    "dead-letter resource"
                ),
                attributes={
                    "messaging.route.type": (
                        "dead_letter"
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
        """Return messaging data suitable for OSHA's API/console."""

        assessment = self.assess(
            now=now
        )

        telemetry = (
            assessment.telemetry
        )

        return {
            "resource_id": (
                assessment.resource.resource_id
            ),
            "resource_type": (
                self._messaging.resource_type.value
            ),
            "delivery_state": (
                assessment.delivery_state.value
            ),
            "protection_state": (
                assessment.protection_state.value
            ),
            "health": (
                assessment.health.value
            ),
            "reasons": list(
                assessment.reasons
            ),
            "configuration": {
                "delivery_semantics": (
                    self._messaging.delivery_semantics.value
                ),
                "fifo": (
                    self._messaging.fifo
                ),
                "ordering_enabled": (
                    self._messaging.ordering_enabled
                ),
                "encryption_enabled": (
                    self._messaging.encryption_enabled
                ),
                "message_retention_seconds": (
                    self._messaging.message_retention_seconds
                ),
                "visibility_timeout_seconds": (
                    self._messaging.visibility_timeout_seconds
                ),
                "delivery_delay_seconds": (
                    self._messaging.delivery_delay_seconds
                ),
                "retry_limit": (
                    self._messaging.retry_limit
                ),
                "dead_letter_resource_id": (
                    self._messaging.dead_letter_resource.resource_id
                    if (
                        self._messaging.dead_letter_resource
                    )
                    else None
                ),
                "producer_count": (
                    assessment.producer_count
                ),
                "consumer_count": (
                    assessment.consumer_count
                ),
                "subscription_count": (
                    assessment.subscription_count
                ),
            },
            "telemetry": {
                "queue_depth": (
                    telemetry.queue_depth
                ),
                "visible_messages": (
                    telemetry.visible_messages
                ),
                "inflight_messages": (
                    telemetry.inflight_messages
                ),
                "delayed_messages": (
                    telemetry.delayed_messages
                ),
                "oldest_message_age_seconds": (
                    telemetry.oldest_message_age_seconds
                ),
                "dead_letter_messages": (
                    telemetry.dead_letter_messages
                ),
                "message_rate": (
                    telemetry.message_rate
                ),
                "processing_latency_ms": (
                    telemetry.processing_latency_ms
                ),
                "consumer_lag": (
                    telemetry.consumer_lag
                ),
                "consumer_lag_seconds": (
                    telemetry.consumer_lag_seconds
                ),
                "published_delta": (
                    telemetry.published_delta
                ),
                "processed_delta": (
                    telemetry.processed_delta
                ),
                "failed_delta": (
                    telemetry.failed_delta
                ),
                "retry_delta": (
                    telemetry.retry_delta
                ),
                "observed_at": (
                    telemetry.observed_at.isoformat()
                    if telemetry.observed_at
                    else None
                ),
            },
            "subscriptions": [
                {
                    "subscription_id": (
                        subscription.subscription_id
                    ),
                    "protocol": (
                        subscription.protocol.value
                    ),
                    "enabled": (
                        subscription.enabled
                    ),
                    "destination_resource_id": (
                        subscription.destination.resource_id
                        if subscription.destination
                        else None
                    ),
                    "dead_letter_resource_id": (
                        subscription.dead_letter_resource.resource_id
                        if subscription.dead_letter_resource
                        else None
                    ),
                }
                for subscription
                in self._messaging.subscriptions
            ],
        }


# ---------------------------------------------------------------------------
# Inventory-wide topology
# ---------------------------------------------------------------------------

def messaging_relationships(
    services: Sequence[
        MessagingService
    ],
) -> tuple[
    CloudRelationship,
    ...
]:
    """Build relationships for several messaging services."""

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

    empty_metrics = ServiceMetricBatch()

    for service in services:
        analyzer = MessagingAnalyzer(
            service,
            empty_metrics,
        )

        for relationship in (
            analyzer.relationships()
        ):
            key = (
                relationship.source.resource_id,
                relationship.target.resource_id,
                relationship.relationship,
            )

            if key in seen:
                continue

            seen.add(
                key
            )

            relationships.append(
                relationship
            )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "MessageConsumer",
    "MessageProducer",
    "MessagingAnalyzer",
    "MessagingAssessment",
    "MessagingDeliveryState",
    "MessagingPolicy",
    "MessagingProtectionState",
    "MessagingResourceType",
    "MessagingService",
    "MessagingSubscription",
    "MessagingTelemetry",
    "SubscriptionProtocol",
    "messaging_relationships",
]
