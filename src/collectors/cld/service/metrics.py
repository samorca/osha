"""
Managed cloud-service metrics for the OSHA cloud collector.

This module defines provider-neutral telemetry for managed cloud services.

It supports metrics for services such as:

- serverless functions
- application services
- container services
- API gateways
- queues
- topics
- event buses
- streaming services
- search services
- CDN/distribution services
- workflow services
- integration services

Canonical telemetry includes:

- requests
- request rate
- invocations
- invocation rate
- latency
- duration
- errors
- error rate
- timeouts
- throttling
- retries
- concurrency
- instance/task counts
- queue depth
- message age
- messages published/received/processed/deleted
- dead-letter messages
- consumer lag
- stream bytes/records
- CDN requests/bytes/cache hit ratio
- HTTP response classes
- availability

Provider-specific metric names should be normalized here before entering
OSHA's common telemetry pipeline.

Request bodies, message contents, credentials, tokens, connection strings,
HTTP authorization values, and customer payloads must never be included.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.errors import (
    CloudErrorContext,
    CloudNormalizationError,
)
from ..core.models import (
    CloudMetric,
    MetricType,
    ResourceRef,
)
from .inventory import (
    ServiceClass,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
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


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _finite(
    name: str,
    value: int | float,
) -> float:
    """Validate finite numeric metric value."""

    numeric = float(
        value
    )

    if not math.isfinite(
        numeric
    ):
        raise ValueError(
            f"{name} must be finite"
        )

    return numeric


def _percentage(
    name: str,
    value: int | float,
) -> float:
    """Validate a percentage."""

    numeric = _finite(
        name,
        value,
    )

    if not (
        0.0
        <= numeric
        <= 100.0
    ):
        raise ValueError(
            f"{name} must be between "
            "0 and 100"
        )

    return numeric


# ---------------------------------------------------------------------------
# Categories
# ---------------------------------------------------------------------------

class ServiceMetricCategory(StrEnum):
    """High-level managed-service telemetry category."""

    REQUESTS = "requests"

    INVOCATIONS = "invocations"

    LATENCY = "latency"

    ERRORS = "errors"

    THROTTLING = "throttling"

    RETRIES = "retries"

    CONCURRENCY = "concurrency"

    CAPACITY = "capacity"

    MESSAGING = "messaging"

    QUEUE = "queue"

    STREAM = "stream"

    CDN = "cdn"

    HTTP = "http"

    WORKFLOW = "workflow"

    AVAILABILITY = "availability"


# ---------------------------------------------------------------------------
# Metric names
# ---------------------------------------------------------------------------

class ServiceMetricName(StrEnum):
    """Canonical OSHA managed-service metric names."""

    # Requests
    REQUESTS = (
        "service.requests"
    )

    REQUEST_RATE = (
        "service.request_rate"
    )

    # Invocations
    INVOCATIONS = (
        "service.invocations"
    )

    INVOCATION_RATE = (
        "service.invocation_rate"
    )

    SUCCESSFUL_INVOCATIONS = (
        "service.invocations.successful"
    )

    FAILED_INVOCATIONS = (
        "service.invocations.failed"
    )

    # Latency / duration
    LATENCY = (
        "service.latency"
    )

    DURATION = (
        "service.duration"
    )

    BACKEND_LATENCY = (
        "service.backend_latency"
    )

    INTEGRATION_LATENCY = (
        "service.integration_latency"
    )

    # Errors
    ERRORS = (
        "service.errors"
    )

    ERROR_RATE = (
        "service.error_rate"
    )

    TIMEOUTS = (
        "service.timeouts"
    )

    # Throttling
    THROTTLED_REQUESTS = (
        "service.throttled_requests"
    )

    THROTTLE_RATE = (
        "service.throttle_rate"
    )

    # Retries
    RETRIES = (
        "service.retries"
    )

    RETRY_RATE = (
        "service.retry_rate"
    )

    # Concurrency / capacity
    CONCURRENCY = (
        "service.concurrency"
    )

    CONCURRENCY_LIMIT = (
        "service.concurrency.limit"
    )

    CONCURRENCY_UTILIZATION = (
        "service.concurrency.utilization"
    )

    INSTANCE_COUNT = (
        "service.instances"
    )

    HEALTHY_INSTANCE_COUNT = (
        "service.instances.healthy"
    )

    UNHEALTHY_INSTANCE_COUNT = (
        "service.instances.unhealthy"
    )

    DESIRED_INSTANCE_COUNT = (
        "service.instances.desired"
    )

    # Messaging
    MESSAGES_PUBLISHED = (
        "service.messages.published"
    )

    MESSAGES_RECEIVED = (
        "service.messages.received"
    )

    MESSAGES_PROCESSED = (
        "service.messages.processed"
    )

    MESSAGES_DELETED = (
        "service.messages.deleted"
    )

    MESSAGE_RATE = (
        "service.messages.rate"
    )

    MESSAGE_PROCESSING_LATENCY = (
        "service.messages.processing_latency"
    )

    DEAD_LETTER_MESSAGES = (
        "service.messages.dead_letter"
    )

    # Queue
    QUEUE_DEPTH = (
        "service.queue.depth"
    )

    QUEUE_VISIBLE_MESSAGES = (
        "service.queue.messages.visible"
    )

    QUEUE_INFLIGHT_MESSAGES = (
        "service.queue.messages.inflight"
    )

    QUEUE_DELAYED_MESSAGES = (
        "service.queue.messages.delayed"
    )

    OLDEST_MESSAGE_AGE = (
        "service.queue.oldest_message_age"
    )

    # Streaming
    STREAM_RECORDS = (
        "service.stream.records"
    )

    STREAM_RECORD_RATE = (
        "service.stream.record_rate"
    )

    STREAM_BYTES = (
        "service.stream.bytes"
    )

    STREAM_THROUGHPUT = (
        "service.stream.throughput"
    )

    CONSUMER_LAG = (
        "service.stream.consumer_lag"
    )

    CONSUMER_LAG_TIME = (
        "service.stream.consumer_lag_time"
    )

    # CDN
    CDN_REQUESTS = (
        "service.cdn.requests"
    )

    CDN_BYTES_SENT = (
        "service.cdn.bytes_sent"
    )

    CDN_BYTES_RECEIVED = (
        "service.cdn.bytes_received"
    )

    CDN_CACHE_HITS = (
        "service.cdn.cache_hits"
    )

    CDN_CACHE_MISSES = (
        "service.cdn.cache_misses"
    )

    CDN_CACHE_HIT_RATIO = (
        "service.cdn.cache_hit_ratio"
    )

    CDN_ORIGIN_LATENCY = (
        "service.cdn.origin_latency"
    )

    # HTTP
    HTTP_2XX = (
        "service.http.2xx"
    )

    HTTP_3XX = (
        "service.http.3xx"
    )

    HTTP_4XX = (
        "service.http.4xx"
    )

    HTTP_5XX = (
        "service.http.5xx"
    )

    HTTP_CLIENT_ERROR_RATE = (
        "service.http.client_error_rate"
    )

    HTTP_SERVER_ERROR_RATE = (
        "service.http.server_error_rate"
    )

    # Workflow
    WORKFLOW_EXECUTIONS = (
        "service.workflow.executions"
    )

    WORKFLOW_SUCCEEDED = (
        "service.workflow.succeeded"
    )

    WORKFLOW_FAILED = (
        "service.workflow.failed"
    )

    WORKFLOW_TIMED_OUT = (
        "service.workflow.timed_out"
    )

    WORKFLOW_ABORTED = (
        "service.workflow.aborted"
    )

    WORKFLOW_DURATION = (
        "service.workflow.duration"
    )

    # Availability
    AVAILABILITY = (
        "service.availability"
    )


# ---------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------

class ServiceMetricUnit(StrEnum):
    """Canonical units for managed-service telemetry."""

    PERCENT = "%"

    RATIO = "1"

    SECOND = "s"

    MILLISECOND = "ms"

    MICROSECOND = "us"

    BYTE = "By"

    BYTE_PER_SECOND = "By/s"

    COUNT = "{count}"

    REQUEST = "{request}"

    REQUEST_PER_SECOND = (
        "{request}/s"
    )

    INVOCATION = "{invocation}"

    INVOCATION_PER_SECOND = (
        "{invocation}/s"
    )

    MESSAGE = "{message}"

    MESSAGE_PER_SECOND = (
        "{message}/s"
    )

    RECORD = "{record}"

    RECORD_PER_SECOND = (
        "{record}/s"
    )

    INSTANCE = "{instance}"

    EXECUTION = "{execution}"


# ---------------------------------------------------------------------------
# Metric specification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceMetricSpec:
    """Canonical definition of a managed-service metric."""

    name: ServiceMetricName

    category: ServiceMetricCategory

    unit: ServiceMetricUnit

    metric_type: MetricType

    description: str

    monotonic: bool = False

    percentage: bool = False

    non_negative: bool = True

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "description",
            _require_text(
                "description",
                self.description,
            ),
        )


# ---------------------------------------------------------------------------
# Specification helper
# ---------------------------------------------------------------------------

def _spec(
    name: ServiceMetricName,
    category: ServiceMetricCategory,
    unit: ServiceMetricUnit,
    metric_type: MetricType,
    description: str,
    *,
    monotonic: bool = False,
    percentage: bool = False,
    non_negative: bool = True,
) -> ServiceMetricSpec:
    """Create metric specification."""

    return ServiceMetricSpec(
        name=name,
        category=category,
        unit=unit,
        metric_type=metric_type,
        description=description,
        monotonic=monotonic,
        percentage=percentage,
        non_negative=non_negative,
    )


# ---------------------------------------------------------------------------
# Metric specifications
# ---------------------------------------------------------------------------

SERVICE_METRIC_SPECS: Mapping[
    ServiceMetricName,
    ServiceMetricSpec,
] = MappingProxyType(
    {
        # Requests
        ServiceMetricName.REQUESTS:
            _spec(
                ServiceMetricName.REQUESTS,
                ServiceMetricCategory.REQUESTS,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Managed-service requests.",
                monotonic=True,
            ),

        ServiceMetricName.REQUEST_RATE:
            _spec(
                ServiceMetricName.REQUEST_RATE,
                ServiceMetricCategory.REQUESTS,
                ServiceMetricUnit.REQUEST_PER_SECOND,
                MetricType.GAUGE,
                "Managed-service request rate.",
            ),

        # Invocations
        ServiceMetricName.INVOCATIONS:
            _spec(
                ServiceMetricName.INVOCATIONS,
                ServiceMetricCategory.INVOCATIONS,
                ServiceMetricUnit.INVOCATION,
                MetricType.COUNTER,
                "Service invocations.",
                monotonic=True,
            ),

        ServiceMetricName.INVOCATION_RATE:
            _spec(
                ServiceMetricName.INVOCATION_RATE,
                ServiceMetricCategory.INVOCATIONS,
                ServiceMetricUnit.INVOCATION_PER_SECOND,
                MetricType.GAUGE,
                "Service invocation rate.",
            ),

        ServiceMetricName.SUCCESSFUL_INVOCATIONS:
            _spec(
                ServiceMetricName.SUCCESSFUL_INVOCATIONS,
                ServiceMetricCategory.INVOCATIONS,
                ServiceMetricUnit.INVOCATION,
                MetricType.COUNTER,
                "Successful service invocations.",
                monotonic=True,
            ),

        ServiceMetricName.FAILED_INVOCATIONS:
            _spec(
                ServiceMetricName.FAILED_INVOCATIONS,
                ServiceMetricCategory.INVOCATIONS,
                ServiceMetricUnit.INVOCATION,
                MetricType.COUNTER,
                "Failed service invocations.",
                monotonic=True,
            ),

        # Latency
        ServiceMetricName.LATENCY:
            _spec(
                ServiceMetricName.LATENCY,
                ServiceMetricCategory.LATENCY,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Service request latency.",
            ),

        ServiceMetricName.DURATION:
            _spec(
                ServiceMetricName.DURATION,
                ServiceMetricCategory.LATENCY,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Service execution duration.",
            ),

        ServiceMetricName.BACKEND_LATENCY:
            _spec(
                ServiceMetricName.BACKEND_LATENCY,
                ServiceMetricCategory.LATENCY,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Backend processing latency.",
            ),

        ServiceMetricName.INTEGRATION_LATENCY:
            _spec(
                ServiceMetricName.INTEGRATION_LATENCY,
                ServiceMetricCategory.LATENCY,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Integration latency.",
            ),

        # Errors
        ServiceMetricName.ERRORS:
            _spec(
                ServiceMetricName.ERRORS,
                ServiceMetricCategory.ERRORS,
                ServiceMetricUnit.COUNT,
                MetricType.COUNTER,
                "Managed-service errors.",
                monotonic=True,
            ),

        ServiceMetricName.ERROR_RATE:
            _spec(
                ServiceMetricName.ERROR_RATE,
                ServiceMetricCategory.ERRORS,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Percentage of failed operations.",
                percentage=True,
            ),

        ServiceMetricName.TIMEOUTS:
            _spec(
                ServiceMetricName.TIMEOUTS,
                ServiceMetricCategory.ERRORS,
                ServiceMetricUnit.COUNT,
                MetricType.COUNTER,
                "Managed-service timeouts.",
                monotonic=True,
            ),

        # Throttling
        ServiceMetricName.THROTTLED_REQUESTS:
            _spec(
                ServiceMetricName.THROTTLED_REQUESTS,
                ServiceMetricCategory.THROTTLING,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "Throttled service requests.",
                monotonic=True,
            ),

        ServiceMetricName.THROTTLE_RATE:
            _spec(
                ServiceMetricName.THROTTLE_RATE,
                ServiceMetricCategory.THROTTLING,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Percentage of throttled requests.",
                percentage=True,
            ),

        # Retries
        ServiceMetricName.RETRIES:
            _spec(
                ServiceMetricName.RETRIES,
                ServiceMetricCategory.RETRIES,
                ServiceMetricUnit.COUNT,
                MetricType.COUNTER,
                "Service retries.",
                monotonic=True,
            ),

        ServiceMetricName.RETRY_RATE:
            _spec(
                ServiceMetricName.RETRY_RATE,
                ServiceMetricCategory.RETRIES,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Retry percentage.",
                percentage=True,
            ),

        # Concurrency
        ServiceMetricName.CONCURRENCY:
            _spec(
                ServiceMetricName.CONCURRENCY,
                ServiceMetricCategory.CONCURRENCY,
                ServiceMetricUnit.COUNT,
                MetricType.GAUGE,
                "Current service concurrency.",
            ),

        ServiceMetricName.CONCURRENCY_LIMIT:
            _spec(
                ServiceMetricName.CONCURRENCY_LIMIT,
                ServiceMetricCategory.CONCURRENCY,
                ServiceMetricUnit.COUNT,
                MetricType.GAUGE,
                "Configured concurrency limit.",
            ),

        ServiceMetricName.CONCURRENCY_UTILIZATION:
            _spec(
                ServiceMetricName.CONCURRENCY_UTILIZATION,
                ServiceMetricCategory.CONCURRENCY,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Concurrency utilization.",
                percentage=True,
            ),

        # Capacity
        ServiceMetricName.INSTANCE_COUNT:
            _spec(
                ServiceMetricName.INSTANCE_COUNT,
                ServiceMetricCategory.CAPACITY,
                ServiceMetricUnit.INSTANCE,
                MetricType.GAUGE,
                "Current service instance/task count.",
            ),

        ServiceMetricName.HEALTHY_INSTANCE_COUNT:
            _spec(
                ServiceMetricName.HEALTHY_INSTANCE_COUNT,
                ServiceMetricCategory.CAPACITY,
                ServiceMetricUnit.INSTANCE,
                MetricType.GAUGE,
                "Healthy service instances.",
            ),

        ServiceMetricName.UNHEALTHY_INSTANCE_COUNT:
            _spec(
                ServiceMetricName.UNHEALTHY_INSTANCE_COUNT,
                ServiceMetricCategory.CAPACITY,
                ServiceMetricUnit.INSTANCE,
                MetricType.GAUGE,
                "Unhealthy service instances.",
            ),

        ServiceMetricName.DESIRED_INSTANCE_COUNT:
            _spec(
                ServiceMetricName.DESIRED_INSTANCE_COUNT,
                ServiceMetricCategory.CAPACITY,
                ServiceMetricUnit.INSTANCE,
                MetricType.GAUGE,
                "Desired service instance count.",
            ),

        # Messaging
        ServiceMetricName.MESSAGES_PUBLISHED:
            _spec(
                ServiceMetricName.MESSAGES_PUBLISHED,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MESSAGE,
                MetricType.COUNTER,
                "Messages published.",
                monotonic=True,
            ),

        ServiceMetricName.MESSAGES_RECEIVED:
            _spec(
                ServiceMetricName.MESSAGES_RECEIVED,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MESSAGE,
                MetricType.COUNTER,
                "Messages received.",
                monotonic=True,
            ),

        ServiceMetricName.MESSAGES_PROCESSED:
            _spec(
                ServiceMetricName.MESSAGES_PROCESSED,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MESSAGE,
                MetricType.COUNTER,
                "Messages processed.",
                monotonic=True,
            ),

        ServiceMetricName.MESSAGES_DELETED:
            _spec(
                ServiceMetricName.MESSAGES_DELETED,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MESSAGE,
                MetricType.COUNTER,
                "Messages removed after processing.",
                monotonic=True,
            ),

        ServiceMetricName.MESSAGE_RATE:
            _spec(
                ServiceMetricName.MESSAGE_RATE,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MESSAGE_PER_SECOND,
                MetricType.GAUGE,
                "Message throughput rate.",
            ),

        ServiceMetricName.MESSAGE_PROCESSING_LATENCY:
            _spec(
                ServiceMetricName.MESSAGE_PROCESSING_LATENCY,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Message processing latency.",
            ),

        ServiceMetricName.DEAD_LETTER_MESSAGES:
            _spec(
                ServiceMetricName.DEAD_LETTER_MESSAGES,
                ServiceMetricCategory.MESSAGING,
                ServiceMetricUnit.MESSAGE,
                MetricType.GAUGE,
                "Messages currently present in a dead-letter destination.",
            ),

        # Queues
        ServiceMetricName.QUEUE_DEPTH:
            _spec(
                ServiceMetricName.QUEUE_DEPTH,
                ServiceMetricCategory.QUEUE,
                ServiceMetricUnit.MESSAGE,
                MetricType.GAUGE,
                "Current queue depth.",
            ),

        ServiceMetricName.QUEUE_VISIBLE_MESSAGES:
            _spec(
                ServiceMetricName.QUEUE_VISIBLE_MESSAGES,
                ServiceMetricCategory.QUEUE,
                ServiceMetricUnit.MESSAGE,
                MetricType.GAUGE,
                "Messages visible for consumption.",
            ),

        ServiceMetricName.QUEUE_INFLIGHT_MESSAGES:
            _spec(
                ServiceMetricName.QUEUE_INFLIGHT_MESSAGES,
                ServiceMetricCategory.QUEUE,
                ServiceMetricUnit.MESSAGE,
                MetricType.GAUGE,
                "Messages currently in flight.",
            ),

        ServiceMetricName.QUEUE_DELAYED_MESSAGES:
            _spec(
                ServiceMetricName.QUEUE_DELAYED_MESSAGES,
                ServiceMetricCategory.QUEUE,
                ServiceMetricUnit.MESSAGE,
                MetricType.GAUGE,
                "Delayed queue messages.",
            ),

        ServiceMetricName.OLDEST_MESSAGE_AGE:
            _spec(
                ServiceMetricName.OLDEST_MESSAGE_AGE,
                ServiceMetricCategory.QUEUE,
                ServiceMetricUnit.SECOND,
                MetricType.GAUGE,
                "Age of oldest queued message.",
            ),

        # Stream
        ServiceMetricName.STREAM_RECORDS:
            _spec(
                ServiceMetricName.STREAM_RECORDS,
                ServiceMetricCategory.STREAM,
                ServiceMetricUnit.RECORD,
                MetricType.COUNTER,
                "Stream records.",
                monotonic=True,
            ),

        ServiceMetricName.STREAM_RECORD_RATE:
            _spec(
                ServiceMetricName.STREAM_RECORD_RATE,
                ServiceMetricCategory.STREAM,
                ServiceMetricUnit.RECORD_PER_SECOND,
                MetricType.GAUGE,
                "Stream record rate.",
            ),

        ServiceMetricName.STREAM_BYTES:
            _spec(
                ServiceMetricName.STREAM_BYTES,
                ServiceMetricCategory.STREAM,
                ServiceMetricUnit.BYTE,
                MetricType.COUNTER,
                "Stream bytes transferred.",
                monotonic=True,
            ),

        ServiceMetricName.STREAM_THROUGHPUT:
            _spec(
                ServiceMetricName.STREAM_THROUGHPUT,
                ServiceMetricCategory.STREAM,
                ServiceMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Stream throughput.",
            ),

        ServiceMetricName.CONSUMER_LAG:
            _spec(
                ServiceMetricName.CONSUMER_LAG,
                ServiceMetricCategory.STREAM,
                ServiceMetricUnit.RECORD,
                MetricType.GAUGE,
                "Consumer lag in records/messages.",
            ),

        ServiceMetricName.CONSUMER_LAG_TIME:
            _spec(
                ServiceMetricName.CONSUMER_LAG_TIME,
                ServiceMetricCategory.STREAM,
                ServiceMetricUnit.SECOND,
                MetricType.GAUGE,
                "Consumer lag expressed as time.",
            ),

        # CDN
        ServiceMetricName.CDN_REQUESTS:
            _spec(
                ServiceMetricName.CDN_REQUESTS,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "CDN requests.",
                monotonic=True,
            ),

        ServiceMetricName.CDN_BYTES_SENT:
            _spec(
                ServiceMetricName.CDN_BYTES_SENT,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes sent by CDN.",
                monotonic=True,
            ),

        ServiceMetricName.CDN_BYTES_RECEIVED:
            _spec(
                ServiceMetricName.CDN_BYTES_RECEIVED,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes received by CDN.",
                monotonic=True,
            ),

        ServiceMetricName.CDN_CACHE_HITS:
            _spec(
                ServiceMetricName.CDN_CACHE_HITS,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "CDN cache hits.",
                monotonic=True,
            ),

        ServiceMetricName.CDN_CACHE_MISSES:
            _spec(
                ServiceMetricName.CDN_CACHE_MISSES,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "CDN cache misses.",
                monotonic=True,
            ),

        ServiceMetricName.CDN_CACHE_HIT_RATIO:
            _spec(
                ServiceMetricName.CDN_CACHE_HIT_RATIO,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "CDN cache hit ratio.",
                percentage=True,
            ),

        ServiceMetricName.CDN_ORIGIN_LATENCY:
            _spec(
                ServiceMetricName.CDN_ORIGIN_LATENCY,
                ServiceMetricCategory.CDN,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "CDN origin latency.",
            ),

        # HTTP
        ServiceMetricName.HTTP_2XX:
            _spec(
                ServiceMetricName.HTTP_2XX,
                ServiceMetricCategory.HTTP,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "HTTP 2xx responses.",
                monotonic=True,
            ),

        ServiceMetricName.HTTP_3XX:
            _spec(
                ServiceMetricName.HTTP_3XX,
                ServiceMetricCategory.HTTP,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "HTTP 3xx responses.",
                monotonic=True,
            ),

        ServiceMetricName.HTTP_4XX:
            _spec(
                ServiceMetricName.HTTP_4XX,
                ServiceMetricCategory.HTTP,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "HTTP 4xx responses.",
                monotonic=True,
            ),

        ServiceMetricName.HTTP_5XX:
            _spec(
                ServiceMetricName.HTTP_5XX,
                ServiceMetricCategory.HTTP,
                ServiceMetricUnit.REQUEST,
                MetricType.COUNTER,
                "HTTP 5xx responses.",
                monotonic=True,
            ),

        ServiceMetricName.HTTP_CLIENT_ERROR_RATE:
            _spec(
                ServiceMetricName.HTTP_CLIENT_ERROR_RATE,
                ServiceMetricCategory.HTTP,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "HTTP client-error percentage.",
                percentage=True,
            ),

        ServiceMetricName.HTTP_SERVER_ERROR_RATE:
            _spec(
                ServiceMetricName.HTTP_SERVER_ERROR_RATE,
                ServiceMetricCategory.HTTP,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "HTTP server-error percentage.",
                percentage=True,
            ),

        # Workflow
        ServiceMetricName.WORKFLOW_EXECUTIONS:
            _spec(
                ServiceMetricName.WORKFLOW_EXECUTIONS,
                ServiceMetricCategory.WORKFLOW,
                ServiceMetricUnit.EXECUTION,
                MetricType.COUNTER,
                "Workflow executions.",
                monotonic=True,
            ),

        ServiceMetricName.WORKFLOW_SUCCEEDED:
            _spec(
                ServiceMetricName.WORKFLOW_SUCCEEDED,
                ServiceMetricCategory.WORKFLOW,
                ServiceMetricUnit.EXECUTION,
                MetricType.COUNTER,
                "Successful workflow executions.",
                monotonic=True,
            ),

        ServiceMetricName.WORKFLOW_FAILED:
            _spec(
                ServiceMetricName.WORKFLOW_FAILED,
                ServiceMetricCategory.WORKFLOW,
                ServiceMetricUnit.EXECUTION,
                MetricType.COUNTER,
                "Failed workflow executions.",
                monotonic=True,
            ),

        ServiceMetricName.WORKFLOW_TIMED_OUT:
            _spec(
                ServiceMetricName.WORKFLOW_TIMED_OUT,
                ServiceMetricCategory.WORKFLOW,
                ServiceMetricUnit.EXECUTION,
                MetricType.COUNTER,
                "Timed-out workflow executions.",
                monotonic=True,
            ),

        ServiceMetricName.WORKFLOW_ABORTED:
            _spec(
                ServiceMetricName.WORKFLOW_ABORTED,
                ServiceMetricCategory.WORKFLOW,
                ServiceMetricUnit.EXECUTION,
                MetricType.COUNTER,
                "Aborted workflow executions.",
                monotonic=True,
            ),

        ServiceMetricName.WORKFLOW_DURATION:
            _spec(
                ServiceMetricName.WORKFLOW_DURATION,
                ServiceMetricCategory.WORKFLOW,
                ServiceMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Workflow execution duration.",
            ),

        # Availability
        ServiceMetricName.AVAILABILITY:
            _spec(
                ServiceMetricName.AVAILABILITY,
                ServiceMetricCategory.AVAILABILITY,
                ServiceMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Observed managed-service availability.",
                percentage=True,
            ),
    }
)


# ---------------------------------------------------------------------------
# Metric point
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceMetricPoint:
    """
    One normalized managed-service metric observation.

    Dimensions should remain low-cardinality and must not contain payloads,
    credentials, secrets, authorization values, or message bodies.
    """

    resource: ResourceRef

    name: ServiceMetricName

    value: int | float

    timestamp: datetime = field(
        default_factory=utc_now
    )

    start_time: datetime | None = None

    service_class: ServiceClass = (
        ServiceClass.UNKNOWN
    )

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        spec = SERVICE_METRIC_SPECS[
            self.name
        ]

        numeric = _finite(
            "value",
            self.value,
        )

        if spec.percentage:
            _percentage(
                "value",
                numeric,
            )

        elif (
            spec.non_negative
            and numeric < 0
        ):
            raise ValueError(
                "service metric value "
                "must not be negative"
            )

        object.__setattr__(
            self,
            "timestamp",
            _as_utc(
                "timestamp",
                self.timestamp,
            ),
        )

        if self.start_time is not None:
            object.__setattr__(
                self,
                "start_time",
                _as_utc(
                    "start_time",
                    self.start_time,
                ),
            )

            if (
                self.start_time
                > self.timestamp
            ):
                raise ValueError(
                    "start_time must not be later "
                    "than timestamp"
                )

        object.__setattr__(
            self,
            "dimensions",
            MappingProxyType(
                {
                    _require_text(
                        "dimension name",
                        str(key),
                    ): str(value)
                    for key, value
                    in self.dimensions.items()
                }
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def spec(
        self,
    ) -> ServiceMetricSpec:
        """Return canonical metric specification."""

        return SERVICE_METRIC_SPECS[
            self.name
        ]

    @property
    def category(
        self,
    ) -> ServiceMetricCategory:
        """Return metric category."""

        return self.spec.category

    @property
    def unit(
        self,
    ) -> ServiceMetricUnit:
        """Return canonical metric unit."""

        return self.spec.unit

    def to_cloud_metric(
        self,
    ) -> CloudMetric:
        """Convert to common OSHA CloudMetric."""

        attributes = {
            **dict(
                self.attributes
            ),
            **dict(
                self.dimensions
            ),
        }

        if (
            self.service_class
            != ServiceClass.UNKNOWN
        ):
            attributes[
                "service.class"
            ] = (
                self.service_class.value
            )

        return CloudMetric(
            resource=self.resource,
            name=self.name.value,
            value=self.value,
            unit=self.spec.unit.value,
            metric_type=(
                self.spec.metric_type
            ),
            timestamp=(
                self.timestamp
            ),
            start_time=(
                self.start_time
            ),
            monotonic=(
                self.spec.monotonic
            ),
            attributes=attributes,
        )


# ---------------------------------------------------------------------------
# Metric batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceMetricBatch:
    """Immutable managed-service telemetry batch."""

    points: tuple[
        ServiceMetricPoint,
        ...
    ] = ()

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "points",
            tuple(
                self.points
            ),
        )

        object.__setattr__(
            self,
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def __len__(
        self,
    ) -> int:
        return len(
            self.points
        )

    def __bool__(
        self,
    ) -> bool:
        return bool(
            self.points
        )

    def for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return telemetry for one managed service."""

        return tuple(
            point
            for point
            in self.points
            if (
                point.resource.resource_id
                == resource_id
            )
        )

    def by_name(
        self,
        name: ServiceMetricName,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return points for one metric name."""

        return tuple(
            point
            for point
            in self.points
            if point.name
            == name
        )

    def by_category(
        self,
        category: ServiceMetricCategory,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return points from one metric category."""

        return tuple(
            point
            for point
            in self.points
            if point.category
            == category
        )

    def as_cloud_metrics(
        self,
    ) -> tuple[
        CloudMetric,
        ...
    ]:
        """Convert batch into generic cloud telemetry."""

        return tuple(
            point.to_cloud_metric()
            for point
            in self.points
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/chart-friendly telemetry summary."""

        resources = {
            point.resource.resource_id
            for point
            in self.points
        }

        categories = Counter(
            point.category.value
            for point
            in self.points
        )

        metrics = Counter(
            point.name.value
            for point
            in self.points
        )

        service_classes = Counter(
            point.service_class.value
            for point
            in self.points
            if (
                point.service_class
                != ServiceClass.UNKNOWN
            )
        )

        return {
            "point_count": (
                len(
                    self.points
                )
            ),
            "resource_count": (
                len(
                    resources
                )
            ),
            "by_category": dict(
                sorted(
                    categories.items()
                )
            ),
            "by_metric": dict(
                sorted(
                    metrics.items()
                )
            ),
            "by_service_class": dict(
                sorted(
                    service_classes.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class ServiceMetricBuilder:
    """Incremental managed-service telemetry builder."""

    __slots__ = (
        "_points",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._points: list[
            ServiceMetricPoint
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        point: ServiceMetricPoint,
    ) -> ServiceMetricBuilder:
        """Add one service metric."""

        self._points.append(
            point
        )

        return self

    def metric(
        self,
        *,
        resource: ResourceRef,
        name: ServiceMetricName,
        value: int | float,
        timestamp: datetime | None = None,
        start_time: datetime | None = None,
        service_class: ServiceClass = (
            ServiceClass.UNKNOWN
        ),
        dimensions: Mapping[str, str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> ServiceMetricBuilder:
        """Construct and add one normalized service metric."""

        return self.add(
            ServiceMetricPoint(
                resource=resource,
                name=name,
                value=value,
                timestamp=(
                    timestamp
                    or utc_now()
                ),
                start_time=(
                    start_time
                ),
                service_class=(
                    service_class
                ),
                dimensions=(
                    dimensions
                    or {}
                ),
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

    def extend(
        self,
        points: Iterable[
            ServiceMetricPoint
        ],
    ) -> ServiceMetricBuilder:
        """Add several metric points."""

        self._points.extend(
            points
        )

        return self

    def build(
        self,
    ) -> ServiceMetricBatch:
        """Build immutable telemetry batch."""

        return ServiceMetricBatch(
            points=tuple(
                sorted(
                    self._points,
                    key=lambda point: (
                        point.timestamp,
                        point.resource.resource_id,
                        point.name.value,
                        tuple(
                            sorted(
                                point.dimensions.items()
                            )
                        ),
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------

class ServiceMetricIndex:
    """Fast lookup index for managed-service telemetry."""

    __slots__ = (
        "_batch",
        "_by_resource",
        "_by_name",
        "_by_category",
    )

    def __init__(
        self,
        batch: ServiceMetricBatch,
    ) -> None:
        self._batch = batch

        self._by_resource: dict[
            str,
            list[
                ServiceMetricPoint
            ],
        ] = defaultdict(
            list
        )

        self._by_name: dict[
            ServiceMetricName,
            list[
                ServiceMetricPoint
            ],
        ] = defaultdict(
            list
        )

        self._by_category: dict[
            ServiceMetricCategory,
            list[
                ServiceMetricPoint
            ],
        ] = defaultdict(
            list
        )

        for point in (
            batch.points
        ):
            self._by_resource[
                point.resource.resource_id
            ].append(
                point
            )

            self._by_name[
                point.name
            ].append(
                point
            )

            self._by_category[
                point.category
            ].append(
                point
            )

    @property
    def batch(
        self,
    ) -> ServiceMetricBatch:
        """Return indexed batch."""

        return self._batch

    def resource(
        self,
        resource_id: str,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return metrics for one managed service."""

        return tuple(
            self._by_resource.get(
                resource_id,
                (),
            )
        )

    def metric(
        self,
        name: ServiceMetricName,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return points for one metric."""

        return tuple(
            self._by_name.get(
                name,
                (),
            )
        )

    def category(
        self,
        category: ServiceMetricCategory,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return points for one category."""

        return tuple(
            self._by_category.get(
                category,
                (),
            )
        )

    def latest(
        self,
        *,
        resource_id: str,
        name: ServiceMetricName,
    ) -> ServiceMetricPoint | None:
        """Return latest resource/metric observation."""

        points = [
            point
            for point
            in self._by_resource.get(
                resource_id,
                (),
            )
            if point.name
            == name
        ]

        if not points:
            return None

        return max(
            points,
            key=lambda point: (
                point.timestamp
            ),
        )

    def latest_by_dimensions(
        self,
        *,
        resource_id: str,
        name: ServiceMetricName,
    ) -> tuple[
        ServiceMetricPoint,
        ...
    ]:
        """Return latest point from each dimension series."""

        selected: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            ServiceMetricPoint,
        ] = {}

        for point in (
            self._by_resource.get(
                resource_id,
                (),
            )
        ):
            if point.name != name:
                continue

            key = tuple(
                sorted(
                    point.dimensions.items()
                )
            )

            existing = (
                selected.get(
                    key
                )
            )

            if (
                existing is None
                or point.timestamp
                > existing.timestamp
            ):
                selected[
                    key
                ] = point

        return tuple(
            selected.values()
        )


# ---------------------------------------------------------------------------
# Derived metrics
# ---------------------------------------------------------------------------

def derive_counter_rate(
    *,
    previous_value: int | float,
    current_value: int | float,
    elapsed_seconds: int | float,
) -> float:
    """Calculate per-second rate from a monotonic counter."""

    previous = _finite(
        "previous_value",
        previous_value,
    )

    current = _finite(
        "current_value",
        current_value,
    )

    elapsed = _finite(
        "elapsed_seconds",
        elapsed_seconds,
    )

    if (
        previous < 0
        or current < 0
    ):
        raise ValueError(
            "counter values must not "
            "be negative"
        )

    if elapsed <= 0:
        raise ValueError(
            "elapsed_seconds must be "
            "greater than zero"
        )

    delta = (
        current - previous
    )

    if delta < 0:
        # Counter reset after service restart/provider rollover.
        delta = current

    return (
        delta
        / elapsed
    )


def derive_error_rate(
    *,
    errors: int | float,
    total_operations: int | float,
) -> float:
    """Calculate error percentage."""

    failures = _finite(
        "errors",
        errors,
    )

    total = _finite(
        "total_operations",
        total_operations,
    )

    if failures < 0:
        raise ValueError(
            "errors must not be negative"
        )

    if total < 0:
        raise ValueError(
            "total_operations must not "
            "be negative"
        )

    if total == 0:
        return 0.0

    if failures > total:
        raise ValueError(
            "errors must not exceed "
            "total_operations"
        )

    return (
        failures
        / total
        * 100.0
    )


def derive_concurrency_utilization(
    *,
    concurrency: int | float,
    limit: int | float,
) -> float:
    """Calculate concurrency utilization percentage."""

    current = _finite(
        "concurrency",
        concurrency,
    )

    maximum = _finite(
        "limit",
        limit,
    )

    if current < 0:
        raise ValueError(
            "concurrency must not "
            "be negative"
        )

    if maximum <= 0:
        raise ValueError(
            "limit must be greater "
            "than zero"
        )

    return (
        current
        / maximum
        * 100.0
    )


def derive_cache_hit_ratio(
    *,
    hits: int | float,
    misses: int | float,
) -> float:
    """Calculate CDN/cache hit percentage."""

    hits_value = _finite(
        "hits",
        hits,
    )

    misses_value = _finite(
        "misses",
        misses,
    )

    if (
        hits_value < 0
        or misses_value < 0
    ):
        raise ValueError(
            "cache counters must not "
            "be negative"
        )

    total = (
        hits_value
        + misses_value
    )

    if total == 0:
        return 0.0

    return (
        hits_value
        / total
        * 100.0
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_service_metric(
    point: ServiceMetricPoint,
) -> None:
    """Perform normalized managed-service metric validation."""

    context = CloudErrorContext(
        provider=(
            point.resource.provider
        ),
        account_id=(
            point.resource.account_id
        ),
        region=(
            point.resource.region
        ),
        resource_id=(
            point.resource.resource_id
        ),
        operation=(
            "validate_service_metric"
        ),
    )

    try:
        numeric = _finite(
            "value",
            point.value,
        )

        if point.spec.percentage:
            _percentage(
                "value",
                numeric,
            )

        elif (
            point.spec.non_negative
            and numeric < 0
        ):
            raise ValueError(
                "metric value must not "
                "be negative"
            )

    except ValueError as exc:
        raise CloudNormalizationError(
            "invalid managed-service metric "
            f"{point.name.value}: {exc}",
            context=context,
            cause=exc,
        ) from exc


# ---------------------------------------------------------------------------
# Chart data
# ---------------------------------------------------------------------------

def service_chart_series(
    batch: ServiceMetricBatch,
    *,
    resource_id: str,
    names: Iterable[
        ServiceMetricName
    ],
) -> dict[
    str,
    list[
        dict[str, Any]
    ],
]:
    """Convert normalized service telemetry into simple chart series."""

    requested = set(
        names
    )

    result: dict[
        str,
        list[
            dict[str, Any]
        ],
    ] = defaultdict(
        list
    )

    for point in (
        batch.points
    ):
        if (
            point.resource.resource_id
            != resource_id
            or point.name
            not in requested
        ):
            continue

        result[
            point.name.value
        ].append(
            {
                "timestamp": (
                    point.timestamp.isoformat()
                ),
                "value": (
                    point.value
                ),
                "unit": (
                    point.unit.value
                ),
                "service_class": (
                    point.service_class.value
                ),
                "dimensions": dict(
                    point.dimensions
                ),
            }
        )

    for values in (
        result.values()
    ):
        values.sort(
            key=lambda item: (
                item["timestamp"]
            )
        )

    return dict(
        result
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "SERVICE_METRIC_SPECS",
    "ServiceMetricBatch",
    "ServiceMetricBuilder",
    "ServiceMetricCategory",
    "ServiceMetricIndex",
    "ServiceMetricName",
    "ServiceMetricPoint",
    "ServiceMetricSpec",
    "ServiceMetricUnit",
    "derive_cache_hit_ratio",
    "derive_concurrency_utilization",
    "derive_counter_rate",
    "derive_error_rate",
    "service_chart_series",
    "validate_service_metric",
]
