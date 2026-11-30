"""
Database metrics for the OSHA cloud collector.

This module defines provider-neutral database telemetry.

It standardizes metrics for:

- connections
- connection utilization
- connection failures
- operations / queries
- query latency
- transactions
- commits / rollbacks
- errors
- locks
- waits
- deadlocks
- rows / documents processed
- cache performance
- buffer/cache hit ratio
- CPU and memory
- storage capacity
- storage utilization
- IOPS
- throughput
- replication lag
- replication health
- availability

Provider adapters should translate provider-native metrics into these
canonical names before sending them into OSHA's telemetry pipeline.

Examples of native sources may include managed database monitoring APIs,
OpenTelemetry database metrics, authorized database monitoring agents, and
provider observability services.

Raw SQL query text, credentials, passwords, authentication tokens, and
secret connection strings must not be stored in these metric objects.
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
    ResourceKind,
    ResourceRef,
)
from .discovery import (
    DatabaseEngine,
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


def _validate_number(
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


def _validate_percentage(
    name: str,
    value: int | float,
) -> float:
    """Validate percentage."""

    numeric = _validate_number(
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
# Metric category
# ---------------------------------------------------------------------------

class DatabaseMetricCategory(StrEnum):
    """High-level database telemetry category."""

    CONNECTIONS = "connections"

    OPERATIONS = "operations"

    LATENCY = "latency"

    TRANSACTIONS = "transactions"

    ERRORS = "errors"

    LOCKS = "locks"

    WAITS = "waits"

    CACHE = "cache"

    DATA = "data"

    COMPUTE = "compute"

    MEMORY = "memory"

    STORAGE = "storage"

    REPLICATION = "replication"

    AVAILABILITY = "availability"


# ---------------------------------------------------------------------------
# Canonical metric names
# ---------------------------------------------------------------------------

class DatabaseMetricName(StrEnum):
    """Canonical OSHA database metric names."""

    # Connections
    CONNECTIONS_ACTIVE = (
        "database.connections.active"
    )

    CONNECTIONS_IDLE = (
        "database.connections.idle"
    )

    CONNECTIONS_MAX = (
        "database.connections.max"
    )

    CONNECTIONS_UTILIZATION = (
        "database.connections.utilization"
    )

    CONNECTIONS_CREATED = (
        "database.connections.created"
    )

    CONNECTIONS_FAILED = (
        "database.connections.failed"
    )

    CONNECTIONS_ABORTED = (
        "database.connections.aborted"
    )

    # Operations
    OPERATIONS = (
        "database.operations"
    )

    OPERATION_RATE = (
        "database.operation_rate"
    )

    READ_OPERATIONS = (
        "database.operations.read"
    )

    WRITE_OPERATIONS = (
        "database.operations.write"
    )

    QUERY_OPERATIONS = (
        "database.operations.query"
    )

    INSERT_OPERATIONS = (
        "database.operations.insert"
    )

    UPDATE_OPERATIONS = (
        "database.operations.update"
    )

    DELETE_OPERATIONS = (
        "database.operations.delete"
    )

    # Latency
    OPERATION_LATENCY = (
        "database.operation_latency"
    )

    QUERY_LATENCY = (
        "database.query_latency"
    )

    READ_LATENCY = (
        "database.read_latency"
    )

    WRITE_LATENCY = (
        "database.write_latency"
    )

    COMMIT_LATENCY = (
        "database.commit_latency"
    )

    # Transactions
    TRANSACTIONS = (
        "database.transactions"
    )

    TRANSACTION_RATE = (
        "database.transaction_rate"
    )

    COMMITS = (
        "database.transactions.commits"
    )

    ROLLBACKS = (
        "database.transactions.rollbacks"
    )

    TRANSACTION_FAILURES = (
        "database.transactions.failures"
    )

    # Errors
    ERRORS = (
        "database.errors"
    )

    TIMEOUTS = (
        "database.timeouts"
    )

    DEADLOCKS = (
        "database.deadlocks"
    )

    # Locks
    LOCKS_ACTIVE = (
        "database.locks.active"
    )

    LOCKS_WAITING = (
        "database.locks.waiting"
    )

    LOCK_WAIT_TIME = (
        "database.lock_wait_time"
    )

    # Waits
    WAIT_COUNT = (
        "database.waits"
    )

    WAIT_TIME = (
        "database.wait_time"
    )

    # Cache / buffers
    CACHE_HITS = (
        "database.cache.hits"
    )

    CACHE_MISSES = (
        "database.cache.misses"
    )

    CACHE_HIT_RATIO = (
        "database.cache.hit_ratio"
    )

    BUFFER_HIT_RATIO = (
        "database.buffer.hit_ratio"
    )

    CACHE_EVICTIONS = (
        "database.cache.evictions"
    )

    # Data processed
    ROWS_READ = (
        "database.rows.read"
    )

    ROWS_WRITTEN = (
        "database.rows.written"
    )

    DOCUMENTS_READ = (
        "database.documents.read"
    )

    DOCUMENTS_WRITTEN = (
        "database.documents.written"
    )

    BYTES_READ = (
        "database.bytes.read"
    )

    BYTES_WRITTEN = (
        "database.bytes.written"
    )

    # Compute
    CPU_UTILIZATION = (
        "database.cpu.utilization"
    )

    CPU_CREDITS = (
        "database.cpu.credits"
    )

    # Memory
    MEMORY_TOTAL = (
        "database.memory.total"
    )

    MEMORY_USED = (
        "database.memory.used"
    )

    MEMORY_AVAILABLE = (
        "database.memory.available"
    )

    MEMORY_UTILIZATION = (
        "database.memory.utilization"
    )

    # Storage
    STORAGE_ALLOCATED = (
        "database.storage.allocated"
    )

    STORAGE_USED = (
        "database.storage.used"
    )

    STORAGE_AVAILABLE = (
        "database.storage.available"
    )

    STORAGE_UTILIZATION = (
        "database.storage.utilization"
    )

    STORAGE_READ_IOPS = (
        "database.storage.read_iops"
    )

    STORAGE_WRITE_IOPS = (
        "database.storage.write_iops"
    )

    STORAGE_READ_THROUGHPUT = (
        "database.storage.read_throughput"
    )

    STORAGE_WRITE_THROUGHPUT = (
        "database.storage.write_throughput"
    )

    STORAGE_QUEUE_DEPTH = (
        "database.storage.queue_depth"
    )

    # Replication
    REPLICATION_LAG = (
        "database.replication.lag"
    )

    REPLICATION_LAG_BYTES = (
        "database.replication.lag_bytes"
    )

    REPLICATION_APPLY_RATE = (
        "database.replication.apply_rate"
    )

    REPLICATION_HEALTH = (
        "database.replication.health"
    )

    REPLICA_COUNT = (
        "database.replication.replicas"
    )

    HEALTHY_REPLICA_COUNT = (
        "database.replication.replicas.healthy"
    )

    UNHEALTHY_REPLICA_COUNT = (
        "database.replication.replicas.unhealthy"
    )

    # Availability
    AVAILABILITY = (
        "database.availability"
    )


# ---------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------

class DatabaseMetricUnit(StrEnum):
    """Units used by database telemetry."""

    PERCENT = "%"

    RATIO = "1"

    SECOND = "s"

    MILLISECOND = "ms"

    MICROSECOND = "us"

    BYTE = "By"

    BYTE_PER_SECOND = "By/s"

    COUNT = "{count}"

    CONNECTION = "{connection}"

    OPERATION = "{operation}"

    OPERATION_PER_SECOND = (
        "{operation}/s"
    )

    TRANSACTION = "{transaction}"

    TRANSACTION_PER_SECOND = (
        "{transaction}/s"
    )

    ROW = "{row}"

    DOCUMENT = "{document}"

    ERROR = "{error}"

    LOCK = "{lock}"

    WAIT = "{wait}"

    REPLICA = "{replica}"

    IOPS = "{operation}/s"


# ---------------------------------------------------------------------------
# Metric specification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseMetricSpec:
    """Definition of one normalized database metric."""

    name: DatabaseMetricName

    category: DatabaseMetricCategory

    unit: DatabaseMetricUnit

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
    name: DatabaseMetricName,
    category: DatabaseMetricCategory,
    unit: DatabaseMetricUnit,
    metric_type: MetricType,
    description: str,
    *,
    monotonic: bool = False,
    percentage: bool = False,
    non_negative: bool = True,
) -> DatabaseMetricSpec:
    """Create metric specification."""

    return DatabaseMetricSpec(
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
# Specifications
# ---------------------------------------------------------------------------

DATABASE_METRIC_SPECS: Mapping[
    DatabaseMetricName,
    DatabaseMetricSpec,
] = MappingProxyType(
    {
        # Connections
        DatabaseMetricName.CONNECTIONS_ACTIVE:
            _spec(
                DatabaseMetricName.CONNECTIONS_ACTIVE,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.CONNECTION,
                MetricType.GAUGE,
                "Active database connections.",
            ),

        DatabaseMetricName.CONNECTIONS_IDLE:
            _spec(
                DatabaseMetricName.CONNECTIONS_IDLE,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.CONNECTION,
                MetricType.GAUGE,
                "Idle database connections.",
            ),

        DatabaseMetricName.CONNECTIONS_MAX:
            _spec(
                DatabaseMetricName.CONNECTIONS_MAX,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.CONNECTION,
                MetricType.GAUGE,
                "Maximum configured connections.",
            ),

        DatabaseMetricName.CONNECTIONS_UTILIZATION:
            _spec(
                DatabaseMetricName.CONNECTIONS_UTILIZATION,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Connection-pool utilization.",
                percentage=True,
            ),

        DatabaseMetricName.CONNECTIONS_CREATED:
            _spec(
                DatabaseMetricName.CONNECTIONS_CREATED,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.CONNECTION,
                MetricType.COUNTER,
                "Connections created.",
                monotonic=True,
            ),

        DatabaseMetricName.CONNECTIONS_FAILED:
            _spec(
                DatabaseMetricName.CONNECTIONS_FAILED,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.CONNECTION,
                MetricType.COUNTER,
                "Failed database connections.",
                monotonic=True,
            ),

        DatabaseMetricName.CONNECTIONS_ABORTED:
            _spec(
                DatabaseMetricName.CONNECTIONS_ABORTED,
                DatabaseMetricCategory.CONNECTIONS,
                DatabaseMetricUnit.CONNECTION,
                MetricType.COUNTER,
                "Aborted database connections.",
                monotonic=True,
            ),

        # Operations
        DatabaseMetricName.OPERATIONS:
            _spec(
                DatabaseMetricName.OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database operations.",
                monotonic=True,
            ),

        DatabaseMetricName.OPERATION_RATE:
            _spec(
                DatabaseMetricName.OPERATION_RATE,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION_PER_SECOND,
                MetricType.GAUGE,
                "Database operation rate.",
            ),

        DatabaseMetricName.READ_OPERATIONS:
            _spec(
                DatabaseMetricName.READ_OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database read operations.",
                monotonic=True,
            ),

        DatabaseMetricName.WRITE_OPERATIONS:
            _spec(
                DatabaseMetricName.WRITE_OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database write operations.",
                monotonic=True,
            ),

        DatabaseMetricName.QUERY_OPERATIONS:
            _spec(
                DatabaseMetricName.QUERY_OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database query operations.",
                monotonic=True,
            ),

        DatabaseMetricName.INSERT_OPERATIONS:
            _spec(
                DatabaseMetricName.INSERT_OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database insert operations.",
                monotonic=True,
            ),

        DatabaseMetricName.UPDATE_OPERATIONS:
            _spec(
                DatabaseMetricName.UPDATE_OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database update operations.",
                monotonic=True,
            ),

        DatabaseMetricName.DELETE_OPERATIONS:
            _spec(
                DatabaseMetricName.DELETE_OPERATIONS,
                DatabaseMetricCategory.OPERATIONS,
                DatabaseMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Database delete operations.",
                monotonic=True,
            ),

        # Latency
        DatabaseMetricName.OPERATION_LATENCY:
            _spec(
                DatabaseMetricName.OPERATION_LATENCY,
                DatabaseMetricCategory.LATENCY,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database operation latency.",
            ),

        DatabaseMetricName.QUERY_LATENCY:
            _spec(
                DatabaseMetricName.QUERY_LATENCY,
                DatabaseMetricCategory.LATENCY,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database query latency.",
            ),

        DatabaseMetricName.READ_LATENCY:
            _spec(
                DatabaseMetricName.READ_LATENCY,
                DatabaseMetricCategory.LATENCY,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database read latency.",
            ),

        DatabaseMetricName.WRITE_LATENCY:
            _spec(
                DatabaseMetricName.WRITE_LATENCY,
                DatabaseMetricCategory.LATENCY,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database write latency.",
            ),

        DatabaseMetricName.COMMIT_LATENCY:
            _spec(
                DatabaseMetricName.COMMIT_LATENCY,
                DatabaseMetricCategory.LATENCY,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database transaction commit latency.",
            ),

        # Transactions
        DatabaseMetricName.TRANSACTIONS:
            _spec(
                DatabaseMetricName.TRANSACTIONS,
                DatabaseMetricCategory.TRANSACTIONS,
                DatabaseMetricUnit.TRANSACTION,
                MetricType.COUNTER,
                "Database transactions.",
                monotonic=True,
            ),

        DatabaseMetricName.TRANSACTION_RATE:
            _spec(
                DatabaseMetricName.TRANSACTION_RATE,
                DatabaseMetricCategory.TRANSACTIONS,
                DatabaseMetricUnit.TRANSACTION_PER_SECOND,
                MetricType.GAUGE,
                "Database transaction rate.",
            ),

        DatabaseMetricName.COMMITS:
            _spec(
                DatabaseMetricName.COMMITS,
                DatabaseMetricCategory.TRANSACTIONS,
                DatabaseMetricUnit.TRANSACTION,
                MetricType.COUNTER,
                "Committed transactions.",
                monotonic=True,
            ),

        DatabaseMetricName.ROLLBACKS:
            _spec(
                DatabaseMetricName.ROLLBACKS,
                DatabaseMetricCategory.TRANSACTIONS,
                DatabaseMetricUnit.TRANSACTION,
                MetricType.COUNTER,
                "Rolled-back transactions.",
                monotonic=True,
            ),

        DatabaseMetricName.TRANSACTION_FAILURES:
            _spec(
                DatabaseMetricName.TRANSACTION_FAILURES,
                DatabaseMetricCategory.TRANSACTIONS,
                DatabaseMetricUnit.TRANSACTION,
                MetricType.COUNTER,
                "Failed transactions.",
                monotonic=True,
            ),

        # Errors
        DatabaseMetricName.ERRORS:
            _spec(
                DatabaseMetricName.ERRORS,
                DatabaseMetricCategory.ERRORS,
                DatabaseMetricUnit.ERROR,
                MetricType.COUNTER,
                "Database errors.",
                monotonic=True,
            ),

        DatabaseMetricName.TIMEOUTS:
            _spec(
                DatabaseMetricName.TIMEOUTS,
                DatabaseMetricCategory.ERRORS,
                DatabaseMetricUnit.ERROR,
                MetricType.COUNTER,
                "Database operation timeouts.",
                monotonic=True,
            ),

        DatabaseMetricName.DEADLOCKS:
            _spec(
                DatabaseMetricName.DEADLOCKS,
                DatabaseMetricCategory.ERRORS,
                DatabaseMetricUnit.COUNT,
                MetricType.COUNTER,
                "Detected database deadlocks.",
                monotonic=True,
            ),

        # Locks
        DatabaseMetricName.LOCKS_ACTIVE:
            _spec(
                DatabaseMetricName.LOCKS_ACTIVE,
                DatabaseMetricCategory.LOCKS,
                DatabaseMetricUnit.LOCK,
                MetricType.GAUGE,
                "Active database locks.",
            ),

        DatabaseMetricName.LOCKS_WAITING:
            _spec(
                DatabaseMetricName.LOCKS_WAITING,
                DatabaseMetricCategory.LOCKS,
                DatabaseMetricUnit.LOCK,
                MetricType.GAUGE,
                "Database locks waiting.",
            ),

        DatabaseMetricName.LOCK_WAIT_TIME:
            _spec(
                DatabaseMetricName.LOCK_WAIT_TIME,
                DatabaseMetricCategory.LOCKS,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database lock wait time.",
            ),

        # Waits
        DatabaseMetricName.WAIT_COUNT:
            _spec(
                DatabaseMetricName.WAIT_COUNT,
                DatabaseMetricCategory.WAITS,
                DatabaseMetricUnit.WAIT,
                MetricType.COUNTER,
                "Database wait events.",
                monotonic=True,
            ),

        DatabaseMetricName.WAIT_TIME:
            _spec(
                DatabaseMetricName.WAIT_TIME,
                DatabaseMetricCategory.WAITS,
                DatabaseMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Database wait time.",
            ),

        # Cache
        DatabaseMetricName.CACHE_HITS:
            _spec(
                DatabaseMetricName.CACHE_HITS,
                DatabaseMetricCategory.CACHE,
                DatabaseMetricUnit.COUNT,
                MetricType.COUNTER,
                "Database/cache hits.",
                monotonic=True,
            ),

        DatabaseMetricName.CACHE_MISSES:
            _spec(
                DatabaseMetricName.CACHE_MISSES,
                DatabaseMetricCategory.CACHE,
                DatabaseMetricUnit.COUNT,
                MetricType.COUNTER,
                "Database/cache misses.",
                monotonic=True,
            ),

        DatabaseMetricName.CACHE_HIT_RATIO:
            _spec(
                DatabaseMetricName.CACHE_HIT_RATIO,
                DatabaseMetricCategory.CACHE,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Database/cache hit ratio.",
                percentage=True,
            ),

        DatabaseMetricName.BUFFER_HIT_RATIO:
            _spec(
                DatabaseMetricName.BUFFER_HIT_RATIO,
                DatabaseMetricCategory.CACHE,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Database buffer-cache hit ratio.",
                percentage=True,
            ),

        DatabaseMetricName.CACHE_EVICTIONS:
            _spec(
                DatabaseMetricName.CACHE_EVICTIONS,
                DatabaseMetricCategory.CACHE,
                DatabaseMetricUnit.COUNT,
                MetricType.COUNTER,
                "Cache evictions.",
                monotonic=True,
            ),

        # Data
        DatabaseMetricName.ROWS_READ:
            _spec(
                DatabaseMetricName.ROWS_READ,
                DatabaseMetricCategory.DATA,
                DatabaseMetricUnit.ROW,
                MetricType.COUNTER,
                "Rows read.",
                monotonic=True,
            ),

        DatabaseMetricName.ROWS_WRITTEN:
            _spec(
                DatabaseMetricName.ROWS_WRITTEN,
                DatabaseMetricCategory.DATA,
                DatabaseMetricUnit.ROW,
                MetricType.COUNTER,
                "Rows written.",
                monotonic=True,
            ),

        DatabaseMetricName.DOCUMENTS_READ:
            _spec(
                DatabaseMetricName.DOCUMENTS_READ,
                DatabaseMetricCategory.DATA,
                DatabaseMetricUnit.DOCUMENT,
                MetricType.COUNTER,
                "Documents read.",
                monotonic=True,
            ),

        DatabaseMetricName.DOCUMENTS_WRITTEN:
            _spec(
                DatabaseMetricName.DOCUMENTS_WRITTEN,
                DatabaseMetricCategory.DATA,
                DatabaseMetricUnit.DOCUMENT,
                MetricType.COUNTER,
                "Documents written.",
                monotonic=True,
            ),

        DatabaseMetricName.BYTES_READ:
            _spec(
                DatabaseMetricName.BYTES_READ,
                DatabaseMetricCategory.DATA,
                DatabaseMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes read.",
                monotonic=True,
            ),

        DatabaseMetricName.BYTES_WRITTEN:
            _spec(
                DatabaseMetricName.BYTES_WRITTEN,
                DatabaseMetricCategory.DATA,
                DatabaseMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes written.",
                monotonic=True,
            ),

        # Compute
        DatabaseMetricName.CPU_UTILIZATION:
            _spec(
                DatabaseMetricName.CPU_UTILIZATION,
                DatabaseMetricCategory.COMPUTE,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Database CPU utilization.",
                percentage=True,
            ),

        DatabaseMetricName.CPU_CREDITS:
            _spec(
                DatabaseMetricName.CPU_CREDITS,
                DatabaseMetricCategory.COMPUTE,
                DatabaseMetricUnit.COUNT,
                MetricType.GAUGE,
                "Remaining provider CPU credits.",
            ),

        # Memory
        DatabaseMetricName.MEMORY_TOTAL:
            _spec(
                DatabaseMetricName.MEMORY_TOTAL,
                DatabaseMetricCategory.MEMORY,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Total database memory.",
            ),

        DatabaseMetricName.MEMORY_USED:
            _spec(
                DatabaseMetricName.MEMORY_USED,
                DatabaseMetricCategory.MEMORY,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Used database memory.",
            ),

        DatabaseMetricName.MEMORY_AVAILABLE:
            _spec(
                DatabaseMetricName.MEMORY_AVAILABLE,
                DatabaseMetricCategory.MEMORY,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Available database memory.",
            ),

        DatabaseMetricName.MEMORY_UTILIZATION:
            _spec(
                DatabaseMetricName.MEMORY_UTILIZATION,
                DatabaseMetricCategory.MEMORY,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Database memory utilization.",
                percentage=True,
            ),

        # Storage
        DatabaseMetricName.STORAGE_ALLOCATED:
            _spec(
                DatabaseMetricName.STORAGE_ALLOCATED,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Allocated database storage.",
            ),

        DatabaseMetricName.STORAGE_USED:
            _spec(
                DatabaseMetricName.STORAGE_USED,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Used database storage.",
            ),

        DatabaseMetricName.STORAGE_AVAILABLE:
            _spec(
                DatabaseMetricName.STORAGE_AVAILABLE,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Available database storage.",
            ),

        DatabaseMetricName.STORAGE_UTILIZATION:
            _spec(
                DatabaseMetricName.STORAGE_UTILIZATION,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Database storage utilization.",
                percentage=True,
            ),

        DatabaseMetricName.STORAGE_READ_IOPS:
            _spec(
                DatabaseMetricName.STORAGE_READ_IOPS,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.IOPS,
                MetricType.GAUGE,
                "Database storage read IOPS.",
            ),

        DatabaseMetricName.STORAGE_WRITE_IOPS:
            _spec(
                DatabaseMetricName.STORAGE_WRITE_IOPS,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.IOPS,
                MetricType.GAUGE,
                "Database storage write IOPS.",
            ),

        DatabaseMetricName.STORAGE_READ_THROUGHPUT:
            _spec(
                DatabaseMetricName.STORAGE_READ_THROUGHPUT,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Database storage read throughput.",
            ),

        DatabaseMetricName.STORAGE_WRITE_THROUGHPUT:
            _spec(
                DatabaseMetricName.STORAGE_WRITE_THROUGHPUT,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Database storage write throughput.",
            ),

        DatabaseMetricName.STORAGE_QUEUE_DEPTH:
            _spec(
                DatabaseMetricName.STORAGE_QUEUE_DEPTH,
                DatabaseMetricCategory.STORAGE,
                DatabaseMetricUnit.COUNT,
                MetricType.GAUGE,
                "Database storage queue depth.",
            ),

        # Replication
        DatabaseMetricName.REPLICATION_LAG:
            _spec(
                DatabaseMetricName.REPLICATION_LAG,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.SECOND,
                MetricType.GAUGE,
                "Database replication lag.",
            ),

        DatabaseMetricName.REPLICATION_LAG_BYTES:
            _spec(
                DatabaseMetricName.REPLICATION_LAG_BYTES,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.BYTE,
                MetricType.GAUGE,
                "Database replication lag in bytes.",
            ),

        DatabaseMetricName.REPLICATION_APPLY_RATE:
            _spec(
                DatabaseMetricName.REPLICATION_APPLY_RATE,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Replication apply rate.",
            ),

        DatabaseMetricName.REPLICATION_HEALTH:
            _spec(
                DatabaseMetricName.REPLICATION_HEALTH,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Normalized replication health.",
                percentage=True,
            ),

        DatabaseMetricName.REPLICA_COUNT:
            _spec(
                DatabaseMetricName.REPLICA_COUNT,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.REPLICA,
                MetricType.GAUGE,
                "Database replica count.",
            ),

        DatabaseMetricName.HEALTHY_REPLICA_COUNT:
            _spec(
                DatabaseMetricName.HEALTHY_REPLICA_COUNT,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.REPLICA,
                MetricType.GAUGE,
                "Healthy database replica count.",
            ),

        DatabaseMetricName.UNHEALTHY_REPLICA_COUNT:
            _spec(
                DatabaseMetricName.UNHEALTHY_REPLICA_COUNT,
                DatabaseMetricCategory.REPLICATION,
                DatabaseMetricUnit.REPLICA,
                MetricType.GAUGE,
                "Unhealthy database replica count.",
            ),

        DatabaseMetricName.AVAILABILITY:
            _spec(
                DatabaseMetricName.AVAILABILITY,
                DatabaseMetricCategory.AVAILABILITY,
                DatabaseMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Observed database availability.",
                percentage=True,
            ),
    }
)


# ---------------------------------------------------------------------------
# Supported database resource kinds
# ---------------------------------------------------------------------------

DATABASE_RESOURCE_KINDS: frozenset[
    ResourceKind
] = frozenset(
    {
        ResourceKind.DATABASE,
        ResourceKind.DATABASE_CLUSTER,
        ResourceKind.DATABASE_REPLICA,
        ResourceKind.CACHE,
    }
)


# ---------------------------------------------------------------------------
# Database metric point
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseMetricPoint:
    """
    One normalized database metric observation.

    dimensions can safely identify low-cardinality dimensions such as:

        database engine
        database role
        namespace
        operation
        storage volume
        replica
        wait category

    Raw SQL statements and secret values must not be used as dimensions.
    """

    resource: ResourceRef

    name: DatabaseMetricName

    value: int | float

    timestamp: datetime = field(
        default_factory=utc_now
    )

    start_time: datetime | None = None

    engine: DatabaseEngine = (
        DatabaseEngine.UNKNOWN
    )

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            not in DATABASE_RESOURCE_KINDS
        ):
            raise ValueError(
                "database metric resource "
                "must use a database/cache "
                "resource kind"
            )

        spec = DATABASE_METRIC_SPECS[
            self.name
        ]

        numeric = _validate_number(
            "value",
            self.value,
        )

        if spec.percentage:
            _validate_percentage(
                "value",
                numeric,
            )

        elif (
            spec.non_negative
            and numeric < 0
        ):
            raise ValueError(
                "database metric value must "
                "not be negative"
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
    ) -> DatabaseMetricSpec:
        """Return canonical metric specification."""

        return DATABASE_METRIC_SPECS[
            self.name
        ]

    @property
    def category(
        self,
    ) -> DatabaseMetricCategory:
        """Return metric category."""

        return self.spec.category

    @property
    def unit(
        self,
    ) -> DatabaseMetricUnit:
        """Return canonical metric unit."""

        return self.spec.unit

    def to_cloud_metric(
        self,
    ) -> CloudMetric:
        """Convert to common OSHA CloudMetric."""

        attributes: dict[
            str,
            Any,
        ] = {
            **dict(
                self.attributes
            ),
            **dict(
                self.dimensions
            ),
        }

        if (
            self.engine
            != DatabaseEngine.UNKNOWN
        ):
            attributes[
                "db.system.name"
            ] = (
                self.engine.value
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
class DatabaseMetricBatch:
    """Immutable batch of normalized database telemetry."""

    points: tuple[
        DatabaseMetricPoint,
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
        DatabaseMetricPoint,
        ...
    ]:
        """Return telemetry for one database resource."""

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
        name: DatabaseMetricName,
    ) -> tuple[
        DatabaseMetricPoint,
        ...
    ]:
        """Return observations for one metric."""

        return tuple(
            point
            for point
            in self.points
            if point.name
            == name
        )

    def by_category(
        self,
        category: DatabaseMetricCategory,
    ) -> tuple[
        DatabaseMetricPoint,
        ...
    ]:
        """Return telemetry from one category."""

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
        """Convert to generic OSHA telemetry."""

        return tuple(
            point.to_cloud_metric()
            for point
            in self.points
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return chart/API-friendly telemetry summary."""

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

        names = Counter(
            point.name.value
            for point
            in self.points
        )

        engines = Counter(
            point.engine.value
            for point
            in self.points
            if point.engine
            != DatabaseEngine.UNKNOWN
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
                    names.items()
                )
            ),
            "by_engine": dict(
                sorted(
                    engines.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class DatabaseMetricBuilder:
    """Incremental database telemetry builder."""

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
            DatabaseMetricPoint
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        point: DatabaseMetricPoint,
    ) -> DatabaseMetricBuilder:
        """Add one database metric."""

        self._points.append(
            point
        )

        return self

    def metric(
        self,
        *,
        resource: ResourceRef,
        name: DatabaseMetricName,
        value: int | float,
        timestamp: datetime | None = None,
        start_time: datetime | None = None,
        engine: DatabaseEngine = (
            DatabaseEngine.UNKNOWN
        ),
        dimensions: Mapping[str, str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> DatabaseMetricBuilder:
        """Construct and add a metric point."""

        return self.add(
            DatabaseMetricPoint(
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
                engine=engine,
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
            DatabaseMetricPoint
        ],
    ) -> DatabaseMetricBuilder:
        """Add several metric points."""

        self._points.extend(
            points
        )

        return self

    def build(
        self,
    ) -> DatabaseMetricBatch:
        """Build immutable database metric batch."""

        return DatabaseMetricBatch(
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
# Metric index
# ---------------------------------------------------------------------------

class DatabaseMetricIndex:
    """Fast lookup index for database telemetry."""

    __slots__ = (
        "_batch",
        "_by_resource",
        "_by_name",
        "_by_category",
    )

    def __init__(
        self,
        batch: DatabaseMetricBatch,
    ) -> None:
        self._batch = batch

        self._by_resource: dict[
            str,
            list[
                DatabaseMetricPoint
            ],
        ] = defaultdict(
            list
        )

        self._by_name: dict[
            DatabaseMetricName,
            list[
                DatabaseMetricPoint
            ],
        ] = defaultdict(
            list
        )

        self._by_category: dict[
            DatabaseMetricCategory,
            list[
                DatabaseMetricPoint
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
    ) -> DatabaseMetricBatch:
        """Return source batch."""

        return self._batch

    def resource(
        self,
        resource_id: str,
    ) -> tuple[
        DatabaseMetricPoint,
        ...
    ]:
        """Return metrics for one resource."""

        return tuple(
            self._by_resource.get(
                resource_id,
                (),
            )
        )

    def metric(
        self,
        name: DatabaseMetricName,
    ) -> tuple[
        DatabaseMetricPoint,
        ...
    ]:
        """Return all points for one metric name."""

        return tuple(
            self._by_name.get(
                name,
                (),
            )
        )

    def category(
        self,
        category: DatabaseMetricCategory,
    ) -> tuple[
        DatabaseMetricPoint,
        ...
    ]:
        """Return all points from one category."""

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
        name: DatabaseMetricName,
    ) -> DatabaseMetricPoint | None:
        """Return latest metric for resource/name."""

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
        name: DatabaseMetricName,
    ) -> tuple[
        DatabaseMetricPoint,
        ...
    ]:
        """
        Return latest point from each dimension series.
        """

        selected: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            DatabaseMetricPoint,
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

def derive_connection_utilization(
    *,
    active_connections: int | float,
    maximum_connections: int | float,
) -> float:
    """Calculate connection utilization percentage."""

    active = _validate_number(
        "active_connections",
        active_connections,
    )

    maximum = _validate_number(
        "maximum_connections",
        maximum_connections,
    )

    if active < 0:
        raise ValueError(
            "active_connections must not "
            "be negative"
        )

    if maximum <= 0:
        raise ValueError(
            "maximum_connections must be "
            "greater than zero"
        )

    return (
        active
        / maximum
        * 100.0
    )


def derive_storage_utilization(
    *,
    used_bytes: int | float,
    allocated_bytes: int | float,
) -> float:
    """Calculate database storage utilization."""

    used = _validate_number(
        "used_bytes",
        used_bytes,
    )

    allocated = _validate_number(
        "allocated_bytes",
        allocated_bytes,
    )

    if used < 0:
        raise ValueError(
            "used_bytes must not "
            "be negative"
        )

    if allocated <= 0:
        raise ValueError(
            "allocated_bytes must be "
            "greater than zero"
        )

    return (
        used
        / allocated
        * 100.0
    )


def derive_memory_utilization(
    *,
    used_bytes: int | float,
    total_bytes: int | float,
) -> float:
    """Calculate database memory utilization."""

    used = _validate_number(
        "used_bytes",
        used_bytes,
    )

    total = _validate_number(
        "total_bytes",
        total_bytes,
    )

    if used < 0:
        raise ValueError(
            "used_bytes must not "
            "be negative"
        )

    if total <= 0:
        raise ValueError(
            "total_bytes must be "
            "greater than zero"
        )

    return (
        used
        / total
        * 100.0
    )


def derive_cache_hit_ratio(
    *,
    hits: int | float,
    misses: int | float,
) -> float:
    """Calculate cache hit ratio as percentage."""

    hits_value = _validate_number(
        "hits",
        hits,
    )

    misses_value = _validate_number(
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


def derive_counter_rate(
    *,
    previous_value: int | float,
    current_value: int | float,
    elapsed_seconds: int | float,
) -> float:
    """Derive per-second rate from monotonic counter values."""

    previous = _validate_number(
        "previous_value",
        previous_value,
    )

    current = _validate_number(
        "current_value",
        current_value,
    )

    elapsed = _validate_number(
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
        # Counter reset after database restart/failover.
        delta = current

    return (
        delta
        / elapsed
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_database_metric(
    point: DatabaseMetricPoint,
) -> None:
    """Validate normalized database telemetry."""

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
            "validate_database_metric"
        ),
    )

    try:
        numeric = _validate_number(
            "value",
            point.value,
        )

        if point.spec.percentage:
            _validate_percentage(
                "value",
                numeric,
            )

        elif (
            point.spec.non_negative
            and numeric < 0
        ):
            raise ValueError(
                "value must not be negative"
            )

    except ValueError as exc:
        raise CloudNormalizationError(
            "invalid database metric "
            f"{point.name.value}: {exc}",
            context=context,
            cause=exc,
        ) from exc


# ---------------------------------------------------------------------------
# Chart data
# ---------------------------------------------------------------------------

def database_chart_series(
    batch: DatabaseMetricBatch,
    *,
    resource_id: str,
    names: Iterable[
        DatabaseMetricName
    ],
) -> dict[
    str,
    list[
        dict[str, Any]
    ],
]:
    """
    Convert metrics into simple timestamp/value series for OSHA's API.

    Chart rendering remains a frontend responsibility.
    """

    requested = set(
        names
    )

    series: dict[
        str,
        list[
            dict[str, Any]
        ],
    ] = defaultdict(
        list
    )

    for point in batch.points:
        if (
            point.resource.resource_id
            != resource_id
            or point.name
            not in requested
        ):
            continue

        series[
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
                "engine": (
                    point.engine.value
                ),
                "dimensions": dict(
                    point.dimensions
                ),
            }
        )

    for values in (
        series.values()
    ):
        values.sort(
            key=lambda entry: (
                entry["timestamp"]
            )
        )

    return dict(
        series
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DATABASE_METRIC_SPECS",
    "DATABASE_RESOURCE_KINDS",
    "DatabaseMetricBatch",
    "DatabaseMetricBuilder",
    "DatabaseMetricCategory",
    "DatabaseMetricIndex",
    "DatabaseMetricName",
    "DatabaseMetricPoint",
    "DatabaseMetricSpec",
    "DatabaseMetricUnit",
    "database_chart_series",
    "derive_cache_hit_ratio",
    "derive_connection_utilization",
    "derive_counter_rate",
    "derive_memory_utilization",
    "derive_storage_utilization",
    "validate_database_metric",
]
