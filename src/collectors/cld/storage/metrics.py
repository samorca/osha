"""
Storage metrics for the OSHA cloud collector.

This module defines provider-neutral storage telemetry.

It standardizes metrics for:

- block storage
- object storage
- file storage
- storage snapshots

Metric categories include:

- capacity
- utilization
- IOPS
- throughput
- latency
- queue depth
- operations
- errors
- throttling
- object counts
- file operations
- replication
- availability

Provider-specific telemetry from services such as AWS EBS/S3/EFS,
Azure Managed Disks/Blob/Files, Google Persistent Disk/Cloud Storage/
Filestore, IBM storage services, and OpenStack Cinder/Swift/Manila should
be translated into these canonical metric names.

Object contents, file contents, credentials, access keys, signed URLs,
encryption key material, and other secret values must never be included.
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
    """Normalize a timezone-aware datetime to UTC."""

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
    """Validate percentage metric."""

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
# Metric categories
# ---------------------------------------------------------------------------

class StorageMetricCategory(StrEnum):
    """High-level storage metric category."""

    CAPACITY = "capacity"

    PERFORMANCE = "performance"

    IOPS = "iops"

    THROUGHPUT = "throughput"

    LATENCY = "latency"

    QUEUE = "queue"

    OPERATIONS = "operations"

    OBJECTS = "objects"

    FILESYSTEM = "filesystem"

    ERRORS = "errors"

    THROTTLING = "throttling"

    REPLICATION = "replication"

    SNAPSHOT = "snapshot"

    AVAILABILITY = "availability"


# ---------------------------------------------------------------------------
# Metric names
# ---------------------------------------------------------------------------

class StorageMetricName(StrEnum):
    """Canonical OSHA storage metric names."""

    # Capacity
    CAPACITY_TOTAL = (
        "storage.capacity.total"
    )

    CAPACITY_USED = (
        "storage.capacity.used"
    )

    CAPACITY_AVAILABLE = (
        "storage.capacity.available"
    )

    CAPACITY_UTILIZATION = (
        "storage.capacity.utilization"
    )

    # IOPS
    READ_OPERATIONS = (
        "storage.read.operations"
    )

    WRITE_OPERATIONS = (
        "storage.write.operations"
    )

    READ_IOPS = (
        "storage.read.iops"
    )

    WRITE_IOPS = (
        "storage.write.iops"
    )

    TOTAL_IOPS = (
        "storage.iops"
    )

    # Throughput
    READ_BYTES = (
        "storage.read.bytes"
    )

    WRITE_BYTES = (
        "storage.write.bytes"
    )

    READ_THROUGHPUT = (
        "storage.read.throughput"
    )

    WRITE_THROUGHPUT = (
        "storage.write.throughput"
    )

    TOTAL_THROUGHPUT = (
        "storage.throughput"
    )

    # Latency
    READ_LATENCY = (
        "storage.read.latency"
    )

    WRITE_LATENCY = (
        "storage.write.latency"
    )

    OPERATION_LATENCY = (
        "storage.operation.latency"
    )

    # Queue
    QUEUE_DEPTH = (
        "storage.queue_depth"
    )

    # Generic operations
    OPERATIONS = (
        "storage.operations"
    )

    OPERATION_RATE = (
        "storage.operation_rate"
    )

    # Object storage
    OBJECT_COUNT = (
        "storage.object.count"
    )

    OBJECT_BYTES = (
        "storage.object.bytes"
    )

    OBJECT_GETS = (
        "storage.object.gets"
    )

    OBJECT_PUTS = (
        "storage.object.puts"
    )

    OBJECT_DELETES = (
        "storage.object.deletes"
    )

    OBJECT_LISTS = (
        "storage.object.lists"
    )

    OBJECT_REQUEST_RATE = (
        "storage.object.request_rate"
    )

    # File storage
    FILE_COUNT = (
        "storage.file.count"
    )

    FILE_OPEN_OPERATIONS = (
        "storage.file.open_operations"
    )

    FILE_READ_OPERATIONS = (
        "storage.file.read_operations"
    )

    FILE_WRITE_OPERATIONS = (
        "storage.file.write_operations"
    )

    FILE_METADATA_OPERATIONS = (
        "storage.file.metadata_operations"
    )

    # Errors
    ERRORS = (
        "storage.errors"
    )

    READ_ERRORS = (
        "storage.read.errors"
    )

    WRITE_ERRORS = (
        "storage.write.errors"
    )

    TIMEOUTS = (
        "storage.timeouts"
    )

    # Throttling
    THROTTLED_OPERATIONS = (
        "storage.throttled_operations"
    )

    THROTTLED_TIME = (
        "storage.throttled_time"
    )

    BURST_BALANCE = (
        "storage.burst_balance"
    )

    # Replication
    REPLICATION_LAG = (
        "storage.replication.lag"
    )

    REPLICATION_PENDING_BYTES = (
        "storage.replication.pending_bytes"
    )

    REPLICATION_BYTES = (
        "storage.replication.bytes"
    )

    REPLICATION_OPERATIONS = (
        "storage.replication.operations"
    )

    REPLICATION_HEALTH = (
        "storage.replication.health"
    )

    # Snapshots
    SNAPSHOT_SIZE = (
        "storage.snapshot.size"
    )

    SNAPSHOT_AGE = (
        "storage.snapshot.age"
    )

    SNAPSHOT_COUNT = (
        "storage.snapshot.count"
    )

    # Availability
    AVAILABILITY = (
        "storage.availability"
    )


# ---------------------------------------------------------------------------
# Units
# ---------------------------------------------------------------------------

class StorageMetricUnit(StrEnum):
    """Canonical storage metric units."""

    PERCENT = "%"

    RATIO = "1"

    BYTE = "By"

    BYTE_PER_SECOND = "By/s"

    SECOND = "s"

    MILLISECOND = "ms"

    MICROSECOND = "us"

    COUNT = "{count}"

    OPERATION = "{operation}"

    OPERATION_PER_SECOND = (
        "{operation}/s"
    )

    OBJECT = "{object}"

    FILE = "{file}"

    IOPS = "{operation}/s"


# ---------------------------------------------------------------------------
# Metric specification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class StorageMetricSpec:
    """Definition of one canonical storage metric."""

    name: StorageMetricName

    category: StorageMetricCategory

    unit: StorageMetricUnit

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
    name: StorageMetricName,
    category: StorageMetricCategory,
    unit: StorageMetricUnit,
    metric_type: MetricType,
    description: str,
    *,
    monotonic: bool = False,
    percentage: bool = False,
    non_negative: bool = True,
) -> StorageMetricSpec:
    """Construct storage metric specification."""

    return StorageMetricSpec(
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
# Metric registry
# ---------------------------------------------------------------------------

STORAGE_METRIC_SPECS: Mapping[
    StorageMetricName,
    StorageMetricSpec,
] = MappingProxyType(
    {
        # Capacity
        StorageMetricName.CAPACITY_TOTAL:
            _spec(
                StorageMetricName.CAPACITY_TOTAL,
                StorageMetricCategory.CAPACITY,
                StorageMetricUnit.BYTE,
                MetricType.GAUGE,
                "Total storage capacity.",
            ),

        StorageMetricName.CAPACITY_USED:
            _spec(
                StorageMetricName.CAPACITY_USED,
                StorageMetricCategory.CAPACITY,
                StorageMetricUnit.BYTE,
                MetricType.GAUGE,
                "Used storage capacity.",
            ),

        StorageMetricName.CAPACITY_AVAILABLE:
            _spec(
                StorageMetricName.CAPACITY_AVAILABLE,
                StorageMetricCategory.CAPACITY,
                StorageMetricUnit.BYTE,
                MetricType.GAUGE,
                "Available storage capacity.",
            ),

        StorageMetricName.CAPACITY_UTILIZATION:
            _spec(
                StorageMetricName.CAPACITY_UTILIZATION,
                StorageMetricCategory.CAPACITY,
                StorageMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Storage capacity utilization.",
                percentage=True,
            ),

        # I/O operations
        StorageMetricName.READ_OPERATIONS:
            _spec(
                StorageMetricName.READ_OPERATIONS,
                StorageMetricCategory.IOPS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Storage read operations.",
                monotonic=True,
            ),

        StorageMetricName.WRITE_OPERATIONS:
            _spec(
                StorageMetricName.WRITE_OPERATIONS,
                StorageMetricCategory.IOPS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Storage write operations.",
                monotonic=True,
            ),

        StorageMetricName.READ_IOPS:
            _spec(
                StorageMetricName.READ_IOPS,
                StorageMetricCategory.IOPS,
                StorageMetricUnit.IOPS,
                MetricType.GAUGE,
                "Storage read IOPS.",
            ),

        StorageMetricName.WRITE_IOPS:
            _spec(
                StorageMetricName.WRITE_IOPS,
                StorageMetricCategory.IOPS,
                StorageMetricUnit.IOPS,
                MetricType.GAUGE,
                "Storage write IOPS.",
            ),

        StorageMetricName.TOTAL_IOPS:
            _spec(
                StorageMetricName.TOTAL_IOPS,
                StorageMetricCategory.IOPS,
                StorageMetricUnit.IOPS,
                MetricType.GAUGE,
                "Combined storage IOPS.",
            ),

        # Throughput
        StorageMetricName.READ_BYTES:
            _spec(
                StorageMetricName.READ_BYTES,
                StorageMetricCategory.THROUGHPUT,
                StorageMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes read from storage.",
                monotonic=True,
            ),

        StorageMetricName.WRITE_BYTES:
            _spec(
                StorageMetricName.WRITE_BYTES,
                StorageMetricCategory.THROUGHPUT,
                StorageMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes written to storage.",
                monotonic=True,
            ),

        StorageMetricName.READ_THROUGHPUT:
            _spec(
                StorageMetricName.READ_THROUGHPUT,
                StorageMetricCategory.THROUGHPUT,
                StorageMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Storage read throughput.",
            ),

        StorageMetricName.WRITE_THROUGHPUT:
            _spec(
                StorageMetricName.WRITE_THROUGHPUT,
                StorageMetricCategory.THROUGHPUT,
                StorageMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Storage write throughput.",
            ),

        StorageMetricName.TOTAL_THROUGHPUT:
            _spec(
                StorageMetricName.TOTAL_THROUGHPUT,
                StorageMetricCategory.THROUGHPUT,
                StorageMetricUnit.BYTE_PER_SECOND,
                MetricType.GAUGE,
                "Combined storage throughput.",
            ),

        # Latency
        StorageMetricName.READ_LATENCY:
            _spec(
                StorageMetricName.READ_LATENCY,
                StorageMetricCategory.LATENCY,
                StorageMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Storage read latency.",
            ),

        StorageMetricName.WRITE_LATENCY:
            _spec(
                StorageMetricName.WRITE_LATENCY,
                StorageMetricCategory.LATENCY,
                StorageMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Storage write latency.",
            ),

        StorageMetricName.OPERATION_LATENCY:
            _spec(
                StorageMetricName.OPERATION_LATENCY,
                StorageMetricCategory.LATENCY,
                StorageMetricUnit.MILLISECOND,
                MetricType.GAUGE,
                "Storage operation latency.",
            ),

        StorageMetricName.QUEUE_DEPTH:
            _spec(
                StorageMetricName.QUEUE_DEPTH,
                StorageMetricCategory.QUEUE,
                StorageMetricUnit.COUNT,
                MetricType.GAUGE,
                "Storage queue depth.",
            ),

        # Generic operations
        StorageMetricName.OPERATIONS:
            _spec(
                StorageMetricName.OPERATIONS,
                StorageMetricCategory.OPERATIONS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Storage operations.",
                monotonic=True,
            ),

        StorageMetricName.OPERATION_RATE:
            _spec(
                StorageMetricName.OPERATION_RATE,
                StorageMetricCategory.OPERATIONS,
                StorageMetricUnit.OPERATION_PER_SECOND,
                MetricType.GAUGE,
                "Storage operation rate.",
            ),

        # Objects
        StorageMetricName.OBJECT_COUNT:
            _spec(
                StorageMetricName.OBJECT_COUNT,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.OBJECT,
                MetricType.GAUGE,
                "Object count.",
            ),

        StorageMetricName.OBJECT_BYTES:
            _spec(
                StorageMetricName.OBJECT_BYTES,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.BYTE,
                MetricType.GAUGE,
                "Object-storage bytes.",
            ),

        StorageMetricName.OBJECT_GETS:
            _spec(
                StorageMetricName.OBJECT_GETS,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Object GET operations.",
                monotonic=True,
            ),

        StorageMetricName.OBJECT_PUTS:
            _spec(
                StorageMetricName.OBJECT_PUTS,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Object PUT operations.",
                monotonic=True,
            ),

        StorageMetricName.OBJECT_DELETES:
            _spec(
                StorageMetricName.OBJECT_DELETES,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Object DELETE operations.",
                monotonic=True,
            ),

        StorageMetricName.OBJECT_LISTS:
            _spec(
                StorageMetricName.OBJECT_LISTS,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Object LIST operations.",
                monotonic=True,
            ),

        StorageMetricName.OBJECT_REQUEST_RATE:
            _spec(
                StorageMetricName.OBJECT_REQUEST_RATE,
                StorageMetricCategory.OBJECTS,
                StorageMetricUnit.OPERATION_PER_SECOND,
                MetricType.GAUGE,
                "Object-storage request rate.",
            ),

        # Files
        StorageMetricName.FILE_COUNT:
            _spec(
                StorageMetricName.FILE_COUNT,
                StorageMetricCategory.FILESYSTEM,
                StorageMetricUnit.FILE,
                MetricType.GAUGE,
                "File count.",
            ),

        StorageMetricName.FILE_OPEN_OPERATIONS:
            _spec(
                StorageMetricName.FILE_OPEN_OPERATIONS,
                StorageMetricCategory.FILESYSTEM,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "File open operations.",
                monotonic=True,
            ),

        StorageMetricName.FILE_READ_OPERATIONS:
            _spec(
                StorageMetricName.FILE_READ_OPERATIONS,
                StorageMetricCategory.FILESYSTEM,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "File read operations.",
                monotonic=True,
            ),

        StorageMetricName.FILE_WRITE_OPERATIONS:
            _spec(
                StorageMetricName.FILE_WRITE_OPERATIONS,
                StorageMetricCategory.FILESYSTEM,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "File write operations.",
                monotonic=True,
            ),

        StorageMetricName.FILE_METADATA_OPERATIONS:
            _spec(
                StorageMetricName.FILE_METADATA_OPERATIONS,
                StorageMetricCategory.FILESYSTEM,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "File metadata operations.",
                monotonic=True,
            ),

        # Errors
        StorageMetricName.ERRORS:
            _spec(
                StorageMetricName.ERRORS,
                StorageMetricCategory.ERRORS,
                StorageMetricUnit.COUNT,
                MetricType.COUNTER,
                "Storage errors.",
                monotonic=True,
            ),

        StorageMetricName.READ_ERRORS:
            _spec(
                StorageMetricName.READ_ERRORS,
                StorageMetricCategory.ERRORS,
                StorageMetricUnit.COUNT,
                MetricType.COUNTER,
                "Storage read errors.",
                monotonic=True,
            ),

        StorageMetricName.WRITE_ERRORS:
            _spec(
                StorageMetricName.WRITE_ERRORS,
                StorageMetricCategory.ERRORS,
                StorageMetricUnit.COUNT,
                MetricType.COUNTER,
                "Storage write errors.",
                monotonic=True,
            ),

        StorageMetricName.TIMEOUTS:
            _spec(
                StorageMetricName.TIMEOUTS,
                StorageMetricCategory.ERRORS,
                StorageMetricUnit.COUNT,
                MetricType.COUNTER,
                "Storage operation timeouts.",
                monotonic=True,
            ),

        # Throttling
        StorageMetricName.THROTTLED_OPERATIONS:
            _spec(
                StorageMetricName.THROTTLED_OPERATIONS,
                StorageMetricCategory.THROTTLING,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Throttled storage operations.",
                monotonic=True,
            ),

        StorageMetricName.THROTTLED_TIME:
            _spec(
                StorageMetricName.THROTTLED_TIME,
                StorageMetricCategory.THROTTLING,
                StorageMetricUnit.SECOND,
                MetricType.COUNTER,
                "Accumulated storage throttling time.",
                monotonic=True,
            ),

        StorageMetricName.BURST_BALANCE:
            _spec(
                StorageMetricName.BURST_BALANCE,
                StorageMetricCategory.THROTTLING,
                StorageMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Remaining burst capability.",
                percentage=True,
            ),

        # Replication
        StorageMetricName.REPLICATION_LAG:
            _spec(
                StorageMetricName.REPLICATION_LAG,
                StorageMetricCategory.REPLICATION,
                StorageMetricUnit.SECOND,
                MetricType.GAUGE,
                "Storage replication lag.",
            ),

        StorageMetricName.REPLICATION_PENDING_BYTES:
            _spec(
                StorageMetricName.REPLICATION_PENDING_BYTES,
                StorageMetricCategory.REPLICATION,
                StorageMetricUnit.BYTE,
                MetricType.GAUGE,
                "Bytes pending replication.",
            ),

        StorageMetricName.REPLICATION_BYTES:
            _spec(
                StorageMetricName.REPLICATION_BYTES,
                StorageMetricCategory.REPLICATION,
                StorageMetricUnit.BYTE,
                MetricType.COUNTER,
                "Bytes replicated.",
                monotonic=True,
            ),

        StorageMetricName.REPLICATION_OPERATIONS:
            _spec(
                StorageMetricName.REPLICATION_OPERATIONS,
                StorageMetricCategory.REPLICATION,
                StorageMetricUnit.OPERATION,
                MetricType.COUNTER,
                "Replication operations.",
                monotonic=True,
            ),

        StorageMetricName.REPLICATION_HEALTH:
            _spec(
                StorageMetricName.REPLICATION_HEALTH,
                StorageMetricCategory.REPLICATION,
                StorageMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Normalized replication health.",
                percentage=True,
            ),

        # Snapshots
        StorageMetricName.SNAPSHOT_SIZE:
            _spec(
                StorageMetricName.SNAPSHOT_SIZE,
                StorageMetricCategory.SNAPSHOT,
                StorageMetricUnit.BYTE,
                MetricType.GAUGE,
                "Snapshot size.",
            ),

        StorageMetricName.SNAPSHOT_AGE:
            _spec(
                StorageMetricName.SNAPSHOT_AGE,
                StorageMetricCategory.SNAPSHOT,
                StorageMetricUnit.SECOND,
                MetricType.GAUGE,
                "Snapshot age.",
            ),

        StorageMetricName.SNAPSHOT_COUNT:
            _spec(
                StorageMetricName.SNAPSHOT_COUNT,
                StorageMetricCategory.SNAPSHOT,
                StorageMetricUnit.COUNT,
                MetricType.GAUGE,
                "Snapshot count.",
            ),

        StorageMetricName.AVAILABILITY:
            _spec(
                StorageMetricName.AVAILABILITY,
                StorageMetricCategory.AVAILABILITY,
                StorageMetricUnit.PERCENT,
                MetricType.GAUGE,
                "Observed storage resource availability.",
                percentage=True,
            ),
    }
)


# ---------------------------------------------------------------------------
# Supported storage resources
# ---------------------------------------------------------------------------

STORAGE_RESOURCE_KINDS: frozenset[
    ResourceKind
] = frozenset(
    {
        ResourceKind.BLOCK_STORAGE,
        ResourceKind.OBJECT_STORAGE,
        ResourceKind.FILE_STORAGE,
        ResourceKind.STORAGE_SNAPSHOT,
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
class StorageMetricPoint:
    """One normalized storage telemetry point."""

    resource: ResourceRef

    name: StorageMetricName

    value: int | float

    timestamp: datetime = field(
        default_factory=utc_now
    )

    start_time: datetime | None = None

    dimensions: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.resource.kind
            not in STORAGE_RESOURCE_KINDS
        ):
            raise ValueError(
                "storage metric must reference "
                "a storage resource"
            )

        spec = STORAGE_METRIC_SPECS[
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
                "storage metric value must "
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
    ) -> StorageMetricSpec:
        """Return canonical metric specification."""

        return STORAGE_METRIC_SPECS[
            self.name
        ]

    @property
    def category(
        self,
    ) -> StorageMetricCategory:
        """Return metric category."""

        return self.spec.category

    @property
    def unit(
        self,
    ) -> StorageMetricUnit:
        """Return canonical unit."""

        return self.spec.unit

    def to_cloud_metric(
        self,
    ) -> CloudMetric:
        """Convert to common CloudMetric."""

        attributes = {
            **dict(
                self.attributes
            ),
            **dict(
                self.dimensions
            ),
        }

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
class StorageMetricBatch:
    """Immutable batch of normalized storage telemetry."""

    points: tuple[
        StorageMetricPoint,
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
        StorageMetricPoint,
        ...
    ]:
        """Return points for one storage resource."""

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
        name: StorageMetricName,
    ) -> tuple[
        StorageMetricPoint,
        ...
    ]:
        """Return points for one metric."""

        return tuple(
            point
            for point
            in self.points
            if point.name
            == name
        )

    def by_category(
        self,
        category: StorageMetricCategory,
    ) -> tuple[
        StorageMetricPoint,
        ...
    ]:
        """Return points for one metric category."""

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
        """Convert all storage points into generic telemetry."""

        return tuple(
            point.to_cloud_metric()
            for point
            in self.points
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return telemetry batch summary."""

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
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class StorageMetricBuilder:
    """Incremental storage metric builder."""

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
            StorageMetricPoint
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        point: StorageMetricPoint,
    ) -> StorageMetricBuilder:
        """Add one metric point."""

        self._points.append(
            point
        )

        return self

    def metric(
        self,
        *,
        resource: ResourceRef,
        name: StorageMetricName,
        value: int | float,
        timestamp: datetime | None = None,
        start_time: datetime | None = None,
        dimensions: Mapping[str, str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> StorageMetricBuilder:
        """Construct and add a normalized storage metric."""

        return self.add(
            StorageMetricPoint(
                resource=resource,
                name=name,
                value=value,
                timestamp=(
                    timestamp
                    or utc_now()
                ),
                start_time=start_time,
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
            StorageMetricPoint
        ],
    ) -> StorageMetricBuilder:
        """Add multiple metric points."""

        self._points.extend(
            points
        )

        return self

    def build(
        self,
    ) -> StorageMetricBatch:
        """Build immutable storage metric batch."""

        return StorageMetricBatch(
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

class StorageMetricIndex:
    """Fast lookup index for storage telemetry."""

    __slots__ = (
        "_batch",
        "_by_resource",
        "_by_name",
        "_by_category",
    )

    def __init__(
        self,
        batch: StorageMetricBatch,
    ) -> None:
        self._batch = batch

        self._by_resource: dict[
            str,
            list[
                StorageMetricPoint
            ],
        ] = defaultdict(
            list
        )

        self._by_name: dict[
            StorageMetricName,
            list[
                StorageMetricPoint
            ],
        ] = defaultdict(
            list
        )

        self._by_category: dict[
            StorageMetricCategory,
            list[
                StorageMetricPoint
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
    ) -> StorageMetricBatch:
        """Return source batch."""

        return self._batch

    def resource(
        self,
        resource_id: str,
    ) -> tuple[
        StorageMetricPoint,
        ...
    ]:
        """Return telemetry for one storage resource."""

        return tuple(
            self._by_resource.get(
                resource_id,
                (),
            )
        )

    def metric(
        self,
        name: StorageMetricName,
    ) -> tuple[
        StorageMetricPoint,
        ...
    ]:
        """Return observations for one metric."""

        return tuple(
            self._by_name.get(
                name,
                (),
            )
        )

    def category(
        self,
        category: StorageMetricCategory,
    ) -> tuple[
        StorageMetricPoint,
        ...
    ]:
        """Return observations for one category."""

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
        name: StorageMetricName,
    ) -> StorageMetricPoint | None:
        """Return latest point for a resource/metric."""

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
        name: StorageMetricName,
    ) -> tuple[
        StorageMetricPoint,
        ...
    ]:
        """Return latest point for each dimension series."""

        selected: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            StorageMetricPoint,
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

            current = (
                selected.get(
                    key
                )
            )

            if (
                current is None
                or point.timestamp
                > current.timestamp
            ):
                selected[
                    key
                ] = point

        return tuple(
            selected.values()
        )


# ---------------------------------------------------------------------------
# Derived capacity utilization
# ---------------------------------------------------------------------------

def derive_capacity_utilization(
    *,
    used_bytes: int | float,
    total_bytes: int | float,
) -> float:
    """Calculate storage capacity utilization percentage."""

    used = _finite(
        "used_bytes",
        used_bytes,
    )

    total = _finite(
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


# ---------------------------------------------------------------------------
# Derived counter rate
# ---------------------------------------------------------------------------

def derive_counter_rate(
    *,
    previous_value: int | float,
    current_value: int | float,
    elapsed_seconds: int | float,
) -> float:
    """Derive per-second rate from monotonic counter values."""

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
        # Treat a lower value as a provider/resource counter reset.
        delta = current

    return (
        delta
        / elapsed
    )


# ---------------------------------------------------------------------------
# Derived throughput
# ---------------------------------------------------------------------------

def derive_throughput(
    *,
    previous_bytes: int | float,
    current_bytes: int | float,
    elapsed_seconds: int | float,
) -> float:
    """Derive bytes/sec from monotonic byte counters."""

    return derive_counter_rate(
        previous_value=(
            previous_bytes
        ),
        current_value=(
            current_bytes
        ),
        elapsed_seconds=(
            elapsed_seconds
        ),
    )


# ---------------------------------------------------------------------------
# Aggregate throughput
# ---------------------------------------------------------------------------

def total_throughput(
    *,
    read_bytes_per_second: int | float,
    write_bytes_per_second: int | float,
) -> float:
    """Return combined storage throughput."""

    read = _finite(
        "read_bytes_per_second",
        read_bytes_per_second,
    )

    write = _finite(
        "write_bytes_per_second",
        write_bytes_per_second,
    )

    if (
        read < 0
        or write < 0
    ):
        raise ValueError(
            "throughput values must not "
            "be negative"
        )

    return (
        read
        + write
    )


# ---------------------------------------------------------------------------
# Aggregate IOPS
# ---------------------------------------------------------------------------

def total_iops(
    *,
    read_iops: int | float,
    write_iops: int | float,
) -> float:
    """Return combined storage IOPS."""

    read = _finite(
        "read_iops",
        read_iops,
    )

    write = _finite(
        "write_iops",
        write_iops,
    )

    if (
        read < 0
        or write < 0
    ):
        raise ValueError(
            "IOPS values must not "
            "be negative"
        )

    return (
        read
        + write
    )


# ---------------------------------------------------------------------------
# Validation
# ---------------------------------------------------------------------------

def validate_storage_metric(
    point: StorageMetricPoint,
) -> None:
    """Perform normalized storage metric validation."""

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
            "validate_storage_metric"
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
                "value must not be negative"
            )

    except ValueError as exc:
        raise CloudNormalizationError(
            "invalid storage metric "
            f"{point.name.value}: {exc}",
            context=context,
            cause=exc,
        ) from exc


# ---------------------------------------------------------------------------
# Chart series
# ---------------------------------------------------------------------------

def storage_chart_series(
    batch: StorageMetricBatch,
    *,
    resource_id: str,
    names: Iterable[
        StorageMetricName
    ],
) -> dict[
    str,
    list[
        dict[str, Any]
    ],
]:
    """
    Convert normalized storage metrics into API-friendly time series.

    Rendering remains a frontend responsibility.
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
                "dimensions": dict(
                    point.dimensions
                ),
            }
        )

    for values in (
        series.values()
    ):
        values.sort(
            key=lambda item: (
                item["timestamp"]
            )
        )

    return dict(
        series
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "STORAGE_METRIC_SPECS",
    "STORAGE_RESOURCE_KINDS",
    "StorageMetricBatch",
    "StorageMetricBuilder",
    "StorageMetricCategory",
    "StorageMetricIndex",
    "StorageMetricName",
    "StorageMetricPoint",
    "StorageMetricSpec",
    "StorageMetricUnit",
    "derive_capacity_utilization",
    "derive_counter_rate",
    "derive_throughput",
    "storage_chart_series",
    "total_iops",
    "total_throughput",
    "validate_storage_metric",
]
