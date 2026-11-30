"""
Compute metrics for the OSHA cloud collector.

This module defines provider-neutral compute telemetry for virtual machines,
cloud instances, and bare-metal resources.

It standardizes:

- CPU utilization
- CPU load
- CPU saturation
- CPU throttling
- CPU steal time
- memory usage
- memory utilization
- swap usage
- memory pressure
- disk usage
- disk throughput
- disk IOPS
- disk latency
- filesystem utilization
- network traffic
- network errors
- packet drops
- retransmissions
- connection metrics
- GPU utilization
- GPU memory
- GPU temperature
- instance availability
- uptime

Provider-specific collectors should translate native provider metrics into
these canonical metric names and CloudMetric records.

The models in this module are intended for:

    provider adapters
        -> normalized compute metrics
        -> telemetry pipeline
        -> storage / time-series backend
        -> anomaly detection / forecasting
        -> correlation
        -> API
        -> OSHA console charts

Provider SDK objects must not escape into this module.
"""

from __future__ import annotations

import math
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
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
    """Return current timezone-aware UTC time."""

    return datetime.now(timezone.utc)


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


def _validate_number(
    name: str,
    value: int | float,
) -> float:
    """Validate a finite numeric metric value."""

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
    value: float,
) -> float:
    """Validate normalized percentage between 0 and 100."""

    value = _validate_number(
        name,
        value,
    )

    if not (
        0.0
        <= value
        <= 100.0
    ):
        raise ValueError(
            f"{name} must be between "
            "0 and 100"
        )

    return value


# ---------------------------------------------------------------------------
# Metric category
# ---------------------------------------------------------------------------

class ComputeMetricCategory(StrEnum):
    """High-level compute metric category."""

    CPU = "cpu"

    MEMORY = "memory"

    SWAP = "swap"

    DISK = "disk"

    FILESYSTEM = "filesystem"

    NETWORK = "network"

    GPU = "gpu"

    SYSTEM = "system"

    AVAILABILITY = "availability"


# ---------------------------------------------------------------------------
# Canonical metric names
# ---------------------------------------------------------------------------

class ComputeMetricName(StrEnum):
    """
    Canonical compute metric names.

    Units remain separate from names.
    """

    # CPU
    CPU_UTILIZATION = (
        "compute.cpu.utilization"
    )

    CPU_LOAD_1M = (
        "compute.cpu.load_1m"
    )

    CPU_LOAD_5M = (
        "compute.cpu.load_5m"
    )

    CPU_LOAD_15M = (
        "compute.cpu.load_15m"
    )

    CPU_SATURATION = (
        "compute.cpu.saturation"
    )

    CPU_THROTTLED_TIME = (
        "compute.cpu.throttled_time"
    )

    CPU_STEAL_TIME = (
        "compute.cpu.steal_time"
    )

    CPU_USER_TIME = (
        "compute.cpu.user_time"
    )

    CPU_SYSTEM_TIME = (
        "compute.cpu.system_time"
    )

    CPU_IDLE_TIME = (
        "compute.cpu.idle_time"
    )

    CPU_IOWAIT_TIME = (
        "compute.cpu.iowait_time"
    )

    # Memory
    MEMORY_TOTAL = (
        "compute.memory.total"
    )

    MEMORY_USED = (
        "compute.memory.used"
    )

    MEMORY_AVAILABLE = (
        "compute.memory.available"
    )

    MEMORY_UTILIZATION = (
        "compute.memory.utilization"
    )

    MEMORY_CACHED = (
        "compute.memory.cached"
    )

    MEMORY_PRESSURE = (
        "compute.memory.pressure"
    )

    # Swap
    SWAP_TOTAL = (
        "compute.swap.total"
    )

    SWAP_USED = (
        "compute.swap.used"
    )

    SWAP_UTILIZATION = (
        "compute.swap.utilization"
    )

    SWAP_IN = (
        "compute.swap.in"
    )

    SWAP_OUT = (
        "compute.swap.out"
    )

    # Disk
    DISK_READ_BYTES = (
        "compute.disk.read_bytes"
    )

    DISK_WRITE_BYTES = (
        "compute.disk.write_bytes"
    )

    DISK_READ_OPERATIONS = (
        "compute.disk.read_operations"
    )

    DISK_WRITE_OPERATIONS = (
        "compute.disk.write_operations"
    )

    DISK_READ_LATENCY = (
        "compute.disk.read_latency"
    )

    DISK_WRITE_LATENCY = (
        "compute.disk.write_latency"
    )

    DISK_QUEUE_DEPTH = (
        "compute.disk.queue_depth"
    )

    DISK_UTILIZATION = (
        "compute.disk.utilization"
    )

    # Filesystem
    FILESYSTEM_TOTAL = (
        "compute.filesystem.total"
    )

    FILESYSTEM_USED = (
        "compute.filesystem.used"
    )

    FILESYSTEM_AVAILABLE = (
        "compute.filesystem.available"
    )

    FILESYSTEM_UTILIZATION = (
        "compute.filesystem.utilization"
    )

    FILESYSTEM_INODES_TOTAL = (
        "compute.filesystem.inodes_total"
    )

    FILESYSTEM_INODES_USED = (
        "compute.filesystem.inodes_used"
    )

    # Network
    NETWORK_RECEIVE_BYTES = (
        "compute.network.receive_bytes"
    )

    NETWORK_TRANSMIT_BYTES = (
        "compute.network.transmit_bytes"
    )

    NETWORK_RECEIVE_PACKETS = (
        "compute.network.receive_packets"
    )

    NETWORK_TRANSMIT_PACKETS = (
        "compute.network.transmit_packets"
    )

    NETWORK_RECEIVE_ERRORS = (
        "compute.network.receive_errors"
    )

    NETWORK_TRANSMIT_ERRORS = (
        "compute.network.transmit_errors"
    )

    NETWORK_RECEIVE_DROPPED = (
        "compute.network.receive_dropped"
    )

    NETWORK_TRANSMIT_DROPPED = (
        "compute.network.transmit_dropped"
    )

    NETWORK_RETRANSMISSIONS = (
        "compute.network.retransmissions"
    )

    NETWORK_CONNECTIONS = (
        "compute.network.connections"
    )

    NETWORK_FAILED_CONNECTIONS = (
        "compute.network.failed_connections"
    )

    # GPU
    GPU_UTILIZATION = (
        "compute.gpu.utilization"
    )

    GPU_MEMORY_TOTAL = (
        "compute.gpu.memory.total"
    )

    GPU_MEMORY_USED = (
        "compute.gpu.memory.used"
    )

    GPU_MEMORY_UTILIZATION = (
        "compute.gpu.memory.utilization"
    )

    GPU_TEMPERATURE = (
        "compute.gpu.temperature"
    )

    GPU_POWER_USAGE = (
        "compute.gpu.power_usage"
    )

    # System
    UPTIME = (
        "compute.system.uptime"
    )

    PROCESS_COUNT = (
        "compute.system.process_count"
    )

    THREAD_COUNT = (
        "compute.system.thread_count"
    )

    # Availability
    AVAILABILITY = (
        "compute.availability"
    )


# ---------------------------------------------------------------------------
# Metric units
# ---------------------------------------------------------------------------

class MetricUnit(StrEnum):
    """Common units used by compute telemetry."""

    PERCENT = "%"

    RATIO = "1"

    BYTE = "By"

    BYTE_PER_SECOND = "By/s"

    SECOND = "s"

    MILLISECOND = "ms"

    MICROSECOND = "us"

    COUNT = "{count}"

    OPERATION = "{operation}"

    OPERATION_PER_SECOND = "{operation}/s"

    PACKET = "{packet}"

    PACKET_PER_SECOND = "{packet}/s"

    CONNECTION = "{connection}"

    CELSIUS = "Cel"

    WATT = "W"

    HERTZ = "Hz"


# ---------------------------------------------------------------------------
# Canonical metric specification
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeMetricSpec:
    """Definition of one canonical compute metric."""

    name: ComputeMetricName

    category: ComputeMetricCategory

    unit: MetricUnit

    metric_type: MetricType

    description: str

    percentage: bool = False

    non_negative: bool = True

    monotonic: bool = False

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "description",
            _require_text(
                "description",
                self.description,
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
# Metric registry
# ---------------------------------------------------------------------------

COMPUTE_METRIC_SPECS: Mapping[
    ComputeMetricName,
    ComputeMetricSpec,
] = MappingProxyType(
    {
        # CPU
        ComputeMetricName.CPU_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_UTILIZATION,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="CPU utilization.",
                percentage=True,
            ),

        ComputeMetricName.CPU_LOAD_1M:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_LOAD_1M,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.RATIO,
                metric_type=MetricType.GAUGE,
                description="One-minute CPU load.",
            ),

        ComputeMetricName.CPU_LOAD_5M:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_LOAD_5M,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.RATIO,
                metric_type=MetricType.GAUGE,
                description="Five-minute CPU load.",
            ),

        ComputeMetricName.CPU_LOAD_15M:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_LOAD_15M,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.RATIO,
                metric_type=MetricType.GAUGE,
                description="Fifteen-minute CPU load.",
            ),

        ComputeMetricName.CPU_SATURATION:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_SATURATION,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="CPU saturation.",
                percentage=True,
            ),

        ComputeMetricName.CPU_THROTTLED_TIME:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_THROTTLED_TIME,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.COUNTER,
                description="CPU throttled time.",
                monotonic=True,
            ),

        ComputeMetricName.CPU_STEAL_TIME:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_STEAL_TIME,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.COUNTER,
                description="CPU steal time.",
                monotonic=True,
            ),

        ComputeMetricName.CPU_USER_TIME:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_USER_TIME,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.COUNTER,
                description="CPU user execution time.",
                monotonic=True,
            ),

        ComputeMetricName.CPU_SYSTEM_TIME:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_SYSTEM_TIME,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.COUNTER,
                description="CPU system execution time.",
                monotonic=True,
            ),

        ComputeMetricName.CPU_IDLE_TIME:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_IDLE_TIME,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.COUNTER,
                description="CPU idle time.",
                monotonic=True,
            ),

        ComputeMetricName.CPU_IOWAIT_TIME:
            ComputeMetricSpec(
                name=ComputeMetricName.CPU_IOWAIT_TIME,
                category=ComputeMetricCategory.CPU,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.COUNTER,
                description="CPU I/O wait time.",
                monotonic=True,
            ),

        # Memory
        ComputeMetricName.MEMORY_TOTAL:
            ComputeMetricSpec(
                name=ComputeMetricName.MEMORY_TOTAL,
                category=ComputeMetricCategory.MEMORY,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Total memory.",
            ),

        ComputeMetricName.MEMORY_USED:
            ComputeMetricSpec(
                name=ComputeMetricName.MEMORY_USED,
                category=ComputeMetricCategory.MEMORY,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Used memory.",
            ),

        ComputeMetricName.MEMORY_AVAILABLE:
            ComputeMetricSpec(
                name=ComputeMetricName.MEMORY_AVAILABLE,
                category=ComputeMetricCategory.MEMORY,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Available memory.",
            ),

        ComputeMetricName.MEMORY_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.MEMORY_UTILIZATION,
                category=ComputeMetricCategory.MEMORY,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="Memory utilization.",
                percentage=True,
            ),

        ComputeMetricName.MEMORY_CACHED:
            ComputeMetricSpec(
                name=ComputeMetricName.MEMORY_CACHED,
                category=ComputeMetricCategory.MEMORY,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Cached memory.",
            ),

        ComputeMetricName.MEMORY_PRESSURE:
            ComputeMetricSpec(
                name=ComputeMetricName.MEMORY_PRESSURE,
                category=ComputeMetricCategory.MEMORY,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="Memory pressure.",
                percentage=True,
            ),

        # Swap
        ComputeMetricName.SWAP_TOTAL:
            ComputeMetricSpec(
                name=ComputeMetricName.SWAP_TOTAL,
                category=ComputeMetricCategory.SWAP,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Total swap capacity.",
            ),

        ComputeMetricName.SWAP_USED:
            ComputeMetricSpec(
                name=ComputeMetricName.SWAP_USED,
                category=ComputeMetricCategory.SWAP,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Used swap capacity.",
            ),

        ComputeMetricName.SWAP_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.SWAP_UTILIZATION,
                category=ComputeMetricCategory.SWAP,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="Swap utilization.",
                percentage=True,
            ),

        ComputeMetricName.SWAP_IN:
            ComputeMetricSpec(
                name=ComputeMetricName.SWAP_IN,
                category=ComputeMetricCategory.SWAP,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.COUNTER,
                description="Bytes swapped into memory.",
                monotonic=True,
            ),

        ComputeMetricName.SWAP_OUT:
            ComputeMetricSpec(
                name=ComputeMetricName.SWAP_OUT,
                category=ComputeMetricCategory.SWAP,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.COUNTER,
                description="Bytes swapped out of memory.",
                monotonic=True,
            ),

        # Disk
        ComputeMetricName.DISK_READ_BYTES:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_READ_BYTES,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.COUNTER,
                description="Bytes read from disk.",
                monotonic=True,
            ),

        ComputeMetricName.DISK_WRITE_BYTES:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_WRITE_BYTES,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.COUNTER,
                description="Bytes written to disk.",
                monotonic=True,
            ),

        ComputeMetricName.DISK_READ_OPERATIONS:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_READ_OPERATIONS,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.OPERATION,
                metric_type=MetricType.COUNTER,
                description="Disk read operations.",
                monotonic=True,
            ),

        ComputeMetricName.DISK_WRITE_OPERATIONS:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_WRITE_OPERATIONS,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.OPERATION,
                metric_type=MetricType.COUNTER,
                description="Disk write operations.",
                monotonic=True,
            ),

        ComputeMetricName.DISK_READ_LATENCY:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_READ_LATENCY,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.MILLISECOND,
                metric_type=MetricType.GAUGE,
                description="Disk read latency.",
            ),

        ComputeMetricName.DISK_WRITE_LATENCY:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_WRITE_LATENCY,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.MILLISECOND,
                metric_type=MetricType.GAUGE,
                description="Disk write latency.",
            ),

        ComputeMetricName.DISK_QUEUE_DEPTH:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_QUEUE_DEPTH,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.GAUGE,
                description="Disk queue depth.",
            ),

        ComputeMetricName.DISK_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.DISK_UTILIZATION,
                category=ComputeMetricCategory.DISK,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="Disk utilization.",
                percentage=True,
            ),

        # Filesystem
        ComputeMetricName.FILESYSTEM_TOTAL:
            ComputeMetricSpec(
                name=ComputeMetricName.FILESYSTEM_TOTAL,
                category=ComputeMetricCategory.FILESYSTEM,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Filesystem total capacity.",
            ),

        ComputeMetricName.FILESYSTEM_USED:
            ComputeMetricSpec(
                name=ComputeMetricName.FILESYSTEM_USED,
                category=ComputeMetricCategory.FILESYSTEM,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Filesystem used capacity.",
            ),

        ComputeMetricName.FILESYSTEM_AVAILABLE:
            ComputeMetricSpec(
                name=ComputeMetricName.FILESYSTEM_AVAILABLE,
                category=ComputeMetricCategory.FILESYSTEM,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Filesystem available capacity.",
            ),

        ComputeMetricName.FILESYSTEM_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.FILESYSTEM_UTILIZATION,
                category=ComputeMetricCategory.FILESYSTEM,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="Filesystem utilization.",
                percentage=True,
            ),

        ComputeMetricName.FILESYSTEM_INODES_TOTAL:
            ComputeMetricSpec(
                name=ComputeMetricName.FILESYSTEM_INODES_TOTAL,
                category=ComputeMetricCategory.FILESYSTEM,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.GAUGE,
                description="Filesystem inode capacity.",
            ),

        ComputeMetricName.FILESYSTEM_INODES_USED:
            ComputeMetricSpec(
                name=ComputeMetricName.FILESYSTEM_INODES_USED,
                category=ComputeMetricCategory.FILESYSTEM,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.GAUGE,
                description="Filesystem used inodes.",
            ),

        # Network
        ComputeMetricName.NETWORK_RECEIVE_BYTES:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_RECEIVE_BYTES,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.COUNTER,
                description="Network bytes received.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_TRANSMIT_BYTES:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_TRANSMIT_BYTES,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.COUNTER,
                description="Network bytes transmitted.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_RECEIVE_PACKETS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_RECEIVE_PACKETS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.PACKET,
                metric_type=MetricType.COUNTER,
                description="Network packets received.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_TRANSMIT_PACKETS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_TRANSMIT_PACKETS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.PACKET,
                metric_type=MetricType.COUNTER,
                description="Network packets transmitted.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_RECEIVE_ERRORS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_RECEIVE_ERRORS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.COUNTER,
                description="Network receive errors.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_TRANSMIT_ERRORS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_TRANSMIT_ERRORS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.COUNTER,
                description="Network transmit errors.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_RECEIVE_DROPPED:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_RECEIVE_DROPPED,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.PACKET,
                metric_type=MetricType.COUNTER,
                description="Dropped receive packets.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_TRANSMIT_DROPPED:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_TRANSMIT_DROPPED,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.PACKET,
                metric_type=MetricType.COUNTER,
                description="Dropped transmit packets.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_RETRANSMISSIONS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_RETRANSMISSIONS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.COUNTER,
                description="Network retransmissions.",
                monotonic=True,
            ),

        ComputeMetricName.NETWORK_CONNECTIONS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_CONNECTIONS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.CONNECTION,
                metric_type=MetricType.GAUGE,
                description="Current network connections.",
            ),

        ComputeMetricName.NETWORK_FAILED_CONNECTIONS:
            ComputeMetricSpec(
                name=ComputeMetricName.NETWORK_FAILED_CONNECTIONS,
                category=ComputeMetricCategory.NETWORK,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.COUNTER,
                description="Failed network connections.",
                monotonic=True,
            ),

        # GPU
        ComputeMetricName.GPU_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.GPU_UTILIZATION,
                category=ComputeMetricCategory.GPU,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="GPU utilization.",
                percentage=True,
            ),

        ComputeMetricName.GPU_MEMORY_TOTAL:
            ComputeMetricSpec(
                name=ComputeMetricName.GPU_MEMORY_TOTAL,
                category=ComputeMetricCategory.GPU,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Total GPU memory.",
            ),

        ComputeMetricName.GPU_MEMORY_USED:
            ComputeMetricSpec(
                name=ComputeMetricName.GPU_MEMORY_USED,
                category=ComputeMetricCategory.GPU,
                unit=MetricUnit.BYTE,
                metric_type=MetricType.GAUGE,
                description="Used GPU memory.",
            ),

        ComputeMetricName.GPU_MEMORY_UTILIZATION:
            ComputeMetricSpec(
                name=ComputeMetricName.GPU_MEMORY_UTILIZATION,
                category=ComputeMetricCategory.GPU,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="GPU memory utilization.",
                percentage=True,
            ),

        ComputeMetricName.GPU_TEMPERATURE:
            ComputeMetricSpec(
                name=ComputeMetricName.GPU_TEMPERATURE,
                category=ComputeMetricCategory.GPU,
                unit=MetricUnit.CELSIUS,
                metric_type=MetricType.GAUGE,
                description="GPU temperature.",
                non_negative=False,
            ),

        ComputeMetricName.GPU_POWER_USAGE:
            ComputeMetricSpec(
                name=ComputeMetricName.GPU_POWER_USAGE,
                category=ComputeMetricCategory.GPU,
                unit=MetricUnit.WATT,
                metric_type=MetricType.GAUGE,
                description="GPU power usage.",
            ),

        # System
        ComputeMetricName.UPTIME:
            ComputeMetricSpec(
                name=ComputeMetricName.UPTIME,
                category=ComputeMetricCategory.SYSTEM,
                unit=MetricUnit.SECOND,
                metric_type=MetricType.GAUGE,
                description="Compute instance uptime.",
            ),

        ComputeMetricName.PROCESS_COUNT:
            ComputeMetricSpec(
                name=ComputeMetricName.PROCESS_COUNT,
                category=ComputeMetricCategory.SYSTEM,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.GAUGE,
                description="Running process count.",
            ),

        ComputeMetricName.THREAD_COUNT:
            ComputeMetricSpec(
                name=ComputeMetricName.THREAD_COUNT,
                category=ComputeMetricCategory.SYSTEM,
                unit=MetricUnit.COUNT,
                metric_type=MetricType.GAUGE,
                description="Thread count.",
            ),

        # Availability
        ComputeMetricName.AVAILABILITY:
            ComputeMetricSpec(
                name=ComputeMetricName.AVAILABILITY,
                category=ComputeMetricCategory.AVAILABILITY,
                unit=MetricUnit.PERCENT,
                metric_type=MetricType.GAUGE,
                description="Observed compute availability.",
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
class ComputeMetricPoint:
    """
    Detailed normalized compute metric observation.

    dimensions may identify sub-resources such as:

        cpu
        disk
        filesystem
        network.interface
        gpu
    """

    resource: ResourceRef

    name: ComputeMetricName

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
        if self.resource.kind not in {
            ResourceKind.COMPUTE_INSTANCE,
            ResourceKind.BARE_METAL,
        }:
            raise ValueError(
                "compute metric resource must be "
                "compute.instance or "
                "compute.bare_metal"
            )

        spec = COMPUTE_METRIC_SPECS[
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
                "metric value must not be negative"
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
    ) -> ComputeMetricSpec:
        """Return canonical metric specification."""

        return COMPUTE_METRIC_SPECS[
            self.name
        ]

    @property
    def category(
        self,
    ) -> ComputeMetricCategory:
        """Return metric category."""

        return self.spec.category

    @property
    def unit(
        self,
    ) -> MetricUnit:
        """Return metric unit."""

        return self.spec.unit

    def to_cloud_metric(
        self,
    ) -> CloudMetric:
        """
        Convert into the common CloudMetric model used by the telemetry
        pipeline.
        """

        merged_attributes: dict[
            str,
            Any,
        ] = dict(
            self.attributes
        )

        for key, value in (
            self.dimensions.items()
        ):
            merged_attributes[
                key
            ] = value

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
            attributes=(
                merged_attributes
            ),
        )


# ---------------------------------------------------------------------------
# Metric batch
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ComputeMetricBatch:
    """
    Immutable collection of compute metric observations.
    """

    points: tuple[
        ComputeMetricPoint,
        ...
    ]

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

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def for_resource(
        self,
        resource_id: str,
    ) -> tuple[
        ComputeMetricPoint,
        ...
    ]:
        """Return points for one compute resource."""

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
        name: ComputeMetricName,
    ) -> tuple[
        ComputeMetricPoint,
        ...
    ]:
        """Return points for one metric."""

        return tuple(
            point
            for point
            in self.points
            if point.name == name
        )

    def by_category(
        self,
        category: ComputeMetricCategory,
    ) -> tuple[
        ComputeMetricPoint,
        ...
    ]:
        """Return metrics belonging to a category."""

        return tuple(
            point
            for point
            in self.points
            if point.category
            == category
        )

    # ------------------------------------------------------------------
    # Generic metrics
    # ------------------------------------------------------------------

    def as_cloud_metrics(
        self,
    ) -> tuple[
        CloudMetric,
        ...
    ]:
        """Convert all points into generic CloudMetric records."""

        return tuple(
            point.to_cloud_metric()
            for point
            in self.points
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return chart/API-friendly metric batch summary."""

        by_category = Counter(
            point.category.value
            for point
            in self.points
        )

        by_metric = Counter(
            point.name.value
            for point
            in self.points
        )

        resources = {
            point.resource.resource_id
            for point
            in self.points
        }

        return {
            "point_count": (
                len(self.points)
            ),
            "resource_count": (
                len(resources)
            ),
            "by_category": dict(
                sorted(
                    by_category.items()
                )
            ),
            "by_metric": dict(
                sorted(
                    by_metric.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class ComputeMetricBuilder:
    """Incremental builder for compute telemetry."""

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
            ComputeMetricPoint
        ] = []

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        point: ComputeMetricPoint,
    ) -> ComputeMetricBuilder:
        """Add one compute metric point."""

        self._points.append(
            point
        )

        return self

    def metric(
        self,
        *,
        resource: ResourceRef,
        name: ComputeMetricName,
        value: int | float,
        timestamp: datetime | None = None,
        start_time: datetime | None = None,
        dimensions: Mapping[str, str] | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> ComputeMetricBuilder:
        """Construct and add one compute metric point."""

        return self.add(
            ComputeMetricPoint(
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
            ComputeMetricPoint
        ],
    ) -> ComputeMetricBuilder:
        """Add multiple points."""

        self._points.extend(
            points
        )

        return self

    def build(
        self,
    ) -> ComputeMetricBatch:
        """Build immutable metric batch."""

        return ComputeMetricBatch(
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
# Derived metrics
# ---------------------------------------------------------------------------

def derive_memory_utilization(
    *,
    used_bytes: int | float,
    total_bytes: int | float,
) -> float:
    """Calculate memory utilization percentage."""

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
            "used_bytes must not be negative"
        )

    if total <= 0:
        raise ValueError(
            "total_bytes must be greater than zero"
        )

    if used > total:
        raise ValueError(
            "used_bytes must not exceed "
            "total_bytes"
        )

    return (
        used
        / total
        * 100.0
    )


def derive_filesystem_utilization(
    *,
    used_bytes: int | float,
    total_bytes: int | float,
) -> float:
    """Calculate filesystem utilization percentage."""

    return derive_memory_utilization(
        used_bytes=used_bytes,
        total_bytes=total_bytes,
    )


def derive_gpu_memory_utilization(
    *,
    used_bytes: int | float,
    total_bytes: int | float,
) -> float:
    """Calculate GPU memory utilization percentage."""

    return derive_memory_utilization(
        used_bytes=used_bytes,
        total_bytes=total_bytes,
    )


# ---------------------------------------------------------------------------
# Metric validation
# ---------------------------------------------------------------------------

def validate_compute_metric(
    point: ComputeMetricPoint,
) -> None:
    """
    Perform cross-field validation for normalized compute metrics.
    """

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
            "validate_compute_metric"
        ),
    )

    spec = point.spec

    try:
        numeric = _validate_number(
            "value",
            point.value,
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
                "metric value must not be negative"
            )

    except ValueError as exc:
        raise CloudNormalizationError(
            f"invalid compute metric "
            f"{point.name.value}: {exc}",
            context=context,
            cause=exc,
        ) from exc


# ---------------------------------------------------------------------------
# Metric index
# ---------------------------------------------------------------------------

class ComputeMetricIndex:
    """
    Fast in-memory index for a ComputeMetricBatch.

    Useful for chart preparation, health evaluation, correlation, and
    anomaly detection.
    """

    __slots__ = (
        "_batch",
        "_by_resource",
        "_by_name",
        "_by_category",
    )

    def __init__(
        self,
        batch: ComputeMetricBatch,
    ) -> None:
        self._batch = batch

        self._by_resource: dict[
            str,
            list[ComputeMetricPoint],
        ] = defaultdict(
            list
        )

        self._by_name: dict[
            ComputeMetricName,
            list[ComputeMetricPoint],
        ] = defaultdict(
            list
        )

        self._by_category: dict[
            ComputeMetricCategory,
            list[ComputeMetricPoint],
        ] = defaultdict(
            list
        )

        for point in batch.points:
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
    ) -> ComputeMetricBatch:
        """Return source metric batch."""

        return self._batch

    def resource(
        self,
        resource_id: str,
    ) -> tuple[
        ComputeMetricPoint,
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
        name: ComputeMetricName,
    ) -> tuple[
        ComputeMetricPoint,
        ...
    ]:
        """Return points for one metric name."""

        return tuple(
            self._by_name.get(
                name,
                (),
            )
        )

    def category(
        self,
        category: ComputeMetricCategory,
    ) -> tuple[
        ComputeMetricPoint,
        ...
    ]:
        """Return points for one metric category."""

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
        name: ComputeMetricName,
    ) -> ComputeMetricPoint | None:
        """Return latest point for a resource and metric."""

        points = [
            point
            for point
            in self._by_resource.get(
                resource_id,
                (),
            )
            if point.name == name
        ]

        if not points:
            return None

        return max(
            points,
            key=lambda point: (
                point.timestamp
            ),
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "COMPUTE_METRIC_SPECS",
    "ComputeMetricBatch",
    "ComputeMetricBuilder",
    "ComputeMetricCategory",
    "ComputeMetricIndex",
    "ComputeMetricName",
    "ComputeMetricPoint",
    "ComputeMetricSpec",
    "MetricUnit",
    "derive_filesystem_utilization",
    "derive_gpu_memory_utilization",
    "derive_memory_utilization",
    "validate_compute_metric",
]
