"""
Linux host dynamic metrics collector.

Coverage:

- aggregate CPU utilization
- per-CPU utilization
- user, system, idle, iowait, steal, irq, and softirq time
- load averages
- runnable and total tasks
- memory utilization
- available/free/cache/buffer memory
- swap utilization
- context-switch rate
- interrupt rate
- process-fork rate
- blocked process count
- running process count
- block-device read/write throughput
- block-device IOPS
- block-device utilization
- network receive/transmit throughput
- network packet rates
- network error/drop rates
- filesystem capacity/utilization
- inode utilization
- uptime
- sample interval

Dynamic rate metrics require two snapshots. By default they are collected
one second apart. The interval is configurable and can be set to zero for a
single-snapshot collection where only gauges and cumulative values are
needed.

Primary sources:

- /proc/stat
- /proc/loadavg
- /proc/meminfo
- /proc/uptime
- /proc/diskstats
- /proc/net/dev
- /proc/self/mountinfo
- /sys/class/block
- os.statvfs

Security boundary:

This collector uses aggregate kernel counters only. It does not inspect
application payloads, process memory, environment values, files, credentials,
or packet contents.
"""

from __future__ import annotations

import os
import time
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxMetric,
    LinuxMetricType,
    utc_now,
)
from .storage import (
    collect_mounts,
    filesystem_is_pseudo,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)


# ---------------------------------------------------------------------------
# Paths and constants
# ---------------------------------------------------------------------------

PROC_STAT = Path("/proc/stat")
PROC_LOADAVG = Path("/proc/loadavg")
PROC_MEMINFO = Path("/proc/meminfo")
PROC_UPTIME = Path("/proc/uptime")
PROC_DISKSTATS = Path("/proc/diskstats")
PROC_NET_DEV = Path("/proc/net/dev")
SYS_CLASS_BLOCK = Path("/sys/class/block")

MAX_FILE_BYTES = 64 * 1024 * 1024
DEFAULT_SAMPLE_INTERVAL_SECONDS = 1.0
MAX_SAMPLE_INTERVAL_SECONDS = 60.0

_CLOCK_TICKS = float(
    os.sysconf("SC_CLK_TCK")
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCPUTime:
    """One aggregate or per-CPU scheduler snapshot."""

    name: str

    user: int
    nice: int
    system: int
    idle: int

    iowait: int = 0
    irq: int = 0
    softirq: int = 0
    steal: int = 0
    guest: int = 0
    guest_nice: int = 0

    @property
    def idle_all(
        self,
    ) -> int:
        """Return idle plus I/O-wait scheduler ticks."""

        return (
            self.idle
            + self.iowait
        )

    @property
    def non_idle(
        self,
    ) -> int:
        """Return non-idle scheduler ticks."""

        return (
            self.user
            + self.nice
            + self.system
            + self.irq
            + self.softirq
            + self.steal
        )

    @property
    def total(
        self,
    ) -> int:
        """Return total scheduler ticks."""

        return (
            self.idle_all
            + self.non_idle
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxStatSnapshot:
    """Relevant /proc/stat snapshot."""

    cpus: Mapping[
        str,
        LinuxCPUTime
    ]

    context_switches: int | None = None
    interrupts: int | None = None
    processes_created: int | None = None

    processes_running: int | None = None
    processes_blocked: int | None = None

    boot_time_epoch: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "cpus",
            MappingProxyType(
                dict(
                    self.cpus
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxLoadAverage:
    """Linux load-average snapshot."""

    load_1: float
    load_5: float
    load_15: float

    runnable_tasks: int | None = None
    total_tasks: int | None = None
    most_recent_pid: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxMemorySnapshot:
    """Linux memory counters in bytes."""

    total_bytes: int

    free_bytes: int | None = None
    available_bytes: int | None = None

    buffers_bytes: int | None = None
    cached_bytes: int | None = None
    swap_cached_bytes: int | None = None

    active_bytes: int | None = None
    inactive_bytes: int | None = None

    anonymous_bytes: int | None = None
    file_bytes: int | None = None
    slab_bytes: int | None = None
    reclaimable_slab_bytes: int | None = None
    unreclaimable_slab_bytes: int | None = None

    page_tables_bytes: int | None = None
    kernel_stack_bytes: int | None = None
    mapped_bytes: int | None = None
    dirty_bytes: int | None = None
    writeback_bytes: int | None = None

    swap_total_bytes: int | None = None
    swap_free_bytes: int | None = None

    committed_bytes: int | None = None
    commit_limit_bytes: int | None = None

    huge_pages_total: int | None = None
    huge_pages_free: int | None = None
    huge_page_size_bytes: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxDiskSnapshot:
    """Kernel block-device I/O counters."""

    name: str
    major: int
    minor: int

    reads_completed: int
    sectors_read: int
    read_time_ms: int

    writes_completed: int
    sectors_written: int
    write_time_ms: int

    io_in_progress: int
    io_time_ms: int
    weighted_io_time_ms: int

    discards_completed: int | None = None
    sectors_discarded: int | None = None

    flushes_completed: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNetworkSnapshot:
    """One interface counter snapshot."""

    interface: str

    receive_bytes: int
    receive_packets: int
    receive_errors: int
    receive_dropped: int

    transmit_bytes: int
    transmit_packets: int
    transmit_errors: int
    transmit_dropped: int

    collisions: int | None = None
    multicast: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxHostMetricSnapshot:
    """One complete dynamic host snapshot."""

    timestamp: Any

    stat: LinuxStatSnapshot
    load: LinuxLoadAverage | None
    memory: LinuxMemorySnapshot | None

    disks: Mapping[
        str,
        LinuxDiskSnapshot
    ]

    network: Mapping[
        str,
        LinuxNetworkSnapshot
    ]

    uptime_seconds: float | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "disks",
            MappingProxyType(
                dict(
                    self.disks
                )
            ),
        )

        object.__setattr__(
            self,
            "network",
            MappingProxyType(
                dict(
                    self.network
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxMetricsCollection:
    """Detailed metrics-domain result."""

    identity: LinuxSystemIdentity

    first_snapshot: (
        LinuxHostMetricSnapshot
        | None
    ) = None

    second_snapshot: (
        LinuxHostMetricSnapshot
        | None
    ) = None

    sample_interval_seconds: float | None = None

    metrics: tuple[
        LinuxMetric,
        ...
    ] = ()

    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metrics",
            tuple(
                self.metrics
            ),
        )

        object.__setattr__(
            self,
            "issues",
            tuple(
                self.issues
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
# File helpers
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
) -> str | None:
    """Read one bounded procfs text file."""

    try:
        with path.open(
            "rb"
        ) as stream:
            content = stream.read(
                MAX_FILE_BYTES
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None

    return content.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _safe_int(
    value: Any,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            10,
        )

    except ValueError:
        return None


def _safe_float(
    value: Any,
) -> float | None:
    """Parse an optional float."""

    if value is None:
        return None

    try:
        return float(
            str(value).strip()
        )

    except ValueError:
        return None


def _delta(
    before: int | float | None,
    after: int | float | None,
) -> float | None:
    """Return a non-negative counter delta."""

    if (
        before is None
        or after is None
    ):
        return None

    difference = (
        float(after)
        - float(before)
    )

    if difference < 0:
        # Counter reset, device recreation, reboot, wraparound, etc.
        return None

    return difference


def _rate(
    before: int | float | None,
    after: int | float | None,
    interval: float,
) -> float | None:
    """Return counter delta per second."""

    if interval <= 0:
        return None

    difference = _delta(
        before,
        after,
    )

    if difference is None:
        return None

    return (
        difference
        / interval
    )


# ---------------------------------------------------------------------------
# /proc/stat
# ---------------------------------------------------------------------------

def _cpu_time_from_fields(
    name: str,
    fields: list[str],
) -> LinuxCPUTime | None:
    """Parse one CPU line."""

    values = [
        _safe_int(value)
        for value
        in fields
    ]

    if (
        len(values) < 4
        or any(
            value is None
            for value
            in values[:4]
        )
    ):
        return None

    values.extend(
        [0]
        * (
            10
            - len(values)
        )
    )

    return LinuxCPUTime(
        name=name,
        user=int(values[0] or 0),
        nice=int(values[1] or 0),
        system=int(values[2] or 0),
        idle=int(values[3] or 0),
        iowait=int(values[4] or 0),
        irq=int(values[5] or 0),
        softirq=int(
            values[6] or 0
        ),
        steal=int(values[7] or 0),
        guest=int(values[8] or 0),
        guest_nice=int(
            values[9] or 0
        ),
    )


def parse_proc_stat(
    text: str,
) -> LinuxStatSnapshot:
    """Parse /proc/stat."""

    cpus: dict[
        str,
        LinuxCPUTime
    ] = {}

    context_switches: int | None = None
    interrupts: int | None = None
    processes_created: int | None = None
    processes_running: int | None = None
    processes_blocked: int | None = None
    boot_time_epoch: int | None = None

    for line in text.splitlines():
        fields = line.split()

        if not fields:
            continue

        name = fields[0]

        if (
            name == "cpu"
            or (
                name.startswith(
                    "cpu"
                )
                and name[3:].isdigit()
            )
        ):
            cpu = (
                _cpu_time_from_fields(
                    name,
                    fields[1:],
                )
            )

            if cpu is not None:
                cpus[name] = cpu

        elif name == "ctxt":
            context_switches = (
                _safe_int(
                    fields[1]
                )
                if len(fields) > 1
                else None
            )

        elif name == "intr":
            interrupts = (
                _safe_int(
                    fields[1]
                )
                if len(fields) > 1
                else None
            )

        elif name == "processes":
            processes_created = (
                _safe_int(
                    fields[1]
                )
                if len(fields) > 1
                else None
            )

        elif name == "procs_running":
            processes_running = (
                _safe_int(
                    fields[1]
                )
                if len(fields) > 1
                else None
            )

        elif name == "procs_blocked":
            processes_blocked = (
                _safe_int(
                    fields[1]
                )
                if len(fields) > 1
                else None
            )

        elif name == "btime":
            boot_time_epoch = (
                _safe_int(
                    fields[1]
                )
                if len(fields) > 1
                else None
            )

    return LinuxStatSnapshot(
        cpus=cpus,
        context_switches=(
            context_switches
        ),
        interrupts=interrupts,
        processes_created=(
            processes_created
        ),
        processes_running=(
            processes_running
        ),
        processes_blocked=(
            processes_blocked
        ),
        boot_time_epoch=(
            boot_time_epoch
        ),
    )


def collect_stat_snapshot(
) -> LinuxStatSnapshot:
    """Collect /proc/stat."""

    text = _read_text(
        PROC_STAT
    )

    return parse_proc_stat(
        text or ""
    )


# ---------------------------------------------------------------------------
# CPU utilization
# ---------------------------------------------------------------------------

def cpu_utilization(
    before: LinuxCPUTime,
    after: LinuxCPUTime,
) -> Mapping[str, float]:
    """
    Calculate CPU utilization percentages between snapshots.

    Linux CPU counters are cumulative jiffies. Percentages are computed from
    deltas and therefore do not require the actual sampling interval.
    """

    total_delta = _delta(
        before.total,
        after.total,
    )

    if (
        total_delta is None
        or total_delta <= 0
    ):
        return MappingProxyType({})

    fields = {
        "user": (
            before.user,
            after.user,
        ),
        "nice": (
            before.nice,
            after.nice,
        ),
        "system": (
            before.system,
            after.system,
        ),
        "idle": (
            before.idle,
            after.idle,
        ),
        "iowait": (
            before.iowait,
            after.iowait,
        ),
        "irq": (
            before.irq,
            after.irq,
        ),
        "softirq": (
            before.softirq,
            after.softirq,
        ),
        "steal": (
            before.steal,
            after.steal,
        ),
    }

    result: dict[
        str,
        float
    ] = {}

    for name, (
        first,
        second,
    ) in fields.items():
        value = _delta(
            first,
            second,
        )

        if value is not None:
            result[name] = (
                value
                / total_delta
                * 100.0
            )

    idle_delta = _delta(
        before.idle_all,
        after.idle_all,
    )

    if idle_delta is not None:
        result[
            "utilization"
        ] = max(
            0.0,
            min(
                100.0,
                (
                    1.0
                    - idle_delta
                    / total_delta
                )
                * 100.0,
            ),
        )

    return MappingProxyType(
        result
    )


# ---------------------------------------------------------------------------
# Load average
# ---------------------------------------------------------------------------

def parse_loadavg(
    text: str,
) -> LinuxLoadAverage | None:
    """Parse /proc/loadavg."""

    fields = text.split()

    if len(fields) < 3:
        return None

    load_1 = _safe_float(
        fields[0]
    )
    load_5 = _safe_float(
        fields[1]
    )
    load_15 = _safe_float(
        fields[2]
    )

    if (
        load_1 is None
        or load_5 is None
        or load_15 is None
    ):
        return None

    runnable: int | None = None
    total_tasks: int | None = None

    if (
        len(fields) >= 4
        and "/"
        in fields[3]
    ):
        runnable_text, total_text = (
            fields[3].split(
                "/",
                1,
            )
        )

        runnable = _safe_int(
            runnable_text
        )

        total_tasks = _safe_int(
            total_text
        )

    return LinuxLoadAverage(
        load_1=load_1,
        load_5=load_5,
        load_15=load_15,
        runnable_tasks=runnable,
        total_tasks=total_tasks,
        most_recent_pid=(
            _safe_int(
                fields[4]
            )
            if len(fields) >= 5
            else None
        ),
    )


def collect_load_average(
) -> LinuxLoadAverage | None:
    """Collect Linux load averages."""

    text = _read_text(
        PROC_LOADAVG
    )

    return (
        parse_loadavg(text)
        if text is not None
        else None
    )


# ---------------------------------------------------------------------------
# Memory
# ---------------------------------------------------------------------------

_MEMINFO_COUNT_FIELDS = frozenset(
    {
        "HugePages_Total",
        "HugePages_Free",
        "HugePages_Rsvd",
        "HugePages_Surp",
    }
)


def parse_meminfo(
    text: str,
) -> LinuxMemorySnapshot | None:
    """Parse /proc/meminfo into bytes."""

    values: dict[
        str,
        int
    ] = {}

    for line in text.splitlines():
        if ":" not in line:
            continue

        key, raw_value = line.split(
            ":",
            1,
        )

        fields = (
            raw_value.strip().split()
        )

        if not fields:
            continue

        value = _safe_int(
            fields[0]
        )

        if value is None:
            continue

        if (
            key
            not in _MEMINFO_COUNT_FIELDS
            and len(fields) >= 2
            and fields[1].lower()
            == "kb"
        ):
            value *= 1024

        values[key] = value

    total = values.get(
        "MemTotal"
    )

    if total is None:
        return None

    return LinuxMemorySnapshot(
        total_bytes=total,
        free_bytes=values.get(
            "MemFree"
        ),
        available_bytes=values.get(
            "MemAvailable"
        ),
        buffers_bytes=values.get(
            "Buffers"
        ),
        cached_bytes=values.get(
            "Cached"
        ),
        swap_cached_bytes=values.get(
            "SwapCached"
        ),
        active_bytes=values.get(
            "Active"
        ),
        inactive_bytes=values.get(
            "Inactive"
        ),
        anonymous_bytes=values.get(
            "AnonPages"
        ),
        file_bytes=values.get(
            "Mapped"
        ),
        slab_bytes=values.get(
            "Slab"
        ),
        reclaimable_slab_bytes=(
            values.get(
                "SReclaimable"
            )
        ),
        unreclaimable_slab_bytes=(
            values.get(
                "SUnreclaim"
            )
        ),
        page_tables_bytes=values.get(
            "PageTables"
        ),
        kernel_stack_bytes=values.get(
            "KernelStack"
        ),
        mapped_bytes=values.get(
            "Mapped"
        ),
        dirty_bytes=values.get(
            "Dirty"
        ),
        writeback_bytes=values.get(
            "Writeback"
        ),
        swap_total_bytes=values.get(
            "SwapTotal"
        ),
        swap_free_bytes=values.get(
            "SwapFree"
        ),
        committed_bytes=values.get(
            "Committed_AS"
        ),
        commit_limit_bytes=values.get(
            "CommitLimit"
        ),
        huge_pages_total=values.get(
            "HugePages_Total"
        ),
        huge_pages_free=values.get(
            "HugePages_Free"
        ),
        huge_page_size_bytes=values.get(
            "Hugepagesize"
        ),
    )


def collect_memory_snapshot(
) -> LinuxMemorySnapshot | None:
    """Collect memory counters."""

    text = _read_text(
        PROC_MEMINFO
    )

    return (
        parse_meminfo(text)
        if text is not None
        else None
    )


# ---------------------------------------------------------------------------
# Disk I/O
# ---------------------------------------------------------------------------

def parse_diskstats(
    text: str,
) -> Mapping[
    str,
    LinuxDiskSnapshot
]:
    """Parse /proc/diskstats."""

    output: dict[
        str,
        LinuxDiskSnapshot
    ] = {}

    for line in text.splitlines():
        fields = line.split()

        if len(fields) < 14:
            continue

        major = _safe_int(
            fields[0]
        )

        minor = _safe_int(
            fields[1]
        )

        if (
            major is None
            or minor is None
        ):
            continue

        name = fields[2]

        counters = [
            _safe_int(value)
            for value
            in fields[3:]
        ]

        def selected(
            index: int,
            default: int | None = None,
        ) -> int | None:
            if index >= len(
                counters
            ):
                return default

            value = counters[
                index
            ]

            return (
                value
                if value is not None
                else default
            )

        required = (
            selected(0),
            selected(2),
            selected(3),
            selected(4),
            selected(6),
            selected(7),
            selected(8),
            selected(9),
            selected(10),
        )

        if any(
            value is None
            for value
            in required
        ):
            continue

        output[name] = (
            LinuxDiskSnapshot(
                name=name,
                major=major,
                minor=minor,
                reads_completed=int(
                    selected(0) or 0
                ),
                sectors_read=int(
                    selected(2) or 0
                ),
                read_time_ms=int(
                    selected(3) or 0
                ),
                writes_completed=int(
                    selected(4) or 0
                ),
                sectors_written=int(
                    selected(6) or 0
                ),
                write_time_ms=int(
                    selected(7) or 0
                ),
                io_in_progress=int(
                    selected(8) or 0
                ),
                io_time_ms=int(
                    selected(9) or 0
                ),
                weighted_io_time_ms=int(
                    selected(10) or 0
                ),
                discards_completed=(
                    selected(11)
                ),
                sectors_discarded=(
                    selected(13)
                ),
                flushes_completed=(
                    selected(15)
                ),
            )
        )

    return MappingProxyType(
        output
    )


def collect_disk_snapshot(
) -> Mapping[
    str,
    LinuxDiskSnapshot
]:
    """Collect disk I/O counters."""

    text = _read_text(
        PROC_DISKSTATS
    )

    return (
        parse_diskstats(text)
        if text is not None
        else MappingProxyType({})
    )


def logical_sector_size(
    device_name: str,
) -> int:
    """Read logical block size for throughput conversion."""

    path = (
        SYS_CLASS_BLOCK
        / device_name
        / "queue"
        / "logical_block_size"
    )

    value = _safe_int(
        _read_text(path)
    )

    return (
        value
        if value is not None
        and value > 0
        else 512
    )


# ---------------------------------------------------------------------------
# Network counters
# ---------------------------------------------------------------------------

def parse_net_dev(
    text: str,
) -> Mapping[
    str,
    LinuxNetworkSnapshot
]:
    """Parse /proc/net/dev."""

    output: dict[
        str,
        LinuxNetworkSnapshot
    ] = {}

    for line in text.splitlines():
        if ":" not in line:
            continue

        interface_text, values_text = (
            line.split(
                ":",
                1,
            )
        )

        interface = (
            interface_text.strip()
        )

        values = [
            _safe_int(value)
            for value
            in values_text.split()
        ]

        if (
            not interface
            or len(values) < 16
            or any(
                value is None
                for value
                in values[:16]
            )
        ):
            continue

        output[interface] = (
            LinuxNetworkSnapshot(
                interface=interface,
                receive_bytes=int(
                    values[0] or 0
                ),
                receive_packets=int(
                    values[1] or 0
                ),
                receive_errors=int(
                    values[2] or 0
                ),
                receive_dropped=int(
                    values[3] or 0
                ),
                transmit_bytes=int(
                    values[8] or 0
                ),
                transmit_packets=int(
                    values[9] or 0
                ),
                transmit_errors=int(
                    values[10] or 0
                ),
                transmit_dropped=int(
                    values[11] or 0
                ),
                collisions=int(
                    values[13] or 0
                ),
                multicast=int(
                    values[7] or 0
                ),
            )
        )

    return MappingProxyType(
        output
    )


def collect_network_snapshot(
) -> Mapping[
    str,
    LinuxNetworkSnapshot
]:
    """Collect interface counters."""

    text = _read_text(
        PROC_NET_DEV
    )

    return (
        parse_net_dev(text)
        if text is not None
        else MappingProxyType({})
    )


# ---------------------------------------------------------------------------
# Uptime
# ---------------------------------------------------------------------------

def collect_uptime(
) -> float | None:
    """Read /proc/uptime."""

    text = _read_text(
        PROC_UPTIME
    )

    if not text:
        return None

    fields = text.split()

    return (
        _safe_float(
            fields[0]
        )
        if fields
        else None
    )


# ---------------------------------------------------------------------------
# Snapshot
# ---------------------------------------------------------------------------

def collect_host_metric_snapshot(
) -> LinuxHostMetricSnapshot:
    """Collect one host metrics snapshot."""

    timestamp = utc_now()

    return LinuxHostMetricSnapshot(
        timestamp=timestamp,
        stat=collect_stat_snapshot(),
        load=collect_load_average(),
        memory=(
            collect_memory_snapshot()
        ),
        disks=collect_disk_snapshot(),
        network=(
            collect_network_snapshot()
        ),
        uptime_seconds=(
            collect_uptime()
        ),
    )


# ---------------------------------------------------------------------------
# Metric builders
# ---------------------------------------------------------------------------

def _metric(
    host_id: str,
    name: str,
    value: int | float | None,
    unit: str,
    *,
    timestamp: Any,
    metric_type: LinuxMetricType = (
        LinuxMetricType.GAUGE
    ),
    dimensions: Mapping[
        str,
        str
    ] | None = None,
) -> LinuxMetric | None:
    """Build a metric when value exists."""

    if value is None:
        return None

    return LinuxMetric(
        resource_id=host_id,
        name=name,
        value=float(value),
        unit=unit,
        metric_type=metric_type,
        timestamp=timestamp,
        dimensions=(
            dimensions
            or {}
        ),
    )


def _memory_metrics(
    host_id: str,
    memory: LinuxMemorySnapshot,
    *,
    timestamp: Any,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build memory gauges."""

    output: list[
        LinuxMetric
    ] = []

    used: int | None = None

    if memory.available_bytes is not None:
        used = max(
            0,
            memory.total_bytes
            - memory.available_bytes,
        )

    elif memory.free_bytes is not None:
        used = max(
            0,
            memory.total_bytes
            - memory.free_bytes
            - (
                memory.buffers_bytes
                or 0
            )
            - (
                memory.cached_bytes
                or 0
            ),
        )

    values = (
        (
            "system.memory.total",
            memory.total_bytes,
            "By",
        ),
        (
            "system.memory.used",
            used,
            "By",
        ),
        (
            "system.memory.free",
            memory.free_bytes,
            "By",
        ),
        (
            "system.memory.available",
            memory.available_bytes,
            "By",
        ),
        (
            "system.memory.cached",
            memory.cached_bytes,
            "By",
        ),
        (
            "system.memory.buffers",
            memory.buffers_bytes,
            "By",
        ),
        (
            "system.memory.active",
            memory.active_bytes,
            "By",
        ),
        (
            "system.memory.inactive",
            memory.inactive_bytes,
            "By",
        ),
        (
            "system.memory.anonymous",
            memory.anonymous_bytes,
            "By",
        ),
        (
            "system.memory.slab",
            memory.slab_bytes,
            "By",
        ),
        (
            "system.memory.dirty",
            memory.dirty_bytes,
            "By",
        ),
        (
            "system.memory.writeback",
            memory.writeback_bytes,
            "By",
        ),
        (
            "system.memory.page_tables",
            memory.page_tables_bytes,
            "By",
        ),
        (
            "system.memory.kernel_stack",
            memory.kernel_stack_bytes,
            "By",
        ),
        (
            "system.memory.commit_limit",
            memory.commit_limit_bytes,
            "By",
        ),
        (
            "system.memory.committed",
            memory.committed_bytes,
            "By",
        ),
        (
            "system.swap.total",
            memory.swap_total_bytes,
            "By",
        ),
        (
            "system.swap.free",
            memory.swap_free_bytes,
            "By",
        ),
    )

    for name, value, unit in values:
        metric = _metric(
            host_id,
            name,
            value,
            unit,
            timestamp=timestamp,
        )

        if metric is not None:
            output.append(metric)

    if (
        used is not None
        and memory.total_bytes > 0
    ):
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=(
                    "system.memory.utilization"
                ),
                value=(
                    used
                    / memory.total_bytes
                    * 100.0
                ),
                unit="%",
                timestamp=timestamp,
            )
        )

    if (
        memory.swap_total_bytes
        is not None
        and memory.swap_total_bytes > 0
        and memory.swap_free_bytes
        is not None
    ):
        swap_used = max(
            0,
            memory.swap_total_bytes
            - memory.swap_free_bytes,
        )

        output.extend(
            (
                LinuxMetric(
                    resource_id=host_id,
                    name="system.swap.used",
                    value=float(
                        swap_used
                    ),
                    unit="By",
                    timestamp=timestamp,
                ),
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.swap.utilization"
                    ),
                    value=(
                        swap_used
                        / memory.swap_total_bytes
                        * 100.0
                    ),
                    unit="%",
                    timestamp=timestamp,
                ),
            )
        )

    return tuple(output)


def _load_metrics(
    host_id: str,
    load: LinuxLoadAverage,
    *,
    timestamp: Any,
    cpu_count: int,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build load-average metrics."""

    output = [
        LinuxMetric(
            resource_id=host_id,
            name="system.load.1",
            value=load.load_1,
            unit="{process}",
            timestamp=timestamp,
        ),
        LinuxMetric(
            resource_id=host_id,
            name="system.load.5",
            value=load.load_5,
            unit="{process}",
            timestamp=timestamp,
        ),
        LinuxMetric(
            resource_id=host_id,
            name="system.load.15",
            value=load.load_15,
            unit="{process}",
            timestamp=timestamp,
        ),
    ]

    if cpu_count > 0:
        output.extend(
            (
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.load.1.normalized"
                    ),
                    value=(
                        load.load_1
                        / cpu_count
                    ),
                    unit="1",
                    timestamp=timestamp,
                ),
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.load.5.normalized"
                    ),
                    value=(
                        load.load_5
                        / cpu_count
                    ),
                    unit="1",
                    timestamp=timestamp,
                ),
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.load.15.normalized"
                    ),
                    value=(
                        load.load_15
                        / cpu_count
                    ),
                    unit="1",
                    timestamp=timestamp,
                ),
            )
        )

    if (
        load.runnable_tasks
        is not None
    ):
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=(
                    "system.processes.runnable"
                ),
                value=float(
                    load.runnable_tasks
                ),
                unit="{process}",
                timestamp=timestamp,
            )
        )

    if load.total_tasks is not None:
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=(
                    "system.processes.total_tasks"
                ),
                value=float(
                    load.total_tasks
                ),
                unit="{process}",
                timestamp=timestamp,
            )
        )

    return tuple(output)


def _cpu_metrics(
    host_id: str,
    first: LinuxStatSnapshot,
    second: LinuxStatSnapshot,
    *,
    timestamp: Any,
    interval: float,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build aggregate and per-CPU utilization metrics."""

    output: list[
        LinuxMetric
    ] = []

    for cpu_name, after in (
        second.cpus.items()
    ):
        before = first.cpus.get(
            cpu_name
        )

        if before is None:
            continue

        utilization = cpu_utilization(
            before,
            after,
        )

        dimensions = (
            {}
            if cpu_name == "cpu"
            else {
                "cpu.logical_number": (
                    cpu_name[3:]
                ),
            }
        )

        for state, value in (
            utilization.items()
        ):
            metric_name = (
                "system.cpu.utilization"
                if state
                == "utilization"
                else (
                    "system.cpu.time."
                    + state
                    + ".utilization"
                )
            )

            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=metric_name,
                    value=value,
                    unit="%",
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

    counter_rates = (
        (
            "system.context_switches.rate",
            first.context_switches,
            second.context_switches,
            "{context_switch}/s",
        ),
        (
            "system.interrupts.rate",
            first.interrupts,
            second.interrupts,
            "{interrupt}/s",
        ),
        (
            "system.processes.created.rate",
            first.processes_created,
            second.processes_created,
            "{process}/s",
        ),
    )

    for (
        name,
        before,
        after,
        unit,
    ) in counter_rates:
        value = _rate(
            before,
            after,
            interval,
        )

        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=name,
                value=value,
                unit=unit,
                timestamp=timestamp,
            )
        )

    for (
        name,
        value,
    ) in (
        (
            "system.processes.running",
            second.processes_running,
        ),
        (
            "system.processes.blocked",
            second.processes_blocked,
        ),
    ):
        if value is not None:
            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=name,
                    value=float(value),
                    unit="{process}",
                    timestamp=timestamp,
                )
            )

    return tuple(output)


def _disk_metrics(
    host_id: str,
    first: Mapping[
        str,
        LinuxDiskSnapshot
    ],
    second: Mapping[
        str,
        LinuxDiskSnapshot
    ],
    *,
    interval: float,
    timestamp: Any,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build per-device disk rates."""

    output: list[
        LinuxMetric
    ] = []

    for name, after in (
        second.items()
    ):
        before = first.get(name)

        if before is None:
            continue

        sector_size = (
            logical_sector_size(
                name
            )
        )

        dimensions = {
            "device.name": name,
            "device.major": str(
                after.major
            ),
            "device.minor": str(
                after.minor
            ),
        }

        read_sectors = _rate(
            before.sectors_read,
            after.sectors_read,
            interval,
        )

        write_sectors = _rate(
            before.sectors_written,
            after.sectors_written,
            interval,
        )

        values = (
            (
                "system.disk.io.read.rate",
                (
                    read_sectors
                    * sector_size
                    if read_sectors
                    is not None
                    else None
                ),
                "By/s",
            ),
            (
                "system.disk.io.write.rate",
                (
                    write_sectors
                    * sector_size
                    if write_sectors
                    is not None
                    else None
                ),
                "By/s",
            ),
            (
                "system.disk.operations.read.rate",
                _rate(
                    before.reads_completed,
                    after.reads_completed,
                    interval,
                ),
                "{operation}/s",
            ),
            (
                "system.disk.operations.write.rate",
                _rate(
                    before.writes_completed,
                    after.writes_completed,
                    interval,
                ),
                "{operation}/s",
            ),
        )

        for metric_name, value, unit in values:
            if value is None:
                continue

            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=metric_name,
                    value=value,
                    unit=unit,
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

        io_time_delta = _delta(
            before.io_time_ms,
            after.io_time_ms,
        )

        if (
            io_time_delta is not None
            and interval > 0
        ):
            # io_time_ms can advance at most roughly interval*1000 for a
            # device. Cap defensively for odd virtual-device counters.
            utilization = max(
                0.0,
                min(
                    100.0,
                    io_time_delta
                    / (
                        interval
                        * 1000.0
                    )
                    * 100.0,
                ),
            )

            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.disk.utilization"
                    ),
                    value=utilization,
                    unit="%",
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=(
                    "system.disk.io.active"
                ),
                value=float(
                    after.io_in_progress
                ),
                unit="{operation}",
                timestamp=timestamp,
                dimensions=dimensions,
            )
        )

    return tuple(output)


def _network_metrics(
    host_id: str,
    first: Mapping[
        str,
        LinuxNetworkSnapshot
    ],
    second: Mapping[
        str,
        LinuxNetworkSnapshot
    ],
    *,
    interval: float,
    timestamp: Any,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build per-interface network rates."""

    output: list[
        LinuxMetric
    ] = []

    for interface, after in (
        second.items()
    ):
        before = first.get(
            interface
        )

        if before is None:
            continue

        dimensions = {
            "network.interface.name": (
                interface
            ),
        }

        fields = (
            (
                "system.network.io.receive.rate",
                before.receive_bytes,
                after.receive_bytes,
                "By/s",
            ),
            (
                "system.network.io.transmit.rate",
                before.transmit_bytes,
                after.transmit_bytes,
                "By/s",
            ),
            (
                "system.network.packets.receive.rate",
                before.receive_packets,
                after.receive_packets,
                "{packet}/s",
            ),
            (
                "system.network.packets.transmit.rate",
                before.transmit_packets,
                after.transmit_packets,
                "{packet}/s",
            ),
            (
                "system.network.errors.receive.rate",
                before.receive_errors,
                after.receive_errors,
                "{error}/s",
            ),
            (
                "system.network.errors.transmit.rate",
                before.transmit_errors,
                after.transmit_errors,
                "{error}/s",
            ),
            (
                "system.network.dropped.receive.rate",
                before.receive_dropped,
                after.receive_dropped,
                "{packet}/s",
            ),
            (
                "system.network.dropped.transmit.rate",
                before.transmit_dropped,
                after.transmit_dropped,
                "{packet}/s",
            ),
        )

        for (
            metric_name,
            before_value,
            after_value,
            unit,
        ) in fields:
            value = _rate(
                before_value,
                after_value,
                interval,
            )

            if value is None:
                continue

            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=metric_name,
                    value=value,
                    unit=unit,
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

    return tuple(output)


def _filesystem_metrics(
    host_id: str,
    *,
    timestamp: Any,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Collect filesystem gauges at the end of the sampling interval."""

    mounts = collect_mounts(
        observed_at=timestamp
    )

    output: list[
        LinuxMetric
    ] = []

    seen: set[
        tuple[
            str,
            str,
        ]
    ] = set()

    for mount in mounts:
        identity = (
            mount.mount_point,
            mount.filesystem_type,
        )

        if identity in seen:
            continue

        seen.add(identity)

        # Keep pseudo filesystems available to storage inventory, but exclude
        # them from normal capacity telemetry.
        if filesystem_is_pseudo(
            mount.filesystem_type
        ):
            continue

        dimensions = {
            "filesystem.mountpoint": (
                mount.mount_point
            ),
            "filesystem.type": (
                mount.filesystem_type
            ),
        }

        values = (
            (
                "system.filesystem.capacity",
                mount.total_bytes,
                "By",
            ),
            (
                "system.filesystem.used",
                mount.used_bytes,
                "By",
            ),
            (
                "system.filesystem.available",
                mount.available_bytes,
                "By",
            ),
            (
                "system.filesystem.inodes",
                mount.total_inodes,
                "{inode}",
            ),
            (
                "system.filesystem.inodes.used",
                mount.used_inodes,
                "{inode}",
            ),
        )

        for name, value, unit in values:
            if value is None:
                continue

            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=name,
                    value=float(value),
                    unit=unit,
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

        if (
            mount.total_bytes
            is not None
            and mount.total_bytes > 0
            and mount.used_bytes
            is not None
        ):
            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.filesystem.utilization"
                    ),
                    value=(
                        mount.used_bytes
                        / mount.total_bytes
                        * 100.0
                    ),
                    unit="%",
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

        if (
            mount.total_inodes
            is not None
            and mount.total_inodes > 0
            and mount.used_inodes
            is not None
        ):
            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name=(
                        "system.filesystem.inodes.utilization"
                    ),
                    value=(
                        mount.used_inodes
                        / mount.total_inodes
                        * 100.0
                    ),
                    unit="%",
                    timestamp=timestamp,
                    dimensions=dimensions,
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_metrics_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    sample_interval_seconds: float = (
        DEFAULT_SAMPLE_INTERVAL_SECONDS
    ),
) -> LinuxMetricsCollection:
    """Collect dynamic Linux host metrics."""

    if sample_interval_seconds < 0:
        raise ValueError(
            "sample_interval_seconds must not be negative"
        )

    if (
        sample_interval_seconds
        > MAX_SAMPLE_INTERVAL_SECONDS
    ):
        raise ValueError(
            "sample_interval_seconds exceeds maximum"
        )

    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    first = (
        collect_host_metric_snapshot()
    )

    if sample_interval_seconds > 0:
        monotonic_start = (
            time.monotonic()
        )

        time.sleep(
            sample_interval_seconds
        )

        second = (
            collect_host_metric_snapshot()
        )

        actual_interval = (
            time.monotonic()
            - monotonic_start
        )

    else:
        second = first
        actual_interval = 0.0

    timestamp = second.timestamp

    metrics: list[
        LinuxMetric
    ] = []

    aggregate_cpu = (
        second.stat.cpus.get(
            "cpu"
        )
    )

    cpu_count = sum(
        1
        for name
        in second.stat.cpus
        if (
            name.startswith("cpu")
            and name != "cpu"
            and name[3:].isdigit()
        )
    )

    if sample_interval_seconds > 0:
        metrics.extend(
            _cpu_metrics(
                identity.host_id,
                first.stat,
                second.stat,
                timestamp=timestamp,
                interval=actual_interval,
            )
        )

        metrics.extend(
            _disk_metrics(
                identity.host_id,
                first.disks,
                second.disks,
                interval=actual_interval,
                timestamp=timestamp,
            )
        )

        metrics.extend(
            _network_metrics(
                identity.host_id,
                first.network,
                second.network,
                interval=actual_interval,
                timestamp=timestamp,
            )
        )

    if second.load is not None:
        metrics.extend(
            _load_metrics(
                identity.host_id,
                second.load,
                timestamp=timestamp,
                cpu_count=cpu_count,
            )
        )

    if second.memory is not None:
        metrics.extend(
            _memory_metrics(
                identity.host_id,
                second.memory,
                timestamp=timestamp,
            )
        )

    if (
        second.uptime_seconds
        is not None
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.uptime",
                value=(
                    second.uptime_seconds
                ),
                unit="s",
                timestamp=timestamp,
            )
        )

    metrics.extend(
        _filesystem_metrics(
            identity.host_id,
            timestamp=timestamp,
        )
    )

    if aggregate_cpu is None:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.METRIC,
                code=(
                    "cpu_metrics_unavailable"
                ),
                message=(
                    "Aggregate CPU scheduler "
                    "counters were unavailable."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=timestamp,
            )
        )

    if second.memory is None:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.METRIC,
                code=(
                    "memory_metrics_unavailable"
                ),
                message=(
                    "Memory metrics were unavailable."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=timestamp,
            )
        )

    if not second.network:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.METRIC,
                code=(
                    "network_metrics_unavailable"
                ),
                message=(
                    "Network interface counters "
                    "were unavailable."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=timestamp,
            )
        )

    metrics.append(
        LinuxMetric(
            resource_id=identity.host_id,
            name=(
                "system.metrics.sample_interval"
            ),
            value=actual_interval,
            unit="s",
            timestamp=timestamp,
        )
    )

    return LinuxMetricsCollection(
        identity=identity,
        first_snapshot=first,
        second_snapshot=second,
        sample_interval_seconds=(
            actual_interval
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "metric_count": len(
                metrics
            ),
            "sample_interval_seconds": (
                actual_interval
            ),
            "logical_cpu_count": (
                cpu_count
            ),
            "disk_count": len(
                second.disks
            ),
            "network_interface_count": (
                len(
                    second.network
                )
            ),
            "rate_metrics_collected": (
                sample_interval_seconds > 0
            ),
            "clock_ticks_per_second": (
                _CLOCK_TICKS
            ),
        },
    )


def collect_metrics_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    sample_interval_seconds: float = (
        DEFAULT_SAMPLE_INTERVAL_SECONDS
    ),
) -> LinuxCollectionResult:
    """Collect metrics through the shared domain contract."""

    collected = collect_metrics_domain(
        identity=identity,
        sample_interval_seconds=(
            sample_interval_seconds
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.METRIC,
        metrics=collected.metrics,
        issues=collected.issues,
        attributes={
            "host_id": (
                collected.identity.host_id
            ),
            **dict(
                collected.attributes
            ),
        },
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_SAMPLE_INTERVAL_SECONDS",
    "LinuxCPUTime",
    "LinuxDiskSnapshot",
    "LinuxHostMetricSnapshot",
    "LinuxLoadAverage",
    "LinuxMemorySnapshot",
    "LinuxMetricsCollection",
    "LinuxNetworkSnapshot",
    "LinuxStatSnapshot",
    "collect_disk_snapshot",
    "collect_host_metric_snapshot",
    "collect_load_average",
    "collect_memory_snapshot",
    "collect_metrics_domain",
    "collect_metrics_result",
    "collect_network_snapshot",
    "collect_stat_snapshot",
    "collect_uptime",
    "cpu_utilization",
    "logical_sector_size",
    "parse_diskstats",
    "parse_loadavg",
    "parse_meminfo",
    "parse_net_dev",
    "parse_proc_stat",
]
