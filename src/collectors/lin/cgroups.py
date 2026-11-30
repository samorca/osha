"""
Linux control-group inventory and telemetry collector.

Coverage:

- cgroup v2 unified hierarchy
- cgroup v1 controller hierarchies
- hybrid v1/v2 configurations
- mounted controllers and hierarchy roots
- enabled and delegated controllers
- process and thread membership
- CPU usage, throttling, quota, weight, and shares
- cpuset CPU and NUMA-memory assignments
- memory usage, limits, events, swap, and NUMA statistics
- PID usage and limits
- block-I/O usage, limits, and weights
- cgroup pressure-stall files
- cgroup freeze and populated state
- OOM and OOM-kill events
- cgroup parent/child topology
- cgroup-to-process relationships
- per-cgroup metrics and host summary metrics

Primary sources:

- /proc/self/mountinfo
- /proc/cgroups
- /proc/<pid>/cgroup
- /sys/fs/cgroup and mounted v1 controller hierarchies

Security boundary:

This collector reads kernel-generated cgroup metadata only. It does not
modify limits, migrate processes, freeze workloads, kill workloads, or write
to cgroup control files.
"""

from __future__ import annotations

import hashlib
import os
import re
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .processes import (
    process_resource_id,
)
from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxMetric,
    LinuxMetricType,
    LinuxRelationship,
    LinuxRelationshipType,
    LinuxResource,
    LinuxResourceKind,
    LinuxState,
    utc_now,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)


# ---------------------------------------------------------------------------
# Paths and limits
# ---------------------------------------------------------------------------

PROC = Path("/proc")
PROC_SELF_MOUNTINFO = Path("/proc/self/mountinfo")
PROC_CGROUPS = Path("/proc/cgroups")
DEFAULT_CGROUP_ROOT = Path("/sys/fs/cgroup")

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_CGROUPS = 2_000_000
MAX_PROCESSES_PER_CGROUP = 2_000_000
MAX_CONTROLLERS = 1_000
MAX_IO_DEVICES = 100_000

_OCTAL_ESCAPE = re.compile(
    r"\\([0-7]{3})"
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCgroupMount:
    """One mounted cgroup hierarchy."""

    version: int
    mount_point: str
    root: str
    controllers: tuple[str, ...] = ()
    mount_options: tuple[str, ...] = ()
    super_options: tuple[str, ...] = ()


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCgroupIOStat:
    """Per-device cgroup I/O counters."""

    major: int
    minor: int

    read_bytes: int | None = None
    write_bytes: int | None = None
    discard_bytes: int | None = None

    read_operations: int | None = None
    write_operations: int | None = None
    discard_operations: int | None = None

    extra: Mapping[str, int] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "extra",
            MappingProxyType(
                dict(self.extra)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCgroupPressure:
    """One parsed pressure-stall resource."""

    resource: str

    some_average_10: float | None = None
    some_average_60: float | None = None
    some_average_300: float | None = None
    some_total_microseconds: int | None = None

    full_average_10: float | None = None
    full_average_60: float | None = None
    full_average_300: float | None = None
    full_total_microseconds: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCgroup:
    """One collected cgroup."""

    version: int
    path: str
    hierarchy_mount: str

    name: str
    parent_path: str | None = None

    inode: int | None = None

    controllers: tuple[str, ...] = ()
    subtree_control: tuple[str, ...] = ()
    controller_type: str | None = None

    processes: tuple[int, ...] = ()
    threads: tuple[int, ...] = ()

    populated: bool | None = None
    frozen: bool | None = None

    cpu_usage_microseconds: int | None = None
    cpu_user_microseconds: int | None = None
    cpu_system_microseconds: int | None = None

    cpu_periods: int | None = None
    cpu_throttled_periods: int | None = None
    cpu_throttled_microseconds: int | None = None

    cpu_quota_microseconds: int | None = None
    cpu_period_microseconds: int | None = None
    cpu_weight: int | None = None
    cpu_shares: int | None = None

    cpuset_cpus: str | None = None
    cpuset_cpus_effective: str | None = None
    cpuset_mems: str | None = None
    cpuset_mems_effective: str | None = None

    memory_current_bytes: int | None = None
    memory_peak_bytes: int | None = None
    memory_min_bytes: int | None = None
    memory_low_bytes: int | None = None
    memory_high_bytes: int | None = None
    memory_max_bytes: int | None = None

    memory_swap_current_bytes: int | None = None
    memory_swap_max_bytes: int | None = None

    memory_oom_events: int | None = None
    memory_oom_kill_events: int | None = None

    pids_current: int | None = None
    pids_max: int | None = None
    pids_events_max: int | None = None

    io_weight: int | None = None
    io_statistics: tuple[LinuxCgroupIOStat, ...] = ()

    pressure: tuple[LinuxCgroupPressure, ...] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "controllers",
            "subtree_control",
            "processes",
            "threads",
            "io_statistics",
            "pressure",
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


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCgroupsCollection:
    """Detailed cgroup-domain result."""

    identity: LinuxSystemIdentity

    mounts: tuple[LinuxCgroupMount, ...] = ()
    cgroups: tuple[LinuxCgroup, ...] = ()

    resources: tuple[LinuxResource, ...] = ()
    relationships: tuple[LinuxRelationship, ...] = ()
    metrics: tuple[LinuxMetric, ...] = ()
    issues: tuple[LinuxCollectorIssue, ...] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "mounts",
            "cgroups",
            "resources",
            "relationships",
            "metrics",
            "issues",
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
# Generic helpers
# ---------------------------------------------------------------------------

def _read_bytes(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> bytes | None:
    """Read one bounded cgroup/procfs file."""

    try:
        with path.open("rb") as stream:
            return stream.read(
                maximum_bytes
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None


def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> str | None:
    """Read one bounded text file."""

    content = _read_bytes(
        path,
        maximum_bytes=maximum_bytes,
    )

    if content is None:
        return None

    return content.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(value).strip()

    return text if text else None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse an optional decimal integer."""

    if value is None:
        return None

    text = str(value).strip()

    if text in {
        "",
        "max",
        "infinity",
    }:
        return None

    try:
        return int(
            text,
            10,
        )

    except ValueError:
        return None


def _safe_float(
    value: Any,
) -> float | None:
    """Parse optional float."""

    if value is None:
        return None

    try:
        return float(
            str(value).strip()
        )

    except ValueError:
        return None


def _read_int(
    path: Path,
) -> int | None:
    """Read one integer control file."""

    return _safe_int(
        _read_text(
            path,
            maximum_bytes=4096,
        )
    )


def _read_bool(
    path: Path,
) -> bool | None:
    """Read one 0/1 cgroup boolean."""

    value = _read_int(path)

    if value is None:
        return None

    return value != 0


def _decode_mount_field(
    value: str,
) -> str:
    """Decode mountinfo octal escapes."""

    return _OCTAL_ESCAPE.sub(
        lambda match: chr(
            int(
                match.group(1),
                8,
            )
        ),
        value,
    )


def _digest(
    value: str,
) -> str:
    """Return short deterministic digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


def cgroup_resource_id(
    host_id: str,
    cgroup: LinuxCgroup,
) -> str:
    """Build a stable cgroup resource ID."""

    material = "|".join(
        (
            str(cgroup.version),
            ",".join(
                sorted(
                    cgroup.controllers
                )
            ),
            cgroup.path,
        )
    )

    return (
        f"{host_id}/cgroup/"
        f"{_digest(material)}"
    )


def _normalized_cgroup_path(
    path: str,
) -> str:
    """Normalize a cgroup hierarchy-relative path."""

    selected = (
        "/"
        + path.strip("/")
        if path.strip("/")
        else "/"
    )

    return os.path.normpath(
        selected
    )


def _parent_cgroup_path(
    path: str,
) -> str | None:
    """Return parent cgroup path."""

    normalized = (
        _normalized_cgroup_path(
            path
        )
    )

    if normalized == "/":
        return None

    parent = str(
        Path(normalized).parent
    )

    return (
        parent
        if parent.startswith("/")
        else "/" + parent
    )


# ---------------------------------------------------------------------------
# Mount discovery
# ---------------------------------------------------------------------------

def parse_cgroup_mounts(
    mountinfo: str,
) -> tuple[
    LinuxCgroupMount,
    ...
]:
    """Parse mounted cgroup v1 and v2 hierarchies."""

    output: list[
        LinuxCgroupMount
    ] = []

    for line in mountinfo.splitlines():
        if " - " not in line:
            continue

        left, right = line.split(
            " - ",
            1,
        )

        left_fields = left.split()
        right_fields = right.split()

        if (
            len(left_fields) < 6
            or len(right_fields) < 3
        ):
            continue

        filesystem_type = (
            right_fields[0]
        )

        if filesystem_type not in {
            "cgroup",
            "cgroup2",
        }:
            continue

        root = _decode_mount_field(
            left_fields[3]
        )

        mount_point = (
            _decode_mount_field(
                left_fields[4]
            )
        )

        mount_options = tuple(
            value
            for value
            in left_fields[5].split(",")
            if value
        )

        super_options = tuple(
            value
            for value
            in right_fields[2].split(",")
            if value
        )

        if filesystem_type == "cgroup2":
            controllers: tuple[str, ...] = ()
            version = 2

        else:
            generic_options = {
                "rw",
                "ro",
                "relatime",
                "nosuid",
                "nodev",
                "noexec",
                "seclabel",
                "sync",
                "async",
                "dirsync",
            }

            controllers = tuple(
                sorted(
                    value
                    for value
                    in super_options
                    if value
                    not in generic_options
                    and not value.startswith(
                        "x-"
                    )
                    and value
                    not in {
                        "none",
                        "cgroup",
                    }
                )
            )

            version = 1

        output.append(
            LinuxCgroupMount(
                version=version,
                mount_point=mount_point,
                root=root,
                controllers=controllers,
                mount_options=mount_options,
                super_options=(
                    super_options
                ),
            )
        )

    return tuple(
        sorted(
            output,
            key=lambda item: (
                item.version,
                item.mount_point,
            ),
        )
    )


def collect_cgroup_mounts(
) -> tuple[
    LinuxCgroupMount,
    ...
]:
    """Collect mounted cgroup hierarchies."""

    text = _read_text(
        PROC_SELF_MOUNTINFO
    )

    if text is None:
        if (
            DEFAULT_CGROUP_ROOT
            / "cgroup.controllers"
        ).exists():
            return (
                LinuxCgroupMount(
                    version=2,
                    mount_point=str(
                        DEFAULT_CGROUP_ROOT
                    ),
                    root="/",
                ),
            )

        return ()

    return parse_cgroup_mounts(
        text
    )


def parse_proc_cgroups(
    text: str,
) -> Mapping[
    str,
    Mapping[str, Any],
]:
    """Parse /proc/cgroups controller availability."""

    output: dict[
        str,
        Mapping[str, Any],
    ] = {}

    for line in text.splitlines():
        line = line.strip()

        if (
            not line
            or line.startswith("#")
        ):
            continue

        fields = line.split()

        if len(fields) < 4:
            continue

        hierarchy = _safe_int(
            fields[1]
        )

        groups = _safe_int(
            fields[2]
        )

        enabled = _safe_int(
            fields[3]
        )

        output[fields[0]] = (
            MappingProxyType(
                {
                    "hierarchy": hierarchy,
                    "group_count": groups,
                    "enabled": (
                        enabled == 1
                        if enabled
                        is not None
                        else None
                    ),
                }
            )
        )

    return MappingProxyType(
        output
    )


# ---------------------------------------------------------------------------
# Common parsers
# ---------------------------------------------------------------------------

def parse_key_value_lines(
    text: str,
) -> Mapping[str, int]:
    """Parse `key value` counter files."""

    output: dict[str, int] = {}

    for line in text.splitlines():
        fields = line.split()

        if len(fields) < 2:
            continue

        value = _safe_int(
            fields[1]
        )

        if value is not None:
            output[fields[0]] = value

    return MappingProxyType(output)


def parse_pid_file(
    text: str | None,
) -> tuple[int, ...]:
    """Parse a cgroup process/thread membership file."""

    if not text:
        return ()

    output: set[int] = set()

    for line in text.splitlines():
        pid = _safe_int(line)

        if pid is not None and pid > 0:
            output.add(pid)

        if len(output) >= MAX_PROCESSES_PER_CGROUP:
            break

    return tuple(sorted(output))


def parse_cpu_max(
    text: str | None,
) -> tuple[
    int | None,
    int | None,
]:
    """Parse cgroup v2 cpu.max."""

    if not text:
        return (
            None,
            None,
        )

    fields = text.split()

    quota = (
        None
        if not fields
        or fields[0] == "max"
        else _safe_int(
            fields[0]
        )
    )

    period = (
        _safe_int(
            fields[1]
        )
        if len(fields) > 1
        else None
    )

    return (
        quota,
        period,
    )


def parse_pressure(
    text: str | None,
    *,
    resource: str,
) -> LinuxCgroupPressure | None:
    """Parse one Linux PSI file."""

    if not text:
        return None

    values: dict[
        str,
        Mapping[str, str],
    ] = {}

    for line in text.splitlines():
        fields = line.split()

        if not fields:
            continue

        category = fields[0]

        parsed: dict[str, str] = {}

        for item in fields[1:]:
            if "=" not in item:
                continue

            key, value = item.split(
                "=",
                1,
            )

            parsed[key] = value

        values[category] = (
            MappingProxyType(parsed)
        )

    some = values.get(
        "some",
        {},
    )

    full = values.get(
        "full",
        {},
    )

    return LinuxCgroupPressure(
        resource=resource,
        some_average_10=_safe_float(
            some.get("avg10")
        ),
        some_average_60=_safe_float(
            some.get("avg60")
        ),
        some_average_300=_safe_float(
            some.get("avg300")
        ),
        some_total_microseconds=(
            _safe_int(
                some.get("total")
            )
        ),
        full_average_10=_safe_float(
            full.get("avg10")
        ),
        full_average_60=_safe_float(
            full.get("avg60")
        ),
        full_average_300=_safe_float(
            full.get("avg300")
        ),
        full_total_microseconds=(
            _safe_int(
                full.get("total")
            )
        ),
    )


def parse_io_stat(
    text: str | None,
) -> tuple[
    LinuxCgroupIOStat,
    ...
]:
    """Parse cgroup v2 io.stat."""

    if not text:
        return ()

    output: list[
        LinuxCgroupIOStat
    ] = []

    for line in text.splitlines():
        fields = line.split()

        if (
            not fields
            or ":"
            not in fields[0]
        ):
            continue

        major_text, minor_text = (
            fields[0].split(
                ":",
                1,
            )
        )

        major = _safe_int(major_text)
        minor = _safe_int(minor_text)

        if (
            major is None
            or minor is None
        ):
            continue

        counters: dict[str, int] = {}

        for item in fields[1:]:
            if "=" not in item:
                continue

            key, value = item.split(
                "=",
                1,
            )

            numeric = _safe_int(value)

            if numeric is not None:
                counters[key] = numeric

        known = {
            "rbytes",
            "wbytes",
            "dbytes",
            "rios",
            "wios",
            "dios",
        }

        output.append(
            LinuxCgroupIOStat(
                major=major,
                minor=minor,
                read_bytes=counters.get(
                    "rbytes"
                ),
                write_bytes=counters.get(
                    "wbytes"
                ),
                discard_bytes=counters.get(
                    "dbytes"
                ),
                read_operations=counters.get(
                    "rios"
                ),
                write_operations=counters.get(
                    "wios"
                ),
                discard_operations=(
                    counters.get("dios")
                ),
                extra={
                    key: value
                    for key, value
                    in counters.items()
                    if key not in known
                },
            )
        )

        if len(output) >= MAX_IO_DEVICES:
            break

    return tuple(output)


def parse_cgroup_events(
    text: str | None,
) -> tuple[
    bool | None,
    bool | None,
]:
    """Parse cgroup.events populated/frozen flags."""

    if not text:
        return (
            None,
            None,
        )

    values = parse_key_value_lines(
        text
    )

    populated = values.get(
        "populated"
    )

    frozen = values.get(
        "frozen"
    )

    return (
        (
            populated == 1
            if populated is not None
            else None
        ),
        (
            frozen == 1
            if frozen is not None
            else None
        ),
    )


# ---------------------------------------------------------------------------
# Cgroup v2
# ---------------------------------------------------------------------------

def collect_cgroup_v2(
    directory: Path,
    *,
    mount: LinuxCgroupMount,
    observed_at: Any,
) -> LinuxCgroup:
    """Collect one cgroup v2 directory."""

    relative = directory.relative_to(
        Path(mount.mount_point)
    )

    path = _normalized_cgroup_path(
        str(relative)
    )

    controllers = tuple(
        sorted(
            (
                _read_text(
                    directory
                    / "cgroup.controllers",
                    maximum_bytes=64 * 1024,
                )
                or ""
            ).split()
        )
    )

    subtree_control = tuple(
        sorted(
            value.lstrip(
                "+-"
            )
            for value
            in (
                _read_text(
                    directory
                    / "cgroup.subtree_control",
                    maximum_bytes=64 * 1024,
                )
                or ""
            ).split()
        )
    )

    populated, frozen = (
        parse_cgroup_events(
            _read_text(
                directory
                / "cgroup.events",
                maximum_bytes=64 * 1024,
            )
        )
    )

    cpu_statistics = (
        parse_key_value_lines(
            _read_text(
                directory / "cpu.stat",
                maximum_bytes=1024 * 1024,
            )
            or ""
        )
    )

    memory_events = (
        parse_key_value_lines(
            _read_text(
                directory
                / "memory.events",
                maximum_bytes=1024 * 1024,
            )
            or ""
        )
    )

    pids_events = (
        parse_key_value_lines(
            _read_text(
                directory / "pids.events",
                maximum_bytes=1024 * 1024,
            )
            or ""
        )
    )

    quota, period = parse_cpu_max(
        _read_text(
            directory / "cpu.max",
            maximum_bytes=4096,
        )
    )

    pressure: list[
        LinuxCgroupPressure
    ] = []

    for resource in (
        "cpu",
        "memory",
        "io",
    ):
        parsed = parse_pressure(
            _read_text(
                directory
                / (
                    resource
                    + ".pressure"
                ),
                maximum_bytes=1024 * 1024,
            ),
            resource=resource,
        )

        if parsed is not None:
            pressure.append(parsed)

    try:
        inode = directory.stat().st_ino
    except OSError:
        inode = None

    return LinuxCgroup(
        version=2,
        path=path,
        hierarchy_mount=(
            mount.mount_point
        ),
        name=(
            directory.name
            if path != "/"
            else "/"
        ),
        parent_path=(
            _parent_cgroup_path(path)
        ),
        inode=inode,
        controllers=controllers,
        subtree_control=(
            subtree_control
        ),
        controller_type=_optional_text(
            _read_text(
                directory
                / "cgroup.type",
                maximum_bytes=4096,
            )
        ),
        processes=parse_pid_file(
            _read_text(
                directory
                / "cgroup.procs",
                maximum_bytes=MAX_FILE_BYTES,
            )
        ),
        threads=parse_pid_file(
            _read_text(
                directory
                / "cgroup.threads",
                maximum_bytes=MAX_FILE_BYTES,
            )
        ),
        populated=populated,
        frozen=frozen,
        cpu_usage_microseconds=(
            cpu_statistics.get(
                "usage_usec"
            )
        ),
        cpu_user_microseconds=(
            cpu_statistics.get(
                "user_usec"
            )
        ),
        cpu_system_microseconds=(
            cpu_statistics.get(
                "system_usec"
            )
        ),
        cpu_periods=(
            cpu_statistics.get(
                "nr_periods"
            )
        ),
        cpu_throttled_periods=(
            cpu_statistics.get(
                "nr_throttled"
            )
        ),
        cpu_throttled_microseconds=(
            cpu_statistics.get(
                "throttled_usec"
            )
        ),
        cpu_quota_microseconds=quota,
        cpu_period_microseconds=period,
        cpu_weight=_read_int(
            directory / "cpu.weight"
        ),
        cpuset_cpus=_optional_text(
            _read_text(
                directory / "cpuset.cpus",
                maximum_bytes=64 * 1024,
            )
        ),
        cpuset_cpus_effective=(
            _optional_text(
                _read_text(
                    directory
                    / "cpuset.cpus.effective",
                    maximum_bytes=64 * 1024,
                )
            )
        ),
        cpuset_mems=_optional_text(
            _read_text(
                directory / "cpuset.mems",
                maximum_bytes=64 * 1024,
            )
        ),
        cpuset_mems_effective=(
            _optional_text(
                _read_text(
                    directory
                    / "cpuset.mems.effective",
                    maximum_bytes=64 * 1024,
                )
            )
        ),
        memory_current_bytes=_read_int(
            directory / "memory.current"
        ),
        memory_peak_bytes=_read_int(
            directory / "memory.peak"
        ),
        memory_min_bytes=_read_int(
            directory / "memory.min"
        ),
        memory_low_bytes=_read_int(
            directory / "memory.low"
        ),
        memory_high_bytes=_read_int(
            directory / "memory.high"
        ),
        memory_max_bytes=_read_int(
            directory / "memory.max"
        ),
        memory_swap_current_bytes=(
            _read_int(
                directory
                / "memory.swap.current"
            )
        ),
        memory_swap_max_bytes=(
            _read_int(
                directory
                / "memory.swap.max"
            )
        ),
        memory_oom_events=(
            memory_events.get("oom")
        ),
        memory_oom_kill_events=(
            memory_events.get(
                "oom_kill"
            )
        ),
        pids_current=_read_int(
            directory / "pids.current"
        ),
        pids_max=_read_int(
            directory / "pids.max"
        ),
        pids_events_max=(
            pids_events.get("max")
        ),
        io_weight=_read_int(
            directory / "io.weight"
        ),
        io_statistics=parse_io_stat(
            _read_text(
                directory / "io.stat",
                maximum_bytes=MAX_FILE_BYTES,
            )
        ),
        pressure=tuple(pressure),
        attributes={
            "memory.events": dict(
                memory_events
            ),
            "pids.events": dict(
                pids_events
            ),
        },
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Cgroup v1
# ---------------------------------------------------------------------------

def _parse_v1_cpu_stat(
    text: str | None,
) -> Mapping[str, int]:
    """Parse v1 cpu.stat."""

    return parse_key_value_lines(
        text or ""
    )


def _parse_v1_memory_oom(
    directory: Path,
) -> tuple[
    int | None,
    int | None,
]:
    """Read cgroup v1 fail/OOM counters."""

    fail_count = _read_int(
        directory / "memory.failcnt"
    )

    oom_control = parse_key_value_lines(
        _read_text(
            directory
            / "memory.oom_control",
            maximum_bytes=64 * 1024,
        )
        or ""
    )

    oom_kill_count = (
        oom_control.get(
            "oom_kill"
        )
    )

    return (
        fail_count,
        oom_kill_count,
    )


def collect_cgroup_v1(
    directory: Path,
    *,
    mount: LinuxCgroupMount,
    observed_at: Any,
) -> LinuxCgroup:
    """Collect one cgroup v1 directory."""

    relative = directory.relative_to(
        Path(mount.mount_point)
    )

    path = _normalized_cgroup_path(
        str(relative)
    )

    cpu_statistics = (
        _parse_v1_cpu_stat(
            _read_text(
                directory / "cpu.stat",
                maximum_bytes=1024 * 1024,
            )
        )
    )

    cpu_usage_ns = _read_int(
        directory / "cpuacct.usage"
    )

    user_ticks: int | None = None
    system_ticks: int | None = None

    cpuacct_stat = (
        parse_key_value_lines(
            _read_text(
                directory
                / "cpuacct.stat",
                maximum_bytes=64 * 1024,
            )
            or ""
        )
    )

    clock_ticks = int(
        os.sysconf("SC_CLK_TCK")
    )

    if "user" in cpuacct_stat:
        user_ticks = int(
            cpuacct_stat["user"]
            / clock_ticks
            * 1_000_000
        )

    if "system" in cpuacct_stat:
        system_ticks = int(
            cpuacct_stat["system"]
            / clock_ticks
            * 1_000_000
        )

    memory_failures, oom_kills = (
        _parse_v1_memory_oom(
            directory
        )
    )

    freezer_state = _optional_text(
        _read_text(
            directory
            / "freezer.state",
            maximum_bytes=4096,
        )
    )

    try:
        inode = directory.stat().st_ino
    except OSError:
        inode = None

    cpu_quota = _read_int(
        directory
        / "cpu.cfs_quota_us"
    )

    if (
        cpu_quota is not None
        and cpu_quota < 0
    ):
        cpu_quota = None

    memory_limit = _read_int(
        directory
        / "memory.limit_in_bytes"
    )

    # v1 kernels commonly use near-LONG_MAX values for unlimited.
    if (
        memory_limit is not None
        and memory_limit
        >= 2**60
    ):
        memory_limit = None

    memory_swap_limit = _read_int(
        directory
        / "memory.memsw.limit_in_bytes"
    )

    if (
        memory_swap_limit is not None
        and memory_swap_limit
        >= 2**60
    ):
        memory_swap_limit = None

    pids_max = _read_int(
        directory / "pids.max"
    )

    return LinuxCgroup(
        version=1,
        path=path,
        hierarchy_mount=(
            mount.mount_point
        ),
        name=(
            directory.name
            if path != "/"
            else "/"
        ),
        parent_path=(
            _parent_cgroup_path(path)
        ),
        inode=inode,
        controllers=(
            mount.controllers
        ),
        processes=parse_pid_file(
            _read_text(
                directory / "cgroup.procs",
                maximum_bytes=MAX_FILE_BYTES,
            )
            or _read_text(
                directory / "tasks",
                maximum_bytes=MAX_FILE_BYTES,
            )
        ),
        threads=parse_pid_file(
            _read_text(
                directory / "tasks",
                maximum_bytes=MAX_FILE_BYTES,
            )
        ),
        populated=None,
        frozen=(
            freezer_state
            == "FROZEN"
            if freezer_state
            is not None
            else None
        ),
        cpu_usage_microseconds=(
            int(
                cpu_usage_ns
                / 1000
            )
            if cpu_usage_ns
            is not None
            else None
        ),
        cpu_user_microseconds=(
            user_ticks
        ),
        cpu_system_microseconds=(
            system_ticks
        ),
        cpu_periods=(
            cpu_statistics.get(
                "nr_periods"
            )
        ),
        cpu_throttled_periods=(
            cpu_statistics.get(
                "nr_throttled"
            )
        ),
        cpu_throttled_microseconds=(
            int(
                cpu_statistics[
                    "throttled_time"
                ]
                / 1000
            )
            if "throttled_time"
            in cpu_statistics
            else None
        ),
        cpu_quota_microseconds=(
            cpu_quota
        ),
        cpu_period_microseconds=(
            _read_int(
                directory
                / "cpu.cfs_period_us"
            )
        ),
        cpu_shares=_read_int(
            directory / "cpu.shares"
        ),
        cpuset_cpus=_optional_text(
            _read_text(
                directory / "cpuset.cpus",
                maximum_bytes=64 * 1024,
            )
        ),
        cpuset_mems=_optional_text(
            _read_text(
                directory / "cpuset.mems",
                maximum_bytes=64 * 1024,
            )
        ),
        memory_current_bytes=(
            _read_int(
                directory
                / "memory.usage_in_bytes"
            )
        ),
        memory_peak_bytes=(
            _read_int(
                directory
                / "memory.max_usage_in_bytes"
            )
        ),
        memory_max_bytes=memory_limit,
        memory_swap_current_bytes=(
            _read_int(
                directory
                / "memory.memsw.usage_in_bytes"
            )
        ),
        memory_swap_max_bytes=(
            memory_swap_limit
        ),
        memory_oom_events=(
            memory_failures
        ),
        memory_oom_kill_events=(
            oom_kills
        ),
        pids_current=_read_int(
            directory / "pids.current"
        ),
        pids_max=pids_max,
        io_weight=_read_int(
            directory / "blkio.weight"
        ),
        attributes={
            "freezer.state": (
                freezer_state
            ),
        },
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Hierarchy traversal
# ---------------------------------------------------------------------------

_CONTROL_FILE_PREFIXES = (
    "cgroup.",
    "cpu.",
    "cpuacct.",
    "cpuset.",
    "memory.",
    "pids.",
    "io.",
    "blkio.",
    "freezer.",
    "net_cls.",
    "net_prio.",
    "devices.",
    "hugetlb.",
    "rdma.",
    "misc.",
)


def _looks_like_control_file(
    path: Path,
) -> bool:
    """Avoid treating control files as cgroup directories."""

    return (
        not path.is_dir()
        or path.name.startswith(
            _CONTROL_FILE_PREFIXES
        )
    )


def walk_cgroup_directories(
    mount: LinuxCgroupMount,
) -> tuple[Path, ...]:
    """Walk one cgroup hierarchy safely."""

    root = Path(
        mount.mount_point
    )

    if not root.is_dir():
        return ()

    output: list[Path] = []

    for current, directory_names, _files in os.walk(
        root,
        topdown=True,
        followlinks=False,
    ):
        current_path = Path(current)

        output.append(
            current_path
        )

        if len(output) >= MAX_CGROUPS:
            break

        directory_names[:] = sorted(
            name
            for name
            in directory_names
            if not _looks_like_control_file(
                current_path / name
            )
        )

    return tuple(output)


def collect_cgroups(
    *,
    mounts: Sequence[
        LinuxCgroupMount
    ],
    observed_at: Any | None = None,
) -> tuple[
    tuple[LinuxCgroup, ...],
    int,
]:
    """Collect all visible cgroups."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxCgroup
    ] = []

    failures = 0

    seen: set[
        tuple[
            int,
            str,
            tuple[str, ...],
        ]
    ] = set()

    for mount in mounts:
        for directory in walk_cgroup_directories(
            mount
        ):
            try:
                cgroup = (
                    collect_cgroup_v2(
                        directory,
                        mount=mount,
                        observed_at=(
                            observed_at
                        ),
                    )
                    if mount.version == 2
                    else collect_cgroup_v1(
                        directory,
                        mount=mount,
                        observed_at=(
                            observed_at
                        ),
                    )
                )

            except (
                FileNotFoundError,
                PermissionError,
                OSError,
                ValueError,
            ):
                failures += 1
                continue

            key = (
                cgroup.version,
                cgroup.path,
                tuple(
                    sorted(
                        cgroup.controllers
                    )
                ),
            )

            if key in seen:
                continue

            seen.add(key)
            output.append(cgroup)

            if len(output) >= MAX_CGROUPS:
                return (
                    tuple(output),
                    failures,
                )

    return (
        tuple(output),
        failures,
    )


# ---------------------------------------------------------------------------
# State and metrics
# ---------------------------------------------------------------------------

def _cgroup_state(
    cgroup: LinuxCgroup,
) -> LinuxState:
    """Map cgroup status to generic state."""

    if (
        cgroup.memory_oom_kill_events
        is not None
        and cgroup.memory_oom_kill_events > 0
    ):
        return LinuxState.DEGRADED

    if cgroup.frozen is True:
        return LinuxState.STOPPED

    if cgroup.populated is False:
        return LinuxState.INACTIVE

    if (
        cgroup.populated is True
        or cgroup.processes
    ):
        return LinuxState.ACTIVE

    return LinuxState.UNKNOWN


def _pressure_metrics(
    resource_id: str,
    pressure: LinuxCgroupPressure,
    *,
    observed_at: Any,
) -> tuple[LinuxMetric, ...]:
    """Build PSI metrics."""

    output: list[LinuxMetric] = []

    values = (
        (
            "some",
            "avg10",
            pressure.some_average_10,
            "%",
            LinuxMetricType.GAUGE,
        ),
        (
            "some",
            "avg60",
            pressure.some_average_60,
            "%",
            LinuxMetricType.GAUGE,
        ),
        (
            "some",
            "avg300",
            pressure.some_average_300,
            "%",
            LinuxMetricType.GAUGE,
        ),
        (
            "some",
            "total",
            (
                pressure.some_total_microseconds
                / 1_000_000
                if pressure.some_total_microseconds
                is not None
                else None
            ),
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "full",
            "avg10",
            pressure.full_average_10,
            "%",
            LinuxMetricType.GAUGE,
        ),
        (
            "full",
            "avg60",
            pressure.full_average_60,
            "%",
            LinuxMetricType.GAUGE,
        ),
        (
            "full",
            "avg300",
            pressure.full_average_300,
            "%",
            LinuxMetricType.GAUGE,
        ),
        (
            "full",
            "total",
            (
                pressure.full_total_microseconds
                / 1_000_000
                if pressure.full_total_microseconds
                is not None
                else None
            ),
            "s",
            LinuxMetricType.COUNTER,
        ),
    )

    for category, interval, value, unit, metric_type in values:
        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=(
                    "cgroup.pressure."
                    + pressure.resource
                ),
                value=float(value),
                unit=unit,
                metric_type=metric_type,
                timestamp=observed_at,
                dimensions={
                    "pressure.category": category,
                    "pressure.interval": interval,
                },
            )
        )

    return tuple(output)


def _cgroup_metrics(
    host_id: str,
    cgroup: LinuxCgroup,
) -> tuple[LinuxMetric, ...]:
    """Build one cgroup's metrics."""

    resource_id = cgroup_resource_id(
        host_id,
        cgroup,
    )

    values = (
        (
            "cgroup.cpu.usage",
            (
                cgroup.cpu_usage_microseconds
                / 1_000_000
                if cgroup.cpu_usage_microseconds
                is not None
                else None
            ),
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.cpu.user",
            (
                cgroup.cpu_user_microseconds
                / 1_000_000
                if cgroup.cpu_user_microseconds
                is not None
                else None
            ),
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.cpu.system",
            (
                cgroup.cpu_system_microseconds
                / 1_000_000
                if cgroup.cpu_system_microseconds
                is not None
                else None
            ),
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.cpu.periods",
            cgroup.cpu_periods,
            "{period}",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.cpu.throttled_periods",
            cgroup.cpu_throttled_periods,
            "{period}",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.cpu.throttled_time",
            (
                cgroup.cpu_throttled_microseconds
                / 1_000_000
                if cgroup.cpu_throttled_microseconds
                is not None
                else None
            ),
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.memory.current",
            cgroup.memory_current_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "cgroup.memory.peak",
            cgroup.memory_peak_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "cgroup.memory.swap.current",
            cgroup.memory_swap_current_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "cgroup.memory.oom",
            cgroup.memory_oom_events,
            "{event}",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.memory.oom_kill",
            cgroup.memory_oom_kill_events,
            "{event}",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.pids.current",
            cgroup.pids_current,
            "{process}",
            LinuxMetricType.GAUGE,
        ),
        (
            "cgroup.pids.max_events",
            cgroup.pids_events_max,
            "{event}",
            LinuxMetricType.COUNTER,
        ),
        (
            "cgroup.processes",
            len(cgroup.processes),
            "{process}",
            LinuxMetricType.GAUGE,
        ),
    )

    output: list[LinuxMetric] = []

    dimensions = {
        "cgroup.path": cgroup.path,
        "cgroup.version": str(
            cgroup.version
        ),
    }

    for name, value, unit, metric_type in values:
        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=name,
                value=float(value),
                unit=unit,
                metric_type=metric_type,
                timestamp=(
                    cgroup.observed_at
                ),
                dimensions=dimensions,
            )
        )

    if (
        cgroup.memory_current_bytes
        is not None
        and cgroup.memory_max_bytes
        not in {
            None,
            0,
        }
    ):
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=(
                    "cgroup.memory.utilization"
                ),
                value=(
                    cgroup.memory_current_bytes
                    / cgroup.memory_max_bytes
                    * 100.0
                ),
                unit="%",
                timestamp=(
                    cgroup.observed_at
                ),
                dimensions=dimensions,
            )
        )

    if (
        cgroup.pids_current
        is not None
        and cgroup.pids_max
        not in {
            None,
            0,
        }
    ):
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name="cgroup.pids.utilization",
                value=(
                    cgroup.pids_current
                    / cgroup.pids_max
                    * 100.0
                ),
                unit="%",
                timestamp=(
                    cgroup.observed_at
                ),
                dimensions=dimensions,
            )
        )

    for io_stat in cgroup.io_statistics:
        io_dimensions = {
            **dimensions,
            "device.major": str(
                io_stat.major
            ),
            "device.minor": str(
                io_stat.minor
            ),
        }

        io_values = (
            (
                "cgroup.io.read",
                io_stat.read_bytes,
                "By",
            ),
            (
                "cgroup.io.write",
                io_stat.write_bytes,
                "By",
            ),
            (
                "cgroup.io.discard",
                io_stat.discard_bytes,
                "By",
            ),
            (
                "cgroup.io.read_operations",
                io_stat.read_operations,
                "{operation}",
            ),
            (
                "cgroup.io.write_operations",
                io_stat.write_operations,
                "{operation}",
            ),
        )

        for name, value, unit in io_values:
            if value is None:
                continue

            output.append(
                LinuxMetric(
                    resource_id=resource_id,
                    name=name,
                    value=float(value),
                    unit=unit,
                    metric_type=(
                        LinuxMetricType.COUNTER
                    ),
                    timestamp=(
                        cgroup.observed_at
                    ),
                    dimensions=(
                        io_dimensions
                    ),
                )
            )

    for pressure in cgroup.pressure:
        output.extend(
            _pressure_metrics(
                resource_id,
                pressure,
                observed_at=(
                    cgroup.observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_cgroups_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxCgroupsCollection:
    """Collect all visible cgroup hierarchies."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    mounts = collect_cgroup_mounts()

    cgroups, collection_failures = (
        collect_cgroups(
            mounts=mounts,
            observed_at=observed_at,
        )
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    if not mounts:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CGROUP,
                code="cgroup_mounts_unavailable",
                message=(
                    "No cgroup hierarchy mounts "
                    "were visible to the collector."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    if collection_failures:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CGROUP,
                code="cgroup_entries_unreadable",
                message=(
                    f"{collection_failures} cgroup "
                    "directory/directories could not "
                    "be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "failure_count": (
                        collection_failures
                    ),
                },
            )
        )

    if len(cgroups) >= MAX_CGROUPS:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CGROUP,
                code="cgroup_limit_reached",
                message=(
                    "The maximum cgroup collection "
                    "limit was reached."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "limit": MAX_CGROUPS,
                },
            )
        )

    resources: list[
        LinuxResource
    ] = []

    relationships: list[
        LinuxRelationship
    ] = []

    metrics: list[
        LinuxMetric
    ] = []

    cgroups_by_key = {
        (
            cgroup.version,
            cgroup.path,
            tuple(
                sorted(
                    cgroup.controllers
                )
            ),
        ): cgroup
        for cgroup
        in cgroups
    }

    # For parent lookup on v1, preserve the same controller set.
    for cgroup in cgroups:
        resource_id = cgroup_resource_id(
            identity.host_id,
            cgroup,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.CGROUP
                ),
                name=cgroup.name,
                state=_cgroup_state(
                    cgroup
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "version": cgroup.version,
                    "path": cgroup.path,
                    "hierarchy_mount": (
                        cgroup.hierarchy_mount
                    ),
                    "inode": cgroup.inode,
                    "controllers": (
                        cgroup.controllers
                    ),
                    "subtree_control": (
                        cgroup.subtree_control
                    ),
                    "controller_type": (
                        cgroup.controller_type
                    ),
                    "process_count": len(
                        cgroup.processes
                    ),
                    "thread_count": len(
                        cgroup.threads
                    ),
                    "processes": (
                        cgroup.processes
                    ),
                    "threads": cgroup.threads,
                    "populated": (
                        cgroup.populated
                    ),
                    "frozen": cgroup.frozen,
                    "cpu_quota_microseconds": (
                        cgroup.cpu_quota_microseconds
                    ),
                    "cpu_period_microseconds": (
                        cgroup.cpu_period_microseconds
                    ),
                    "cpu_weight": (
                        cgroup.cpu_weight
                    ),
                    "cpu_shares": (
                        cgroup.cpu_shares
                    ),
                    "cpuset_cpus": (
                        cgroup.cpuset_cpus
                    ),
                    "cpuset_cpus_effective": (
                        cgroup.cpuset_cpus_effective
                    ),
                    "cpuset_mems": (
                        cgroup.cpuset_mems
                    ),
                    "cpuset_mems_effective": (
                        cgroup.cpuset_mems_effective
                    ),
                    "memory_min_bytes": (
                        cgroup.memory_min_bytes
                    ),
                    "memory_low_bytes": (
                        cgroup.memory_low_bytes
                    ),
                    "memory_high_bytes": (
                        cgroup.memory_high_bytes
                    ),
                    "memory_max_bytes": (
                        cgroup.memory_max_bytes
                    ),
                    "memory_swap_max_bytes": (
                        cgroup.memory_swap_max_bytes
                    ),
                    "pids_max": (
                        cgroup.pids_max
                    ),
                    "io_weight": (
                        cgroup.io_weight
                    ),
                    **dict(
                        cgroup.attributes
                    ),
                },
                labels={
                    "cgroup.path": (
                        cgroup.path
                    ),
                    "cgroup.version": str(
                        cgroup.version
                    ),
                },
            )
        )

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    identity.host_id
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.CONTAINS
                ),
                observed_at=observed_at,
            )
        )

        if cgroup.parent_path is not None:
            parent = cgroups_by_key.get(
                (
                    cgroup.version,
                    cgroup.parent_path,
                    tuple(
                        sorted(
                            cgroup.controllers
                        )
                    ),
                )
            )

            if parent is not None:
                relationships.append(
                    LinuxRelationship(
                        source_resource_id=(
                            resource_id
                        ),
                        target_resource_id=(
                            cgroup_resource_id(
                                identity.host_id,
                                parent,
                            )
                        ),
                        relationship=(
                            LinuxRelationshipType.BELONGS_TO
                        ),
                        observed_at=observed_at,
                        attributes={
                            "membership_type": (
                                "cgroup_parent"
                            ),
                        },
                    )
                )

        for pid in cgroup.processes:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        process_resource_ids.get(
                            pid
                        )
                        or process_resource_id(
                            identity.host_id,
                            pid,
                        )
                    ),
                    target_resource_id=(
                        resource_id
                    ),
                    relationship=(
                        LinuxRelationshipType.BELONGS_TO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "membership_type": (
                            "cgroup"
                        ),
                        "process.pid": pid,
                    },
                )
            )

        metrics.extend(
            _cgroup_metrics(
                identity.host_id,
                cgroup,
            )
        )

    version_counts = Counter(
        cgroup.version
        for cgroup
        in cgroups
    )

    populated_count = sum(
        1
        for cgroup
        in cgroups
        if (
            cgroup.populated is True
            or cgroup.processes
        )
    )

    frozen_count = sum(
        1
        for cgroup
        in cgroups
        if cgroup.frozen is True
    )

    oom_cgroup_count = sum(
        1
        for cgroup
        in cgroups
        if (
            cgroup.memory_oom_events
            or cgroup.memory_oom_kill_events
        )
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.cgroups.total",
                value=float(
                    len(cgroups)
                ),
                unit="{cgroup}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.cgroups.populated"
                ),
                value=float(
                    populated_count
                ),
                unit="{cgroup}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.cgroups.frozen",
                value=float(
                    frozen_count
                ),
                unit="{cgroup}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.cgroups.with_oom_events"
                ),
                value=float(
                    oom_cgroup_count
                ),
                unit="{cgroup}",
                timestamp=observed_at,
            ),
        )
    )

    for version, count in sorted(
        version_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.cgroups.by_version"
                ),
                value=float(count),
                unit="{cgroup}",
                timestamp=observed_at,
                dimensions={
                    "cgroup.version": str(
                        version
                    ),
                },
            )
        )

    if oom_cgroup_count:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CGROUP,
                code="cgroup_oom_events",
                message=(
                    f"{oom_cgroup_count} cgroup(s) "
                    "reported OOM or OOM-kill events."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "cgroup_count": (
                        oom_cgroup_count
                    ),
                },
            )
        )

    if frozen_count:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CGROUP,
                code="cgroups_frozen",
                message=(
                    f"{frozen_count} cgroup(s) "
                    "were observed in a frozen state."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "cgroup_count": (
                        frozen_count
                    ),
                },
            )
        )

    proc_cgroups = parse_proc_cgroups(
        _read_text(
            PROC_CGROUPS,
            maximum_bytes=1024 * 1024,
        )
        or ""
    )

    return LinuxCgroupsCollection(
        identity=identity,
        mounts=mounts,
        cgroups=cgroups,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "hierarchy_mount_count": len(
                mounts
            ),
            "cgroup_count": len(
                cgroups
            ),
            "populated_cgroup_count": (
                populated_count
            ),
            "frozen_cgroup_count": (
                frozen_count
            ),
            "oom_cgroup_count": (
                oom_cgroup_count
            ),
            "versions": tuple(
                sorted(version_counts)
            ),
            "kernel_controllers": {
                key: dict(value)
                for key, value
                in proc_cgroups.items()
            },
            "collection_failure_count": (
                collection_failures
            ),
        },
    )


def collect_cgroups_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxCollectionResult:
    """Collect cgroups through the shared domain contract."""

    collected = collect_cgroups_domain(
        identity=identity,
        process_resource_ids=(
            process_resource_ids
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.CGROUP,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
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
    "LinuxCgroup",
    "LinuxCgroupIOStat",
    "LinuxCgroupMount",
    "LinuxCgroupPressure",
    "LinuxCgroupsCollection",
    "cgroup_resource_id",
    "collect_cgroup_mounts",
    "collect_cgroup_v1",
    "collect_cgroup_v2",
    "collect_cgroups",
    "collect_cgroups_domain",
    "collect_cgroups_result",
    "parse_cgroup_events",
    "parse_cgroup_mounts",
    "parse_cpu_max",
    "parse_io_stat",
    "parse_key_value_lines",
    "parse_pid_file",
    "parse_pressure",
    "parse_proc_cgroups",
    "walk_cgroup_directories",
]
