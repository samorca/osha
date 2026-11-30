"""
Linux process inventory and telemetry collector.

Coverage for every visible /proc/<pid>:

- PID, PPID, process group, session ID, and thread count
- process name, executable path, command line, and kernel-thread detection
- real/effective/saved/filesystem UID and GID
- username and group name
- process state
- start time and elapsed time
- user and system CPU time
- virtual, resident, shared, data, and swap memory
- voluntary and involuntary context switches
- file-descriptor count
- read/write bytes and syscall counts
- scheduler policy, priority, and nice value
- CPU affinity
- controlling terminal
- working directory and root path
- namespace identifiers
- cgroup membership
- Linux capability masks
- seccomp and no-new-privileges posture
- environment variable names only
- parent, user, group, executable, cgroup, and namespace relationships

Security boundary:

This collector does not retain:

- process environment values
- password/token/secret command-line values where recognizable
- file contents opened by processes
- process memory
- credentials from /proc/<pid>/environ
- private namespace content

Command arguments are operationally useful evidence, but sensitive option
values are redacted before retention.
"""

from __future__ import annotations

import grp
import os
import pwd
import re
import stat
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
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
    LinuxRelationship,
    LinuxRelationshipType,
    LinuxResource,
    LinuxResourceKind,
    LinuxState,
    utc_now,
)
from .system import (
    LinuxSystemIdentity,
    collect_boot_time,
    collect_system_identity,
    collect_uptime_seconds,
)
from .users import (
    group_resource_id,
    user_resource_id,
)


# ---------------------------------------------------------------------------
# Paths and limits
# ---------------------------------------------------------------------------

PROC = Path("/proc")

MAX_STATUS_BYTES = 1024 * 1024
MAX_STAT_BYTES = 256 * 1024
MAX_CMDLINE_BYTES = 1024 * 1024
MAX_ENVIRON_BYTES = 4 * 1024 * 1024
MAX_IO_BYTES = 256 * 1024
MAX_CGROUP_BYTES = 1024 * 1024
MAX_SCHED_BYTES = 1024 * 1024
MAX_COMMAND_ARGUMENTS = 4096
MAX_ARGUMENT_LENGTH = 16 * 1024
MAX_ENVIRONMENT_NAMES = 4096
MAX_FILE_DESCRIPTORS = 1_000_000

_CLOCK_TICKS = int(
    os.sysconf("SC_CLK_TCK")
)

_PAGE_SIZE = int(
    os.sysconf("SC_PAGE_SIZE")
)


# ---------------------------------------------------------------------------
# Sensitive argument handling
# ---------------------------------------------------------------------------

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key|connection[_-]?string"
    r")"
)

_SEPARATE_VALUE_OPTIONS = frozenset(
    {
        "--password",
        "--passwd",
        "--pwd",
        "--secret",
        "--token",
        "--access-key",
        "--access_key",
        "--secret-key",
        "--secret_key",
        "--client-secret",
        "--client_secret",
        "--api-key",
        "--api_key",
        "--authorization",
        "-p",
    }
)

_REDACTED = "[REDACTED]"


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxProcessNamespace:
    """One process namespace reference."""

    namespace_type: str
    inode: int
    identifier: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxProcessCgroup:
    """One process cgroup membership."""

    hierarchy_id: str
    controllers: tuple[str, ...]
    path: str
    version: int


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxProcess:
    """Safe, detailed process observation."""

    pid: int
    ppid: int
    name: str

    state: str | None = None
    process_group_id: int | None = None
    session_id: int | None = None
    controlling_terminal: int | None = None

    executable: str | None = None
    command: str | None = None
    arguments: tuple[str, ...] = ()
    kernel_thread: bool = False

    real_uid: int | None = None
    effective_uid: int | None = None
    saved_uid: int | None = None
    filesystem_uid: int | None = None

    real_gid: int | None = None
    effective_gid: int | None = None
    saved_gid: int | None = None
    filesystem_gid: int | None = None

    username: str | None = None
    group_name: str | None = None

    started_at: datetime | None = None
    elapsed_seconds: float | None = None

    user_cpu_seconds: float | None = None
    system_cpu_seconds: float | None = None
    child_user_cpu_seconds: float | None = None
    child_system_cpu_seconds: float | None = None

    virtual_memory_bytes: int | None = None
    resident_memory_bytes: int | None = None
    shared_memory_bytes: int | None = None
    data_memory_bytes: int | None = None
    swap_memory_bytes: int | None = None

    thread_count: int | None = None
    file_descriptor_count: int | None = None

    read_bytes: int | None = None
    write_bytes: int | None = None
    cancelled_write_bytes: int | None = None
    read_syscalls: int | None = None
    write_syscalls: int | None = None

    voluntary_context_switches: int | None = None
    involuntary_context_switches: int | None = None

    priority: int | None = None
    nice: int | None = None
    scheduler_policy: int | None = None
    processor: int | None = None
    cpu_affinity: tuple[int, ...] = ()

    working_directory: str | None = None
    root_directory: str | None = None

    environment_names: tuple[str, ...] = ()
    namespaces: tuple[LinuxProcessNamespace, ...] = ()
    cgroups: tuple[LinuxProcessCgroup, ...] = ()

    capability_inheritable: str | None = None
    capability_permitted: str | None = None
    capability_effective: str | None = None
    capability_bounding: str | None = None
    capability_ambient: str | None = None

    no_new_privileges: bool | None = None
    seccomp_mode: int | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxProcessesCollection:
    """Detailed process-domain result."""

    identity: LinuxSystemIdentity
    processes: tuple[LinuxProcess, ...] = ()
    resources: tuple[LinuxResource, ...] = ()
    relationships: tuple[LinuxRelationship, ...] = ()
    metrics: tuple[LinuxMetric, ...] = ()
    issues: tuple[LinuxCollectorIssue, ...] = ()
    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "processes",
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
# General helpers
# ---------------------------------------------------------------------------

def _read_bytes(
    path: Path,
    *,
    maximum_bytes: int,
) -> bytes | None:
    """Read one bounded procfs file."""

    try:
        with path.open("rb") as stream:
            return stream.read(
                maximum_bytes
            )
    except (
        FileNotFoundError,
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return None


def _read_text(
    path: Path,
    *,
    maximum_bytes: int,
) -> str | None:
    """Read one bounded procfs text file."""

    content = _read_bytes(
        path,
        maximum_bytes=maximum_bytes,
    )

    if content is None:
        return None

    return content.decode(
        "utf-8",
        errors="replace",
    )


def _read_link(
    path: Path,
) -> str | None:
    """Read one procfs symbolic link."""

    try:
        return os.readlink(
            path
        )
    except (
        FileNotFoundError,
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            10,
        )
    except ValueError:
        return None


def _kilobytes_to_bytes(
    value: str | None,
) -> int | None:
    """Parse a proc status memory field."""

    if value is None:
        return None

    parts = value.split()

    if not parts:
        return None

    numeric = _safe_int(
        parts[0]
    )

    if numeric is None:
        return None

    if (
        len(parts) >= 2
        and parts[1].lower() == "kb"
    ):
        return numeric * 1024

    return numeric


def _resolve_username(
    uid: int | None,
) -> str | None:
    """Resolve UID to user name."""

    if uid is None:
        return None

    try:
        return pwd.getpwuid(
            uid
        ).pw_name
    except KeyError:
        return None


def _resolve_group_name(
    gid: int | None,
) -> str | None:
    """Resolve GID to group name."""

    if gid is None:
        return None

    try:
        return grp.getgrgid(
            gid
        ).gr_name
    except KeyError:
        return None


def process_resource_id(
    host_id: str,
    pid: int,
    start_ticks: int | None = None,
) -> str:
    """
    Build process resource ID.

    The start tick is included when available to distinguish PID reuse.
    """

    if start_ticks is None:
        return f"{host_id}/process/{pid}"

    return (
        f"{host_id}/process/"
        f"{pid}-{start_ticks}"
    )


def executable_resource_id(
    host_id: str,
    executable: str,
) -> str:
    """Build resource ID for an executable path."""

    digest = hashlib_sha256(
        executable
    )

    return (
        f"{host_id}/executable/"
        f"{digest}"
    )


def cgroup_resource_id(
    host_id: str,
    cgroup: LinuxProcessCgroup,
) -> str:
    """Build cgroup reference ID."""

    digest = hashlib_sha256(
        (
            str(cgroup.version)
            + "|"
            + ",".join(
                cgroup.controllers
            )
            + "|"
            + cgroup.path
        )
    )

    return (
        f"{host_id}/cgroup/"
        f"{digest}"
    )


def namespace_resource_id(
    host_id: str,
    namespace: LinuxProcessNamespace,
) -> str:
    """Build namespace reference ID."""

    return (
        f"{host_id}/namespace/"
        f"{namespace.namespace_type}/"
        f"{namespace.inode}"
    )


def hashlib_sha256(
    value: str,
) -> str:
    """Return short stable SHA-256 digest."""

    import hashlib

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


# ---------------------------------------------------------------------------
# Command-line handling
# ---------------------------------------------------------------------------

def redact_command_arguments(
    arguments: Sequence[str],
) -> tuple[str, ...]:
    """Redact recognizable secret-bearing argument values."""

    output: list[str] = []
    redact_next = False

    for raw_argument in arguments[
        :MAX_COMMAND_ARGUMENTS
    ]:
        argument = str(
            raw_argument
        )[
            :MAX_ARGUMENT_LENGTH
        ]

        if redact_next:
            output.append(
                _REDACTED
            )
            redact_next = False
            continue

        lowered = argument.lower()

        if lowered in _SEPARATE_VALUE_OPTIONS:
            output.append(
                argument
            )
            redact_next = True
            continue

        if "=" in argument:
            key, _value = argument.split(
                "=",
                1,
            )

            if _SENSITIVE_KEY.search(
                key
            ):
                output.append(
                    key
                    + "="
                    + _REDACTED
                )
                continue

        if (
            argument.startswith(
                "postgresql://"
            )
            or argument.startswith(
                "postgres://"
            )
            or argument.startswith(
                "mysql://"
            )
            or argument.startswith(
                "mongodb://"
            )
            or argument.startswith(
                "mongodb+srv://"
            )
            or argument.startswith(
                "redis://"
            )
        ):
            output.append(
                "[REDACTED_CONNECTION_URI]"
            )
            continue

        output.append(
            argument
        )

    return tuple(
        output
    )


def collect_command_line(
    process_path: Path,
) -> tuple[str, ...]:
    """Read and redact process arguments."""

    content = _read_bytes(
        process_path / "cmdline",
        maximum_bytes=MAX_CMDLINE_BYTES,
    )

    if not content:
        return ()

    arguments = tuple(
        part.decode(
            "utf-8",
            errors="replace",
        )
        for part in content.split(
            b"\0"
        )
        if part
    )

    return redact_command_arguments(
        arguments
    )


def collect_environment_names(
    process_path: Path,
) -> tuple[str, ...]:
    """Collect environment variable names without values."""

    content = _read_bytes(
        process_path / "environ",
        maximum_bytes=MAX_ENVIRON_BYTES,
    )

    if not content:
        return ()

    names: set[str] = set()

    for item in content.split(
        b"\0"
    ):
        if not item or b"=" not in item:
            continue

        raw_name = item.split(
            b"=",
            1,
        )[0]

        name = raw_name.decode(
            "utf-8",
            errors="replace",
        ).strip()

        if re.fullmatch(
            r"[A-Za-z_][A-Za-z0-9_]{0,255}",
            name,
        ):
            names.add(
                name
            )

        if len(
            names
        ) >= MAX_ENVIRONMENT_NAMES:
            break

    return tuple(
        sorted(
            names
        )
    )


# ---------------------------------------------------------------------------
# /proc parsers
# ---------------------------------------------------------------------------

def parse_status(
    text: str,
) -> Mapping[str, str]:
    """Parse /proc/<pid>/status."""

    output: dict[str, str] = {}

    for line in text.splitlines():
        if ":" not in line:
            continue

        key, value = line.split(
            ":",
            1,
        )

        output[
            key.strip()
        ] = value.strip()

    return MappingProxyType(
        output
    )


def parse_proc_stat(
    text: str,
) -> Mapping[str, Any]:
    """
    Parse /proc/<pid>/stat.

    The second field is parenthesized and can contain spaces or parentheses.
    """

    left = text.find(
        "("
    )

    right = text.rfind(
        ")"
    )

    if (
        left <= 0
        or right <= left
    ):
        return MappingProxyType({})

    pid = _safe_int(
        text[:left].strip()
    )

    name = text[
        left + 1:
        right
    ]

    remaining = text[
        right + 1:
    ].strip().split()

    # Fields after comm begin with stat field 3.
    if len(remaining) < 22:
        return MappingProxyType({})

    return MappingProxyType(
        {
            "pid": pid,
            "name": name,
            "state": remaining[0],
            "ppid": _safe_int(
                remaining[1]
            ),
            "pgrp": _safe_int(
                remaining[2]
            ),
            "session": _safe_int(
                remaining[3]
            ),
            "tty_nr": _safe_int(
                remaining[4]
            ),
            "utime_ticks": _safe_int(
                remaining[11]
            ),
            "stime_ticks": _safe_int(
                remaining[12]
            ),
            "cutime_ticks": _safe_int(
                remaining[13]
            ),
            "cstime_ticks": _safe_int(
                remaining[14]
            ),
            "priority": _safe_int(
                remaining[15]
            ),
            "nice": _safe_int(
                remaining[16]
            ),
            "threads": _safe_int(
                remaining[17]
            ),
            "start_ticks": _safe_int(
                remaining[19]
            ),
            "virtual_bytes": _safe_int(
                remaining[20]
            ),
            "resident_pages": _safe_int(
                remaining[21]
            ),
            "processor": (
                _safe_int(
                    remaining[36]
                )
                if len(
                    remaining
                ) > 36
                else None
            ),
            "policy": (
                _safe_int(
                    remaining[38]
                )
                if len(
                    remaining
                ) > 38
                else None
            ),
        }
    )


def parse_id_quadruple(
    value: str | None,
) -> tuple[
    int | None,
    int | None,
    int | None,
    int | None,
]:
    """Parse real/effective/saved/filesystem UID or GID."""

    if value is None:
        return (
            None,
            None,
            None,
            None,
        )

    values = [
        _safe_int(item)
        for item in value.split()
    ]

    values.extend(
        [
            None,
        ]
        * (
            4
            - len(values)
        )
    )

    return tuple(
        values[:4]
    )


def parse_proc_io(
    text: str,
) -> Mapping[str, int]:
    """Parse /proc/<pid>/io."""

    output: dict[str, int] = {}

    for line in text.splitlines():
        if ":" not in line:
            continue

        key, value = line.split(
            ":",
            1,
        )

        numeric = _safe_int(
            value
        )

        if numeric is not None:
            output[
                key.strip()
            ] = numeric

    return MappingProxyType(
        output
    )


def parse_cgroups(
    text: str,
) -> tuple[
    LinuxProcessCgroup,
    ...
]:
    """Parse /proc/<pid>/cgroup for cgroup v1 and v2."""

    output: list[
        LinuxProcessCgroup
    ] = []

    for line in text.splitlines():
        parts = line.split(
            ":",
            2,
        )

        if len(parts) != 3:
            continue

        hierarchy_id, controllers, path = (
            parts
        )

        controller_names = tuple(
            sorted(
                item
                for item
                in controllers.split(",")
                if item
            )
        )

        version = (
            2
            if hierarchy_id == "0"
            and not controller_names
            else 1
        )

        output.append(
            LinuxProcessCgroup(
                hierarchy_id=(
                    hierarchy_id
                ),
                controllers=(
                    controller_names
                ),
                path=path or "/",
                version=version,
            )
        )

    return tuple(
        output
    )


def collect_namespaces(
    process_path: Path,
) -> tuple[
    LinuxProcessNamespace,
    ...
]:
    """Collect namespace inode references."""

    namespace_path = (
        process_path / "ns"
    )

    try:
        names = tuple(
            namespace_path.iterdir()
        )
    except (
        FileNotFoundError,
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return ()

    output: list[
        LinuxProcessNamespace
    ] = []

    for path in names:
        target = _read_link(
            path
        )

        if target is None:
            continue

        match = re.fullmatch(
            r"([A-Za-z0-9_]+):\[(\d+)\]",
            target,
        )

        if match is None:
            continue

        output.append(
            LinuxProcessNamespace(
                namespace_type=(
                    path.name
                ),
                inode=int(
                    match.group(2)
                ),
                identifier=target,
            )
        )

    return tuple(
        sorted(
            output,
            key=lambda item: (
                item.namespace_type,
                item.inode,
            ),
        )
    )


def collect_file_descriptor_count(
    process_path: Path,
) -> int | None:
    """Count visible process file descriptors."""

    try:
        with os.scandir(
            process_path / "fd"
        ) as entries:
            count = 0

            for _entry in entries:
                count += 1

                if (
                    count
                    >= MAX_FILE_DESCRIPTORS
                ):
                    break

            return count

    except (
        FileNotFoundError,
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return None


def collect_cpu_affinity(
    pid: int,
) -> tuple[int, ...]:
    """Collect CPU affinity where supported."""

    affinity_function = getattr(
        os,
        "sched_getaffinity",
        None,
    )

    if affinity_function is None:
        return ()

    try:
        return tuple(
            sorted(
                affinity_function(
                    pid
                )
            )
        )
    except (
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return ()


# ---------------------------------------------------------------------------
# Process collection
# ---------------------------------------------------------------------------

def _ticks_to_seconds(
    ticks: int | None,
) -> float | None:
    """Convert clock ticks to seconds."""

    if ticks is None:
        return None

    return ticks / _CLOCK_TICKS


def _process_start_time(
    boot_time: datetime | None,
    start_ticks: int | None,
) -> datetime | None:
    """Calculate absolute process start time."""

    if (
        boot_time is None
        or start_ticks is None
    ):
        return None

    return (
        boot_time
        + timedelta(
            seconds=(
                start_ticks
                / _CLOCK_TICKS
            )
        )
    )


def _state_from_code(
    code: str | None,
) -> LinuxState:
    """Map Linux process state code."""

    return {
        "R": LinuxState.RUNNING,
        "S": LinuxState.SLEEPING,
        "D": LinuxState.WAITING,
        "I": LinuxState.SLEEPING,
        "T": LinuxState.STOPPED,
        "t": LinuxState.STOPPED,
        "Z": LinuxState.FAILED,
        "X": LinuxState.FAILED,
        "x": LinuxState.FAILED,
        "K": LinuxState.WAITING,
        "W": LinuxState.WAITING,
        "P": LinuxState.WAITING,
    }.get(
        code or "",
        LinuxState.UNKNOWN,
    )


def collect_process(
    pid: int,
    *,
    observed_at: datetime,
    boot_time: datetime | None,
    uptime_seconds: float | None,
) -> LinuxProcess | None:
    """Collect one process from procfs."""

    process_path = (
        PROC / str(pid)
    )

    stat_text = _read_text(
        process_path / "stat",
        maximum_bytes=MAX_STAT_BYTES,
    )

    status_text = _read_text(
        process_path / "status",
        maximum_bytes=MAX_STATUS_BYTES,
    )

    if stat_text is None:
        return None

    stat_values = parse_proc_stat(
        stat_text
    )

    if not stat_values:
        return None

    status_values = (
        parse_status(status_text)
        if status_text is not None
        else MappingProxyType({})
    )

    arguments = collect_command_line(
        process_path
    )

    executable = _read_link(
        process_path / "exe"
    )

    command_name = (
        status_values.get("Name")
        or stat_values.get("name")
        or str(pid)
    )

    kernel_thread = (
        not arguments
        and executable is None
    )

    (
        real_uid,
        effective_uid,
        saved_uid,
        filesystem_uid,
    ) = parse_id_quadruple(
        status_values.get("Uid")
    )

    (
        real_gid,
        effective_gid,
        saved_gid,
        filesystem_gid,
    ) = parse_id_quadruple(
        status_values.get("Gid")
    )

    start_ticks = stat_values.get(
        "start_ticks"
    )

    started_at = _process_start_time(
        boot_time,
        start_ticks,
    )

    elapsed_seconds: float | None = None

    if started_at is not None:
        elapsed_seconds = max(
            0.0,
            (
                observed_at
                - started_at
            ).total_seconds(),
        )

    elif (
        uptime_seconds is not None
        and start_ticks is not None
    ):
        elapsed_seconds = max(
            0.0,
            uptime_seconds
            - (
                start_ticks
                / _CLOCK_TICKS
            ),
        )

    io_text = _read_text(
        process_path / "io",
        maximum_bytes=MAX_IO_BYTES,
    )

    io_values = (
        parse_proc_io(io_text)
        if io_text is not None
        else MappingProxyType({})
    )

    cgroup_text = _read_text(
        process_path / "cgroup",
        maximum_bytes=MAX_CGROUP_BYTES,
    )

    cgroups = (
        parse_cgroups(
            cgroup_text
        )
        if cgroup_text is not None
        else ()
    )

    resident_pages = stat_values.get(
        "resident_pages"
    )

    resident_bytes = (
        resident_pages * _PAGE_SIZE
        if resident_pages is not None
        and resident_pages >= 0
        else None
    )

    rss_file = _kilobytes_to_bytes(
        status_values.get("RssFile")
    )

    rss_shared = _kilobytes_to_bytes(
        status_values.get("RssShmem")
    )

    shared_bytes = sum(
        value
        for value
        in (
            rss_file,
            rss_shared,
        )
        if value is not None
    )

    if (
        rss_file is None
        and rss_shared is None
    ):
        shared_bytes = None

    command = (
        " ".join(
            arguments
        )
        if arguments
        else (
            "["
            + command_name
            + "]"
            if kernel_thread
            else command_name
        )
    )

    return LinuxProcess(
        pid=pid,
        ppid=(
            stat_values.get("ppid")
            or 0
        ),
        name=command_name,
        state=status_values.get(
            "State"
        )
        or stat_values.get("state"),
        process_group_id=stat_values.get(
            "pgrp"
        ),
        session_id=stat_values.get(
            "session"
        ),
        controlling_terminal=(
            stat_values.get("tty_nr")
        ),
        executable=executable,
        command=command[
            :MAX_CMDLINE_BYTES
        ],
        arguments=arguments,
        kernel_thread=kernel_thread,
        real_uid=real_uid,
        effective_uid=effective_uid,
        saved_uid=saved_uid,
        filesystem_uid=filesystem_uid,
        real_gid=real_gid,
        effective_gid=effective_gid,
        saved_gid=saved_gid,
        filesystem_gid=filesystem_gid,
        username=_resolve_username(
            effective_uid
        ),
        group_name=_resolve_group_name(
            effective_gid
        ),
        started_at=started_at,
        elapsed_seconds=elapsed_seconds,
        user_cpu_seconds=(
            _ticks_to_seconds(
                stat_values.get(
                    "utime_ticks"
                )
            )
        ),
        system_cpu_seconds=(
            _ticks_to_seconds(
                stat_values.get(
                    "stime_ticks"
                )
            )
        ),
        child_user_cpu_seconds=(
            _ticks_to_seconds(
                stat_values.get(
                    "cutime_ticks"
                )
            )
        ),
        child_system_cpu_seconds=(
            _ticks_to_seconds(
                stat_values.get(
                    "cstime_ticks"
                )
            )
        ),
        virtual_memory_bytes=(
            stat_values.get(
                "virtual_bytes"
            )
        ),
        resident_memory_bytes=(
            resident_bytes
        ),
        shared_memory_bytes=(
            shared_bytes
        ),
        data_memory_bytes=(
            _kilobytes_to_bytes(
                status_values.get("VmData")
            )
        ),
        swap_memory_bytes=(
            _kilobytes_to_bytes(
                status_values.get("VmSwap")
            )
        ),
        thread_count=(
            _safe_int(
                status_values.get(
                    "Threads"
                )
            )
            or stat_values.get("threads")
        ),
        file_descriptor_count=(
            collect_file_descriptor_count(
                process_path
            )
        ),
        read_bytes=io_values.get(
            "read_bytes"
        ),
        write_bytes=io_values.get(
            "write_bytes"
        ),
        cancelled_write_bytes=(
            io_values.get(
                "cancelled_write_bytes"
            )
        ),
        read_syscalls=io_values.get(
            "syscr"
        ),
        write_syscalls=io_values.get(
            "syscw"
        ),
        voluntary_context_switches=(
            _safe_int(
                status_values.get(
                    "voluntary_ctxt_switches"
                )
            )
        ),
        involuntary_context_switches=(
            _safe_int(
                status_values.get(
                    "nonvoluntary_ctxt_switches"
                )
            )
        ),
        priority=stat_values.get(
            "priority"
        ),
        nice=stat_values.get(
            "nice"
        ),
        scheduler_policy=stat_values.get(
            "policy"
        ),
        processor=stat_values.get(
            "processor"
        ),
        cpu_affinity=(
            collect_cpu_affinity(
                pid
            )
        ),
        working_directory=_read_link(
            process_path / "cwd"
        ),
        root_directory=_read_link(
            process_path / "root"
        ),
        environment_names=(
            collect_environment_names(
                process_path
            )
        ),
        namespaces=collect_namespaces(
            process_path
        ),
        cgroups=cgroups,
        capability_inheritable=(
            status_values.get("CapInh")
        ),
        capability_permitted=(
            status_values.get("CapPrm")
        ),
        capability_effective=(
            status_values.get("CapEff")
        ),
        capability_bounding=(
            status_values.get("CapBnd")
        ),
        capability_ambient=(
            status_values.get("CapAmb")
        ),
        no_new_privileges=(
            _safe_int(
                status_values.get(
                    "NoNewPrivs"
                )
            )
            == 1
            if status_values.get(
                "NoNewPrivs"
            )
            is not None
            else None
        ),
        seccomp_mode=_safe_int(
            status_values.get(
                "Seccomp"
            )
        ),
        observed_at=observed_at,
    )


def visible_process_ids() -> tuple[int, ...]:
    """Return all currently visible numeric procfs entries."""

    try:
        entries = PROC.iterdir()
    except OSError:
        return ()

    return tuple(
        sorted(
            int(entry.name)
            for entry
            in entries
            if entry.name.isdigit()
        )
    )


# ---------------------------------------------------------------------------
# Resources and relationships
# ---------------------------------------------------------------------------

def _process_attributes(
    process: LinuxProcess,
) -> Mapping[str, Any]:
    """Build resource attributes for one process."""

    return MappingProxyType(
        {
            "pid": process.pid,
            "ppid": process.ppid,
            "state": process.state,
            "process_group_id": (
                process.process_group_id
            ),
            "session_id": (
                process.session_id
            ),
            "controlling_terminal": (
                process.controlling_terminal
            ),
            "executable": (
                process.executable
            ),
            "command": process.command,
            "arguments": (
                process.arguments
            ),
            "kernel_thread": (
                process.kernel_thread
            ),
            "real_uid": process.real_uid,
            "effective_uid": (
                process.effective_uid
            ),
            "saved_uid": process.saved_uid,
            "filesystem_uid": (
                process.filesystem_uid
            ),
            "real_gid": process.real_gid,
            "effective_gid": (
                process.effective_gid
            ),
            "saved_gid": process.saved_gid,
            "filesystem_gid": (
                process.filesystem_gid
            ),
            "username": process.username,
            "group_name": (
                process.group_name
            ),
            "started_at": (
                process.started_at
            ),
            "elapsed_seconds": (
                process.elapsed_seconds
            ),
            "thread_count": (
                process.thread_count
            ),
            "file_descriptor_count": (
                process.file_descriptor_count
            ),
            "priority": process.priority,
            "nice": process.nice,
            "scheduler_policy": (
                process.scheduler_policy
            ),
            "processor": process.processor,
            "cpu_affinity": (
                process.cpu_affinity
            ),
            "working_directory": (
                process.working_directory
            ),
            "root_directory": (
                process.root_directory
            ),
            "environment_names": (
                process.environment_names
            ),
            "capability_inheritable": (
                process.capability_inheritable
            ),
            "capability_permitted": (
                process.capability_permitted
            ),
            "capability_effective": (
                process.capability_effective
            ),
            "capability_bounding": (
                process.capability_bounding
            ),
            "capability_ambient": (
                process.capability_ambient
            ),
            "no_new_privileges": (
                process.no_new_privileges
            ),
            "seccomp_mode": (
                process.seccomp_mode
            ),
            "namespaces": tuple(
                {
                    "type": (
                        namespace.namespace_type
                    ),
                    "inode": namespace.inode,
                    "identifier": (
                        namespace.identifier
                    ),
                }
                for namespace
                in process.namespaces
            ),
            "cgroups": tuple(
                {
                    "version": cgroup.version,
                    "hierarchy_id": (
                        cgroup.hierarchy_id
                    ),
                    "controllers": (
                        cgroup.controllers
                    ),
                    "path": cgroup.path,
                }
                for cgroup
                in process.cgroups
            ),
        }
    )


def _process_metrics(
    host_id: str,
    process: LinuxProcess,
    *,
    start_ticks: int | None,
) -> tuple[LinuxMetric, ...]:
    """Build process metrics."""

    resource_id = process_resource_id(
        host_id,
        process.pid,
        start_ticks,
    )

    output: list[LinuxMetric] = []

    numeric_metrics = (
        (
            "process.cpu.user",
            process.user_cpu_seconds,
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.cpu.system",
            process.system_cpu_seconds,
            "s",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.memory.virtual",
            process.virtual_memory_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.memory.resident",
            process.resident_memory_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.memory.shared",
            process.shared_memory_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.memory.data",
            process.data_memory_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.memory.swap",
            process.swap_memory_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.threads",
            process.thread_count,
            "{thread}",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.file_descriptors",
            process.file_descriptor_count,
            "{file_descriptor}",
            LinuxMetricType.GAUGE,
        ),
        (
            "process.io.read",
            process.read_bytes,
            "By",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.io.write",
            process.write_bytes,
            "By",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.io.read_syscalls",
            process.read_syscalls,
            "{syscall}",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.io.write_syscalls",
            process.write_syscalls,
            "{syscall}",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.context_switches.voluntary",
            process.voluntary_context_switches,
            "{context_switch}",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.context_switches.involuntary",
            process.involuntary_context_switches,
            "{context_switch}",
            LinuxMetricType.COUNTER,
        ),
        (
            "process.elapsed_time",
            process.elapsed_seconds,
            "s",
            LinuxMetricType.GAUGE,
        ),
    )

    for (
        name,
        value,
        unit,
        metric_type,
    ) in numeric_metrics:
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
                    process.observed_at
                ),
                dimensions={
                    "process.pid": str(
                        process.pid
                    ),
                    "process.name": (
                        process.name
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary domain collection
# ---------------------------------------------------------------------------

def collect_processes_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxProcessesCollection:
    """Collect every visible Linux process."""

    observed_at = utc_now()
    identity = (
        identity
        or collect_system_identity()
    )

    uptime_seconds = (
        collect_uptime_seconds()
    )

    boot_time = collect_boot_time(
        observed_at=observed_at,
        uptime_seconds=uptime_seconds,
    )

    processes: list[LinuxProcess] = []
    issues: list[LinuxCollectorIssue] = []

    visible_pids = visible_process_ids()
    disappeared = 0
    denied = 0

    for pid in visible_pids:
        try:
            process = collect_process(
                pid,
                observed_at=observed_at,
                boot_time=boot_time,
                uptime_seconds=(
                    uptime_seconds
                ),
            )
        except PermissionError:
            denied += 1
            continue
        except (
            FileNotFoundError,
            ProcessLookupError,
        ):
            disappeared += 1
            continue
        except OSError:
            disappeared += 1
            continue

        if process is not None:
            processes.append(process)
        else:
            disappeared += 1

    processes.sort(
        key=lambda item: item.pid
    )

    resources: list[LinuxResource] = []
    relationships: list[
        LinuxRelationship
    ] = []
    metrics: list[LinuxMetric] = []

    process_ids_by_pid: dict[
        int,
        str,
    ] = {}

    start_ticks_by_pid: dict[
        int,
        int | None,
    ] = {}

    # Re-read only the start tick needed for stable IDs. This may disappear
    # after collection, in which case PID-only identity is retained.
    for process in processes:
        stat_text = _read_text(
            PROC / str(process.pid) / "stat",
            maximum_bytes=MAX_STAT_BYTES,
        )

        stat_values = (
            parse_proc_stat(stat_text)
            if stat_text is not None
            else {}
        )

        start_ticks = stat_values.get(
            "start_ticks"
        )

        start_ticks_by_pid[
            process.pid
        ] = start_ticks

        process_ids_by_pid[
            process.pid
        ] = process_resource_id(
            identity.host_id,
            process.pid,
            start_ticks,
        )

    executable_ids: dict[str, str] = {}
    namespace_ids: set[str] = set()
    cgroup_ids: set[str] = set()

    for process in processes:
        resource_id = (
            process_ids_by_pid[
                process.pid
            ]
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.PROCESS
                ),
                name=process.name,
                state=_state_from_code(
                    (
                        process.state or ""
                    )[:1]
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes=(
                    _process_attributes(
                        process
                    )
                ),
                labels={
                    "process.pid": str(
                        process.pid
                    ),
                    "process.name": (
                        process.name
                    ),
                    **(
                        {
                            "user.name": (
                                process.username
                            ),
                        }
                        if process.username
                        else {}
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

        if process.effective_uid is not None:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        user_resource_id(
                            identity.host_id,
                            process.effective_uid,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.RUNS_AS
                    ),
                    observed_at=observed_at,
                    attributes={
                        "identity_type": "user",
                        "effective": True,
                    },
                )
            )

        if process.effective_gid is not None:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        group_resource_id(
                            identity.host_id,
                            process.effective_gid,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.RUNS_AS
                    ),
                    observed_at=observed_at,
                    attributes={
                        "identity_type": "group",
                        "effective": True,
                    },
                )
            )

        if process.executable:
            executable_id = (
                executable_ids.get(
                    process.executable
                )
            )

            if executable_id is None:
                executable_id = (
                    executable_resource_id(
                        identity.host_id,
                        process.executable,
                    )
                )

                executable_ids[
                    process.executable
                ] = executable_id

                resources.append(
                    LinuxResource(
                        resource_id=(
                            executable_id
                        ),
                        kind=(
                            LinuxResourceKind.CONFIGURATION
                        ),
                        name=(
                            Path(
                                process.executable
                            ).name
                            or process.executable
                        ),
                        state=(
                            LinuxState.ACTIVE
                        ),
                        observed_at=(
                            observed_at
                        ),
                        parent_resource_id=(
                            identity.host_id
                        ),
                        attributes={
                            "configuration_type": (
                                "executable"
                            ),
                            "path": (
                                process.executable
                            ),
                        },
                    )
                )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        executable_id
                    ),
                    relationship=(
                        LinuxRelationshipType.EXECUTES
                    ),
                    observed_at=observed_at,
                )
            )

        for namespace in process.namespaces:
            namespace_id = (
                namespace_resource_id(
                    identity.host_id,
                    namespace,
                )
            )

            if namespace_id not in namespace_ids:
                namespace_ids.add(
                    namespace_id
                )

                resources.append(
                    LinuxResource(
                        resource_id=(
                            namespace_id
                        ),
                        kind=(
                            LinuxResourceKind.NAMESPACE
                        ),
                        name=(
                            namespace.identifier
                        ),
                        state=(
                            LinuxState.ACTIVE
                        ),
                        observed_at=(
                            observed_at
                        ),
                        parent_resource_id=(
                            identity.host_id
                        ),
                        attributes={
                            "namespace_type": (
                                namespace.namespace_type
                            ),
                            "inode": (
                                namespace.inode
                            ),
                        },
                    )
                )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        namespace_id
                    ),
                    relationship=(
                        LinuxRelationshipType.BELONGS_TO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "membership_type": (
                            "namespace"
                        ),
                    },
                )
            )

        for cgroup in process.cgroups:
            cgroup_id = cgroup_resource_id(
                identity.host_id,
                cgroup,
            )

            if cgroup_id not in cgroup_ids:
                cgroup_ids.add(
                    cgroup_id
                )

                resources.append(
                    LinuxResource(
                        resource_id=cgroup_id,
                        kind=(
                            LinuxResourceKind.CGROUP
                        ),
                        name=cgroup.path,
                        state=(
                            LinuxState.ACTIVE
                        ),
                        observed_at=(
                            observed_at
                        ),
                        parent_resource_id=(
                            identity.host_id
                        ),
                        attributes={
                            "version": (
                                cgroup.version
                            ),
                            "hierarchy_id": (
                                cgroup.hierarchy_id
                            ),
                            "controllers": (
                                cgroup.controllers
                            ),
                            "path": cgroup.path,
                        },
                    )
                )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        cgroup_id
                    ),
                    relationship=(
                        LinuxRelationshipType.BELONGS_TO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "membership_type": (
                            "cgroup"
                        ),
                    },
                )
            )

        metrics.extend(
            _process_metrics(
                identity.host_id,
                process,
                start_ticks=(
                    start_ticks_by_pid[
                        process.pid
                    ]
                ),
            )
        )

    for process in processes:
        if process.ppid <= 0:
            continue

        child_id = process_ids_by_pid.get(
            process.pid
        )

        parent_id = process_ids_by_pid.get(
            process.ppid
        )

        if (
            child_id is None
            or parent_id is None
        ):
            continue

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    parent_id
                ),
                target_resource_id=(
                    child_id
                ),
                relationship=(
                    LinuxRelationshipType.RUNS
                ),
                observed_at=observed_at,
                attributes={
                    "relationship_role": (
                        "parent_process"
                    ),
                },
            )
        )

    state_counts: defaultdict[
        str,
        int,
    ] = defaultdict(int)

    for process in processes:
        state_counts[
            _state_from_code(
                (
                    process.state or ""
                )[:1]
            ).value
        ] += 1

    metrics.append(
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.processes.total",
            value=float(
                len(processes)
            ),
            unit="{process}",
            timestamp=observed_at,
        )
    )

    for state_name, count in sorted(
        state_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=identity.host_id,
                name=(
                    "system.processes.by_state"
                ),
                value=float(count),
                unit="{process}",
                timestamp=observed_at,
                dimensions={
                    "process.state": state_name,
                },
            )
        )

    if denied:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.PROCESS,
                code="process_permission_denied",
                message=(
                    f"Some process details were not "
                    f"available because access was denied "
                    f"for {denied} process(es)."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "process_count": denied,
                },
            )
        )

    return LinuxProcessesCollection(
        identity=identity,
        processes=tuple(processes),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "visible_pid_count": len(
                visible_pids
            ),
            "collected_process_count": len(
                processes
            ),
            "disappeared_process_count": (
                disappeared
            ),
            "permission_denied_count": (
                denied
            ),
            "clock_ticks_per_second": (
                _CLOCK_TICKS
            ),
            "page_size_bytes": (
                _PAGE_SIZE
            ),
        },
    )


def collect_processes_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect processes through the common domain result."""

    collected = collect_processes_domain(
        identity=identity
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.PROCESS,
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
            "process_count": len(
                collected.processes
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
    "LinuxProcess",
    "LinuxProcessCgroup",
    "LinuxProcessNamespace",
    "LinuxProcessesCollection",
    "cgroup_resource_id",
    "collect_command_line",
    "collect_cpu_affinity",
    "collect_environment_names",
    "collect_file_descriptor_count",
    "collect_namespaces",
    "collect_process",
    "collect_processes_domain",
    "collect_processes_result",
    "executable_resource_id",
    "namespace_resource_id",
    "parse_cgroups",
    "parse_id_quadruple",
    "parse_proc_io",
    "parse_proc_stat",
    "parse_status",
    "process_resource_id",
    "redact_command_arguments",
    "visible_process_ids",
]
