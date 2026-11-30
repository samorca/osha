"""
Linux service inventory and telemetry collector.

Primary coverage for systemd hosts:

- loaded service units
- active, inactive, activating, deactivating, and failed states
- unit-file enablement state
- main and control process IDs
- service result and exit status
- restart count
- unit fragment and drop-in paths
- execution commands
- user and group identity
- dependency relationships
- cgroup path and resource limits
- startup and failure timestamps
- service-to-process relationships
- service health and count metrics

Fallback coverage:

When systemd is unavailable, the collector discovers legacy init scripts
under /etc/init.d and emits inventory-only service resources.

Security boundary:

This collector does not retain:

- environment variable values
- Environment= directives
- EnvironmentFile contents
- credentials passed to services
- systemd credential contents
- private unit-file content

ExecStart and related command lines are retained only after applying the
same targeted argument redaction used by the process collector.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .processes import (
    process_resource_id,
    redact_command_arguments,
)
from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxMetric,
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

SYSTEMCTL_COMMAND_TIMEOUT = 30.0
MAX_COMMAND_OUTPUT_BYTES = 32 * 1024 * 1024
MAX_SERVICES = 100_000
MAX_DEPENDENCIES_PER_SERVICE = 10_000
MAX_EXEC_COMMAND_LENGTH = 64 * 1024

INIT_DIRECTORIES = (
    Path("/etc/init.d"),
    Path("/etc/rc.d/init.d"),
)

_SERVICE_SUFFIX = ".service"


# ---------------------------------------------------------------------------
# systemd properties
# ---------------------------------------------------------------------------

_SYSTEMD_PROPERTIES = (
    "Id",
    "Names",
    "Description",
    "LoadState",
    "ActiveState",
    "SubState",
    "UnitFileState",
    "UnitFilePreset",
    "Result",
    "MainPID",
    "ControlPID",
    "ExecMainPID",
    "ExecMainCode",
    "ExecMainStatus",
    "NRestarts",
    "Type",
    "User",
    "Group",
    "DynamicUser",
    "Slice",
    "ControlGroup",
    "FragmentPath",
    "SourcePath",
    "DropInPaths",
    "WorkingDirectory",
    "RootDirectory",
    "Restart",
    "OOMPolicy",
    "MemoryCurrent",
    "MemoryPeak",
    "MemoryMax",
    "MemoryHigh",
    "TasksCurrent",
    "TasksMax",
    "CPUUsageNSec",
    "CPUQuotaPerSecUSec",
    "IOReadBytes",
    "IOWriteBytes",
    "IPIngressBytes",
    "IPEgressBytes",
    "LimitNOFILE",
    "LimitNPROC",
    "LimitCORE",
    "NoNewPrivileges",
    "PrivateTmp",
    "PrivateDevices",
    "ProtectSystem",
    "ProtectHome",
    "ProtectKernelTunables",
    "ProtectKernelModules",
    "ProtectControlGroups",
    "RestrictSUIDSGID",
    "LockPersonality",
    "CapabilityBoundingSet",
    "AmbientCapabilities",
    "SystemCallFilter",
    "ExecStart",
    "ExecStartPre",
    "ExecStartPost",
    "ExecReload",
    "ExecStop",
    "ExecStopPost",
    "Requires",
    "Wants",
    "Requisite",
    "BindsTo",
    "PartOf",
    "ConsistsOf",
    "Conflicts",
    "Before",
    "After",
    "TriggeredBy",
    "Triggers",
    "ActiveEnterTimestampUSec",
    "ActiveExitTimestampUSec",
    "InactiveEnterTimestampUSec",
    "InactiveExitTimestampUSec",
    "StateChangeTimestampUSec",
    "ConditionResult",
    "AssertResult",
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxServiceDependency:
    """One systemd unit dependency."""

    relationship: str
    unit: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxService:
    """Detailed Linux service observation."""

    name: str
    description: str | None = None

    load_state: str | None = None
    active_state: str | None = None
    sub_state: str | None = None
    enabled_state: str | None = None
    preset_state: str | None = None
    result: str | None = None

    service_type: str | None = None
    restart_policy: str | None = None
    restart_count: int | None = None

    main_pid: int | None = None
    control_pid: int | None = None
    exec_main_pid: int | None = None
    exec_main_code: int | None = None
    exec_main_status: int | None = None

    user: str | None = None
    group: str | None = None
    dynamic_user: bool | None = None

    slice_name: str | None = None
    control_group: str | None = None

    fragment_path: str | None = None
    source_path: str | None = None
    drop_in_paths: tuple[str, ...] = ()
    working_directory: str | None = None
    root_directory: str | None = None

    exec_start: tuple[str, ...] = ()
    exec_start_pre: tuple[str, ...] = ()
    exec_start_post: tuple[str, ...] = ()
    exec_reload: tuple[str, ...] = ()
    exec_stop: tuple[str, ...] = ()
    exec_stop_post: tuple[str, ...] = ()

    dependencies: tuple[
        LinuxServiceDependency,
        ...
    ] = ()

    active_entered_at: datetime | None = None
    active_exited_at: datetime | None = None
    inactive_entered_at: datetime | None = None
    inactive_exited_at: datetime | None = None
    state_changed_at: datetime | None = None

    memory_current_bytes: int | None = None
    memory_peak_bytes: int | None = None
    memory_max_bytes: int | None = None
    memory_high_bytes: int | None = None
    tasks_current: int | None = None
    tasks_max: int | None = None
    cpu_usage_seconds: float | None = None
    cpu_quota_seconds: float | None = None
    io_read_bytes: int | None = None
    io_write_bytes: int | None = None
    network_ingress_bytes: int | None = None
    network_egress_bytes: int | None = None

    limit_nofile: int | None = None
    limit_nproc: int | None = None
    limit_core_bytes: int | None = None

    no_new_privileges: bool | None = None
    private_tmp: bool | None = None
    private_devices: bool | None = None
    protect_system: str | None = None
    protect_home: str | None = None
    protect_kernel_tunables: bool | None = None
    protect_kernel_modules: bool | None = None
    protect_control_groups: bool | None = None
    restrict_suid_sgid: bool | None = None
    lock_personality: bool | None = None

    capability_bounding_set: tuple[str, ...] = ()
    ambient_capabilities: tuple[str, ...] = ()
    system_call_filter: tuple[str, ...] = ()

    oom_policy: str | None = None
    condition_result: bool | None = None
    assert_result: bool | None = None

    legacy_init: bool = False
    observed_at: datetime = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxServicesCollection:
    """Detailed service-domain collection."""

    identity: LinuxSystemIdentity
    services: tuple[LinuxService, ...] = ()
    resources: tuple[LinuxResource, ...] = ()
    relationships: tuple[LinuxRelationship, ...] = ()
    metrics: tuple[LinuxMetric, ...] = ()
    issues: tuple[LinuxCollectorIssue, ...] = ()
    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "services",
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
# Helpers
# ---------------------------------------------------------------------------

def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(
        value
    ).strip()

    return text if text else None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse a systemd numeric property."""

    text = _optional_text(
        value
    )

    if (
        text is None
        or text in {
            "[not set]",
            "infinity",
            "max",
        }
    ):
        return None

    try:
        return int(
            text,
            10,
        )
    except ValueError:
        return None


def _safe_bool(
    value: Any,
) -> bool | None:
    """Parse a systemd boolean property."""

    text = _optional_text(
        value
    )

    if text is None:
        return None

    normalized = text.lower()

    if normalized in {
        "yes",
        "true",
        "1",
    }:
        return True

    if normalized in {
        "no",
        "false",
        "0",
    }:
        return False

    return None


def _systemd_timestamp(
    value: Any,
) -> datetime | None:
    """Parse systemd microseconds-since-epoch timestamp."""

    numeric = _safe_int(
        value
    )

    if not numeric or numeric <= 0:
        return None

    try:
        return datetime.fromtimestamp(
            numeric / 1_000_000,
            tz=timezone.utc,
        )
    except (
        OSError,
        OverflowError,
        ValueError,
    ):
        return None


def _space_list(
    value: Any,
    *,
    maximum_items: int = 100_000,
) -> tuple[str, ...]:
    """Parse a systemd property containing space-separated values."""

    text = _optional_text(
        value
    )

    if text is None:
        return ()

    return tuple(
        dict.fromkeys(
            item
            for item
            in text.split()
            if item
        )
    )[
        :maximum_items
    ]


def _stable_digest(
    value: str,
) -> str:
    """Return short stable SHA-256 digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


def service_resource_id(
    host_id: str,
    service_name: str,
) -> str:
    """Build stable service resource ID."""

    return (
        f"{host_id}/service/"
        f"{_stable_digest(service_name)}"
    )


def cgroup_reference_id(
    host_id: str,
    cgroup_path: str,
) -> str:
    """Build a stable cgroup-v2-style reference."""

    return (
        f"{host_id}/cgroup/"
        f"{_stable_digest('2||' + cgroup_path)}"
    )


def _run_command(
    arguments: Sequence[str],
    *,
    timeout: float = SYSTEMCTL_COMMAND_TIMEOUT,
) -> tuple[int, str]:
    """Run a bounded read-only command."""

    executable = shutil.which(
        arguments[0]
    )

    if executable is None:
        return (
            127,
            "",
        )

    try:
        completed = subprocess.run(
            (
                executable,
                *arguments[1:],
            ),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            env={
                "PATH": os.environ.get(
                    "PATH",
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
                "SYSTEMD_COLORS": "0",
                "SYSTEMD_PAGER": "",
            },
        )
    except subprocess.TimeoutExpired:
        return (
            124,
            "",
        )
    except OSError:
        return (
            126,
            "",
        )

    output = completed.stdout[
        :MAX_COMMAND_OUTPUT_BYTES
    ].decode(
        "utf-8",
        errors="replace",
    )

    return (
        completed.returncode,
        output,
    )


# ---------------------------------------------------------------------------
# systemd discovery
# ---------------------------------------------------------------------------

def systemd_available() -> bool:
    """Return whether systemctl and a systemd runtime are available."""

    if shutil.which(
        "systemctl"
    ) is None:
        return False

    if Path(
        "/run/systemd/system"
    ).exists():
        return True

    code, output = _run_command(
        (
            "systemctl",
            "is-system-running",
        ),
        timeout=5.0,
    )

    return (
        code in {
            0,
            1,
        }
        or bool(
            output.strip()
        )
    )


def list_systemd_service_names() -> tuple[str, ...]:
    """List loaded and installed systemd service names."""

    names: set[str] = set()

    _code, output = _run_command(
        (
            "systemctl",
            "list-units",
            "--type=service",
            "--all",
            "--no-legend",
            "--no-pager",
            "--plain",
        )
    )

    for line in output.splitlines():
        stripped = line.strip()

        if not stripped:
            continue

        # A failed unit can be prefixed by a bullet-like status marker.
        parts = stripped.lstrip(
            "●* "
        ).split()

        if (
            parts
            and parts[0].endswith(
                _SERVICE_SUFFIX
            )
        ):
            names.add(
                parts[0]
            )

    _code, output = _run_command(
        (
            "systemctl",
            "list-unit-files",
            "--type=service",
            "--no-legend",
            "--no-pager",
        )
    )

    for line in output.splitlines():
        parts = line.split()

        if (
            parts
            and parts[0].endswith(
                _SERVICE_SUFFIX
            )
        ):
            names.add(
                parts[0]
            )

    return tuple(
        sorted(names)
    )[
        :MAX_SERVICES
    ]


def show_systemd_service(
    name: str,
) -> Mapping[str, str]:
    """Read selected properties for one systemd service."""

    arguments = [
        "systemctl",
        "show",
        name,
        "--no-pager",
    ]

    for property_name in _SYSTEMD_PROPERTIES:
        arguments.append(
            "--property="
            + property_name
        )

    _code, output = _run_command(
        tuple(arguments)
    )

    properties: dict[str, str] = {}

    for line in output.splitlines():
        if "=" not in line:
            continue

        key, value = line.split(
            "=",
            1,
        )

        properties[
            key.strip()
        ] = value.strip()

    return MappingProxyType(
        properties
    )


# ---------------------------------------------------------------------------
# Exec command parsing
# ---------------------------------------------------------------------------

_EXEC_PATH = re.compile(
    r"(?:^|;)\s*path=([^ ;}]+)"
)

_EXEC_ARGV = re.compile(
    r"(?:^|;)\s*argv\[\]=([^;}]+)"
)


def _redact_exec_text(
    value: str,
) -> str:
    """Redact recognized secret-bearing values from one Exec property."""

    # systemctl show formats ExecStart as structured text rather than a plain
    # shell command. Extract argv when available and apply process redaction.
    match = _EXEC_ARGV.search(
        value
    )

    if match is not None:
        arguments = tuple(
            match.group(1).strip().split()
        )

        redacted = redact_command_arguments(
            arguments
        )

        return " ".join(
            redacted
        )[
            :MAX_EXEC_COMMAND_LENGTH
        ]

    # Fall back to the executable path only rather than retaining unknown
    # structured text that could include arguments.
    match = _EXEC_PATH.search(
        value
    )

    if match is not None:
        return match.group(1)[
            :MAX_EXEC_COMMAND_LENGTH
        ]

    return value[
        :MAX_EXEC_COMMAND_LENGTH
    ]


def parse_exec_property(
    value: Any,
) -> tuple[str, ...]:
    """Parse and redact a systemd Exec* property."""

    text = _optional_text(
        value
    )

    if text is None:
        return ()

    # Multiple command structures are commonly separated by "} {".
    chunks = re.split(
        r"}\s*{",
        text.strip(
            "{} "
        ),
    )

    output: list[str] = []

    for chunk in chunks:
        redacted = _redact_exec_text(
            chunk
        )

        if redacted:
            output.append(
                redacted
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------

_DEPENDENCY_PROPERTIES = (
    "Requires",
    "Wants",
    "Requisite",
    "BindsTo",
    "PartOf",
    "ConsistsOf",
    "Conflicts",
    "Before",
    "After",
    "TriggeredBy",
    "Triggers",
)


def parse_dependencies(
    properties: Mapping[str, str],
) -> tuple[
    LinuxServiceDependency,
    ...
]:
    """Parse systemd dependency properties."""

    output: list[
        LinuxServiceDependency
    ] = []

    seen: set[
        tuple[str, str]
    ] = set()

    for property_name in _DEPENDENCY_PROPERTIES:
        for unit in _space_list(
            properties.get(
                property_name
            ),
            maximum_items=(
                MAX_DEPENDENCIES_PER_SERVICE
            ),
        ):
            key = (
                property_name,
                unit,
            )

            if key in seen:
                continue

            seen.add(key)

            output.append(
                LinuxServiceDependency(
                    relationship=(
                        property_name
                    ),
                    unit=unit,
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Property conversion
# ---------------------------------------------------------------------------

def _finite_systemd_limit(
    value: Any,
) -> int | None:
    """Parse a finite systemd limit."""

    numeric = _safe_int(
        value
    )

    # systemd commonly prints UINT64_MAX-like values for infinity.
    if (
        numeric is None
        or numeric < 0
        or numeric
        >= 2**63
    ):
        return None

    return numeric


def service_from_properties(
    requested_name: str,
    properties: Mapping[str, str],
    *,
    observed_at: datetime,
) -> LinuxService:
    """Convert systemd properties into one service observation."""

    name = (
        _optional_text(
            properties.get("Id")
        )
        or requested_name
    )

    cpu_nanoseconds = _safe_int(
        properties.get(
            "CPUUsageNSec"
        )
    )

    cpu_quota_microseconds = _safe_int(
        properties.get(
            "CPUQuotaPerSecUSec"
        )
    )

    return LinuxService(
        name=name,
        description=_optional_text(
            properties.get(
                "Description"
            )
        ),
        load_state=_optional_text(
            properties.get(
                "LoadState"
            )
        ),
        active_state=_optional_text(
            properties.get(
                "ActiveState"
            )
        ),
        sub_state=_optional_text(
            properties.get(
                "SubState"
            )
        ),
        enabled_state=_optional_text(
            properties.get(
                "UnitFileState"
            )
        ),
        preset_state=_optional_text(
            properties.get(
                "UnitFilePreset"
            )
        ),
        result=_optional_text(
            properties.get(
                "Result"
            )
        ),
        service_type=_optional_text(
            properties.get(
                "Type"
            )
        ),
        restart_policy=_optional_text(
            properties.get(
                "Restart"
            )
        ),
        restart_count=_safe_int(
            properties.get(
                "NRestarts"
            )
        ),
        main_pid=_safe_int(
            properties.get(
                "MainPID"
            )
        ),
        control_pid=_safe_int(
            properties.get(
                "ControlPID"
            )
        ),
        exec_main_pid=_safe_int(
            properties.get(
                "ExecMainPID"
            )
        ),
        exec_main_code=_safe_int(
            properties.get(
                "ExecMainCode"
            )
        ),
        exec_main_status=_safe_int(
            properties.get(
                "ExecMainStatus"
            )
        ),
        user=_optional_text(
            properties.get(
                "User"
            )
        ),
        group=_optional_text(
            properties.get(
                "Group"
            )
        ),
        dynamic_user=_safe_bool(
            properties.get(
                "DynamicUser"
            )
        ),
        slice_name=_optional_text(
            properties.get(
                "Slice"
            )
        ),
        control_group=_optional_text(
            properties.get(
                "ControlGroup"
            )
        ),
        fragment_path=_optional_text(
            properties.get(
                "FragmentPath"
            )
        ),
        source_path=_optional_text(
            properties.get(
                "SourcePath"
            )
        ),
        drop_in_paths=_space_list(
            properties.get(
                "DropInPaths"
            )
        ),
        working_directory=_optional_text(
            properties.get(
                "WorkingDirectory"
            )
        ),
        root_directory=_optional_text(
            properties.get(
                "RootDirectory"
            )
        ),
        exec_start=parse_exec_property(
            properties.get(
                "ExecStart"
            )
        ),
        exec_start_pre=parse_exec_property(
            properties.get(
                "ExecStartPre"
            )
        ),
        exec_start_post=parse_exec_property(
            properties.get(
                "ExecStartPost"
            )
        ),
        exec_reload=parse_exec_property(
            properties.get(
                "ExecReload"
            )
        ),
        exec_stop=parse_exec_property(
            properties.get(
                "ExecStop"
            )
        ),
        exec_stop_post=parse_exec_property(
            properties.get(
                "ExecStopPost"
            )
        ),
        dependencies=(
            parse_dependencies(
                properties
            )
        ),
        active_entered_at=(
            _systemd_timestamp(
                properties.get(
                    "ActiveEnterTimestampUSec"
                )
            )
        ),
        active_exited_at=(
            _systemd_timestamp(
                properties.get(
                    "ActiveExitTimestampUSec"
                )
            )
        ),
        inactive_entered_at=(
            _systemd_timestamp(
                properties.get(
                    "InactiveEnterTimestampUSec"
                )
            )
        ),
        inactive_exited_at=(
            _systemd_timestamp(
                properties.get(
                    "InactiveExitTimestampUSec"
                )
            )
        ),
        state_changed_at=(
            _systemd_timestamp(
                properties.get(
                    "StateChangeTimestampUSec"
                )
            )
        ),
        memory_current_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "MemoryCurrent"
                )
            )
        ),
        memory_peak_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "MemoryPeak"
                )
            )
        ),
        memory_max_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "MemoryMax"
                )
            )
        ),
        memory_high_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "MemoryHigh"
                )
            )
        ),
        tasks_current=(
            _finite_systemd_limit(
                properties.get(
                    "TasksCurrent"
                )
            )
        ),
        tasks_max=(
            _finite_systemd_limit(
                properties.get(
                    "TasksMax"
                )
            )
        ),
        cpu_usage_seconds=(
            cpu_nanoseconds
            / 1_000_000_000
            if cpu_nanoseconds
            is not None
            else None
        ),
        cpu_quota_seconds=(
            cpu_quota_microseconds
            / 1_000_000
            if cpu_quota_microseconds
            is not None
            else None
        ),
        io_read_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "IOReadBytes"
                )
            )
        ),
        io_write_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "IOWriteBytes"
                )
            )
        ),
        network_ingress_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "IPIngressBytes"
                )
            )
        ),
        network_egress_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "IPEgressBytes"
                )
            )
        ),
        limit_nofile=(
            _finite_systemd_limit(
                properties.get(
                    "LimitNOFILE"
                )
            )
        ),
        limit_nproc=(
            _finite_systemd_limit(
                properties.get(
                    "LimitNPROC"
                )
            )
        ),
        limit_core_bytes=(
            _finite_systemd_limit(
                properties.get(
                    "LimitCORE"
                )
            )
        ),
        no_new_privileges=(
            _safe_bool(
                properties.get(
                    "NoNewPrivileges"
                )
            )
        ),
        private_tmp=_safe_bool(
            properties.get(
                "PrivateTmp"
            )
        ),
        private_devices=_safe_bool(
            properties.get(
                "PrivateDevices"
            )
        ),
        protect_system=_optional_text(
            properties.get(
                "ProtectSystem"
            )
        ),
        protect_home=_optional_text(
            properties.get(
                "ProtectHome"
            )
        ),
        protect_kernel_tunables=(
            _safe_bool(
                properties.get(
                    "ProtectKernelTunables"
                )
            )
        ),
        protect_kernel_modules=(
            _safe_bool(
                properties.get(
                    "ProtectKernelModules"
                )
            )
        ),
        protect_control_groups=(
            _safe_bool(
                properties.get(
                    "ProtectControlGroups"
                )
            )
        ),
        restrict_suid_sgid=(
            _safe_bool(
                properties.get(
                    "RestrictSUIDSGID"
                )
            )
        ),
        lock_personality=(
            _safe_bool(
                properties.get(
                    "LockPersonality"
                )
            )
        ),
        capability_bounding_set=(
            _space_list(
                properties.get(
                    "CapabilityBoundingSet"
                )
            )
        ),
        ambient_capabilities=(
            _space_list(
                properties.get(
                    "AmbientCapabilities"
                )
            )
        ),
        system_call_filter=(
            _space_list(
                properties.get(
                    "SystemCallFilter"
                )
            )
        ),
        oom_policy=_optional_text(
            properties.get(
                "OOMPolicy"
            )
        ),
        condition_result=_safe_bool(
            properties.get(
                "ConditionResult"
            )
        ),
        assert_result=_safe_bool(
            properties.get(
                "AssertResult"
            )
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Legacy init fallback
# ---------------------------------------------------------------------------

def collect_legacy_init_services(
    *,
    observed_at: datetime,
) -> tuple[LinuxService, ...]:
    """Discover executable legacy init scripts."""

    services: dict[
        str,
        LinuxService,
    ] = {}

    for directory in INIT_DIRECTORIES:
        try:
            entries = tuple(
                directory.iterdir()
            )
        except (
            FileNotFoundError,
            PermissionError,
            OSError,
        ):
            continue

        for path in entries:
            try:
                metadata = path.stat()
            except (
                FileNotFoundError,
                PermissionError,
                OSError,
            ):
                continue

            if (
                not stat_is_regular(
                    metadata.st_mode
                )
                or not (
                    metadata.st_mode
                    & (
                        0o100
                        | 0o010
                        | 0o001
                    )
                )
            ):
                continue

            name = path.name

            services[name] = LinuxService(
                name=name,
                description=(
                    "Legacy init service "
                    + name
                ),
                load_state="loaded",
                active_state="unknown",
                sub_state="unknown",
                enabled_state="unknown",
                source_path=str(path),
                exec_start=(
                    str(path) + " start",
                ),
                exec_stop=(
                    str(path) + " stop",
                ),
                legacy_init=True,
                observed_at=observed_at,
            )

    return tuple(
        sorted(
            services.values(),
            key=lambda item: item.name,
        )
    )


def stat_is_regular(
    mode: int,
) -> bool:
    """Return whether mode represents a regular file."""

    import stat

    return stat.S_ISREG(
        mode
    )


# ---------------------------------------------------------------------------
# State and metrics
# ---------------------------------------------------------------------------

def _resource_state(
    service: LinuxService,
) -> LinuxState:
    """Map service state."""

    active_state = (
        service.active_state
        or ""
    ).lower()

    sub_state = (
        service.sub_state
        or ""
    ).lower()

    result = (
        service.result
        or ""
    ).lower()

    if (
        active_state == "failed"
        or sub_state == "failed"
        or result
        not in {
            "",
            "success",
        }
    ):
        return LinuxState.FAILED

    if active_state == "active":
        return LinuxState.ACTIVE

    if active_state in {
        "activating",
        "deactivating",
        "reloading",
    }:
        return LinuxState.WAITING

    if active_state == "inactive":
        return LinuxState.INACTIVE

    return LinuxState.UNKNOWN


def _service_metrics(
    host_id: str,
    service: LinuxService,
) -> tuple[LinuxMetric, ...]:
    """Build service metrics."""

    resource_id = service_resource_id(
        host_id,
        service.name,
    )

    values = (
        (
            "service.restarts",
            service.restart_count,
            "{restart}",
        ),
        (
            "service.memory.current",
            service.memory_current_bytes,
            "By",
        ),
        (
            "service.memory.peak",
            service.memory_peak_bytes,
            "By",
        ),
        (
            "service.tasks.current",
            service.tasks_current,
            "{task}",
        ),
        (
            "service.cpu.time",
            service.cpu_usage_seconds,
            "s",
        ),
        (
            "service.io.read",
            service.io_read_bytes,
            "By",
        ),
        (
            "service.io.write",
            service.io_write_bytes,
            "By",
        ),
        (
            "service.network.received",
            service.network_ingress_bytes,
            "By",
        ),
        (
            "service.network.sent",
            service.network_egress_bytes,
            "By",
        ),
    )

    return tuple(
        LinuxMetric(
            resource_id=resource_id,
            name=name,
            value=float(value),
            unit=unit,
            timestamp=service.observed_at,
            dimensions={
                "service.name": (
                    service.name
                ),
            },
        )
        for name, value, unit
        in values
        if value is not None
    )


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_services_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxServicesCollection:
    """Collect Linux service inventory and telemetry."""

    observed_at = utc_now()
    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    if systemd_available():
        service_names = (
            list_systemd_service_names()
        )

        services: list[
            LinuxService
        ] = []

        for service_name in service_names:
            properties = show_systemd_service(
                service_name
            )

            if not properties:
                issues.append(
                    LinuxCollectorIssue(
                        domain=LinuxDomain.SERVICE,
                        code=(
                            "service_properties_unavailable"
                        ),
                        message=(
                            f"Properties were unavailable "
                            f"for service {service_name!r}."
                        ),
                        severity=(
                            LinuxCollectorIssueSeverity.INFO
                        ),
                        observed_at=observed_at,
                        attributes={
                            "service.name": (
                                service_name
                            ),
                        },
                    )
                )
                continue

            services.append(
                service_from_properties(
                    service_name,
                    properties,
                    observed_at=(
                        observed_at
                    ),
                )
            )

        source = "systemd"

    else:
        services = list(
            collect_legacy_init_services(
                observed_at=observed_at
            )
        )

        source = "legacy_init"

        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SERVICE,
                code="systemd_unavailable",
                message=(
                    "systemd service state was unavailable; "
                    "legacy init-script inventory was used."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    services.sort(
        key=lambda item: item.name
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

    service_names = {
        service.name
        for service in services
    }

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    for service in services:
        resource_id = service_resource_id(
            identity.host_id,
            service.name,
        )

        state = _resource_state(
            service
        )

        attributes = {
            "description": (
                service.description
            ),
            "load_state": (
                service.load_state
            ),
            "active_state": (
                service.active_state
            ),
            "sub_state": service.sub_state,
            "enabled_state": (
                service.enabled_state
            ),
            "preset_state": (
                service.preset_state
            ),
            "result": service.result,
            "service_type": (
                service.service_type
            ),
            "restart_policy": (
                service.restart_policy
            ),
            "restart_count": (
                service.restart_count
            ),
            "main_pid": service.main_pid,
            "control_pid": (
                service.control_pid
            ),
            "exec_main_pid": (
                service.exec_main_pid
            ),
            "exec_main_code": (
                service.exec_main_code
            ),
            "exec_main_status": (
                service.exec_main_status
            ),
            "user": service.user,
            "group": service.group,
            "dynamic_user": (
                service.dynamic_user
            ),
            "slice": service.slice_name,
            "control_group": (
                service.control_group
            ),
            "fragment_path": (
                service.fragment_path
            ),
            "source_path": (
                service.source_path
            ),
            "drop_in_paths": (
                service.drop_in_paths
            ),
            "working_directory": (
                service.working_directory
            ),
            "root_directory": (
                service.root_directory
            ),
            "exec_start": (
                service.exec_start
            ),
            "exec_start_pre": (
                service.exec_start_pre
            ),
            "exec_start_post": (
                service.exec_start_post
            ),
            "exec_reload": (
                service.exec_reload
            ),
            "exec_stop": (
                service.exec_stop
            ),
            "exec_stop_post": (
                service.exec_stop_post
            ),
            "active_entered_at": (
                service.active_entered_at
            ),
            "active_exited_at": (
                service.active_exited_at
            ),
            "inactive_entered_at": (
                service.inactive_entered_at
            ),
            "inactive_exited_at": (
                service.inactive_exited_at
            ),
            "state_changed_at": (
                service.state_changed_at
            ),
            "memory_current_bytes": (
                service.memory_current_bytes
            ),
            "memory_peak_bytes": (
                service.memory_peak_bytes
            ),
            "memory_max_bytes": (
                service.memory_max_bytes
            ),
            "memory_high_bytes": (
                service.memory_high_bytes
            ),
            "tasks_current": (
                service.tasks_current
            ),
            "tasks_max": service.tasks_max,
            "cpu_usage_seconds": (
                service.cpu_usage_seconds
            ),
            "cpu_quota_seconds": (
                service.cpu_quota_seconds
            ),
            "io_read_bytes": (
                service.io_read_bytes
            ),
            "io_write_bytes": (
                service.io_write_bytes
            ),
            "network_ingress_bytes": (
                service.network_ingress_bytes
            ),
            "network_egress_bytes": (
                service.network_egress_bytes
            ),
            "limit_nofile": (
                service.limit_nofile
            ),
            "limit_nproc": (
                service.limit_nproc
            ),
            "limit_core_bytes": (
                service.limit_core_bytes
            ),
            "no_new_privileges": (
                service.no_new_privileges
            ),
            "private_tmp": (
                service.private_tmp
            ),
            "private_devices": (
                service.private_devices
            ),
            "protect_system": (
                service.protect_system
            ),
            "protect_home": (
                service.protect_home
            ),
            "protect_kernel_tunables": (
                service.protect_kernel_tunables
            ),
            "protect_kernel_modules": (
                service.protect_kernel_modules
            ),
            "protect_control_groups": (
                service.protect_control_groups
            ),
            "restrict_suid_sgid": (
                service.restrict_suid_sgid
            ),
            "lock_personality": (
                service.lock_personality
            ),
            "capability_bounding_set": (
                service.capability_bounding_set
            ),
            "ambient_capabilities": (
                service.ambient_capabilities
            ),
            "system_call_filter": (
                service.system_call_filter
            ),
            "oom_policy": (
                service.oom_policy
            ),
            "condition_result": (
                service.condition_result
            ),
            "assert_result": (
                service.assert_result
            ),
            "legacy_init": (
                service.legacy_init
            ),
        }

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.SERVICE
                ),
                name=service.name,
                state=state,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    key: value
                    for key, value
                    in attributes.items()
                    if value is not None
                },
                labels={
                    "service.name": (
                        service.name
                    ),
                    "service.manager": source,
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

        process_ids = tuple(
            dict.fromkeys(
                pid
                for pid
                in (
                    service.main_pid,
                    service.control_pid,
                    service.exec_main_pid,
                )
                if (
                    pid is not None
                    and pid > 0
                )
            )
        )

        for pid in process_ids:
            target_process_id = (
                process_resource_ids.get(
                    pid
                )
                or process_resource_id(
                    identity.host_id,
                    pid,
                )
            )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        target_process_id
                    ),
                    relationship=(
                        LinuxRelationshipType.RUNS
                    ),
                    observed_at=observed_at,
                    attributes={
                        "process.pid": pid,
                        "main": (
                            pid
                            == service.main_pid
                            or pid
                            == service.exec_main_pid
                        ),
                        "control": (
                            pid
                            == service.control_pid
                        ),
                    },
                )
            )

        if service.control_group:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        cgroup_reference_id(
                            identity.host_id,
                            service.control_group,
                        )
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

        for dependency in (
            service.dependencies
        ):
            if not dependency.unit.endswith(
                _SERVICE_SUFFIX
            ):
                continue

            target_id = service_resource_id(
                identity.host_id,
                dependency.unit,
            )

            relationship_name = (
                dependency.relationship
            )

            if relationship_name in {
                "PartOf",
                "ConsistsOf",
            }:
                relationship_type = (
                    LinuxRelationshipType.BELONGS_TO
                )

            elif relationship_name in {
                "Before",
                "After",
            }:
                # Ordering is not necessarily a runtime dependency. Preserve
                # it as a generic relationship through attributes, but use
                # DEPENDS_ON only for strong dependency properties.
                relationship_type = (
                    LinuxRelationshipType.USES
                )

            elif relationship_name == "Conflicts":
                relationship_type = (
                    LinuxRelationshipType.USES
                )

            else:
                relationship_type = (
                    LinuxRelationshipType.DEPENDS_ON
                )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        target_id
                    ),
                    relationship=(
                        relationship_type
                    ),
                    observed_at=observed_at,
                    attributes={
                        "systemd.relationship": (
                            relationship_name
                        ),
                        "target_observed": (
                            dependency.unit
                            in service_names
                        ),
                    },
                )
            )

        metrics.extend(
            _service_metrics(
                identity.host_id,
                service,
            )
        )

    state_counts = Counter(
        _resource_state(
            service
        ).value
        for service
        in services
    )

    enabled_count = sum(
        1
        for service
        in services
        if (
            service.enabled_state
            or ""
        ).lower()
        in {
            "enabled",
            "enabled-runtime",
            "linked",
            "linked-runtime",
            "alias",
        }
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.services.total"
                ),
                value=float(
                    len(services)
                ),
                unit="{service}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.services.enabled"
                ),
                value=float(
                    enabled_count
                ),
                unit="{service}",
                timestamp=observed_at,
            ),
        )
    )

    for state_name, count in sorted(
        state_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.services.by_state"
                ),
                value=float(count),
                unit="{service}",
                timestamp=observed_at,
                dimensions={
                    "service.state": state_name,
                },
            )
        )

    failed_services = tuple(
        service.name
        for service
        in services
        if _resource_state(
            service
        )
        == LinuxState.FAILED
    )

    if failed_services:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SERVICE,
                code="services_failed",
                message=(
                    f"{len(failed_services)} service(s) "
                    "are in a failed state."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "failed_services": (
                        failed_services[:1000]
                    ),
                    "failed_service_count": (
                        len(
                            failed_services
                        )
                    ),
                },
            )
        )

    return LinuxServicesCollection(
        identity=identity,
        services=tuple(services),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "service_manager": source,
            "service_count": len(
                services
            ),
            "failed_service_count": len(
                failed_services
            ),
            "enabled_service_count": (
                enabled_count
            ),
        },
    )


def collect_services_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxCollectionResult:
    """Collect services through the common domain contract."""

    collected = collect_services_domain(
        identity=identity,
        process_resource_ids=(
            process_resource_ids
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.SERVICE,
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
    "LinuxService",
    "LinuxServiceDependency",
    "LinuxServicesCollection",
    "cgroup_reference_id",
    "collect_legacy_init_services",
    "collect_services_domain",
    "collect_services_result",
    "list_systemd_service_names",
    "parse_dependencies",
    "parse_exec_property",
    "service_from_properties",
    "service_resource_id",
    "show_systemd_service",
    "systemd_available",
]
