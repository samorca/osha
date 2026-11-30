"""
Linux system inventory collector.

This module establishes the base host identity and collects:

- hostname and fully qualified domain name
- machine ID and boot ID
- operating-system distribution metadata
- kernel name, release, version, architecture, and command line
- boot time and uptime
- CPU inventory and topology
- memory and swap inventory
- huge-page configuration
- virtualization and container hints
- DMI/SMBIOS manufacturer, product, serial, and UUID metadata
- clock and timezone information
- system-level inventory metrics

Data sources are read in this order where appropriate:

- Python platform and os interfaces
- /etc/os-release
- /proc
- /sys
- optional command output for non-critical enrichment

Security boundary:

This collector does not read arbitrary files, credentials, process
environments, private keys, authentication tokens, or user content.

Kernel command-line content is filtered before retention because boot
parameters can occasionally contain credential-like values.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import socket
import time
from collections.abc import Mapping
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


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

PROC_UPTIME = Path("/proc/uptime")
PROC_CPUINFO = Path("/proc/cpuinfo")
PROC_MEMINFO = Path("/proc/meminfo")
PROC_CMDLINE = Path("/proc/cmdline")
PROC_STAT = Path("/proc/stat")
PROC_ONE_CGROUP = Path("/proc/1/cgroup")

ETC_OS_RELEASE = Path("/etc/os-release")
USR_LIB_OS_RELEASE = Path("/usr/lib/os-release")
ETC_MACHINE_ID = Path("/etc/machine-id")
DBUS_MACHINE_ID = Path("/var/lib/dbus/machine-id")
ETC_TIMEZONE = Path("/etc/timezone")

SYS_BOOT_ID = Path("/proc/sys/kernel/random/boot_id")
SYS_DMI = Path("/sys/class/dmi/id")
SYS_HYPERVISOR_TYPE = Path("/sys/hypervisor/type")
SYS_CPU = Path("/sys/devices/system/cpu")


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_TEXT_FILE_BYTES = 1024 * 1024
MAX_KERNEL_CMDLINE_BYTES = 64 * 1024
MAX_CPUINFO_BYTES = 8 * 1024 * 1024
MAX_MEMINFO_BYTES = 1024 * 1024


# ---------------------------------------------------------------------------
# Sensitive command-line filtering
# ---------------------------------------------------------------------------

_SENSITIVE_COMMAND_LINE_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|pwd|secret|token|credential|"
    r"access[_-]?key|private[_-]?key|client[_-]?secret|"
    r"authorization|auth[_-]?token"
    r")"
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSystemIdentity:
    """Stable identifiers and names for one observed Linux host."""

    host_id: str

    hostname: str

    fqdn: str | None = None

    machine_id: str | None = None

    boot_id: str | None = None

    def __post_init__(self) -> None:
        if not self.host_id.strip():
            raise ValueError(
                "host_id must not be empty"
            )

        if not self.hostname.strip():
            raise ValueError(
                "hostname must not be empty"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCPUInfo:
    """Linux CPU topology summary."""

    logical_count: int

    physical_core_count: int | None = None

    socket_count: int | None = None

    model_name: str | None = None

    vendor_id: str | None = None

    architecture: str | None = None

    byte_order: str | None = None

    flags: tuple[str, ...] = ()

    online_cpu_list: str | None = None

    possible_cpu_list: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxMemoryInfo:
    """Linux memory inventory in bytes."""

    total_bytes: int

    available_bytes: int | None = None

    free_bytes: int | None = None

    buffers_bytes: int | None = None

    cached_bytes: int | None = None

    swap_total_bytes: int | None = None

    swap_free_bytes: int | None = None

    huge_pages_total: int | None = None

    huge_pages_free: int | None = None

    huge_page_size_bytes: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxVirtualizationInfo:
    """Virtualization and container-detection result."""

    virtualized: bool | None = None

    virtualization_type: str | None = None

    containerized: bool | None = None

    container_runtime: str | None = None

    evidence: tuple[str, ...] = ()


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSystemCollection:
    """Detailed system collection result."""

    identity: LinuxSystemIdentity

    resources: tuple[LinuxResource, ...] = ()

    relationships: tuple[LinuxRelationship, ...] = ()

    metrics: tuple[LinuxMetric, ...] = ()

    issues: tuple[LinuxCollectorIssue, ...] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resources",
            tuple(self.resources),
        )
        object.__setattr__(
            self,
            "relationships",
            tuple(self.relationships),
        )
        object.__setattr__(
            self,
            "metrics",
            tuple(self.metrics),
        )
        object.__setattr__(
            self,
            "issues",
            tuple(self.issues),
        )
        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(dict(self.attributes)),
        )


# ---------------------------------------------------------------------------
# Safe file access
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_TEXT_FILE_BYTES,
) -> str | None:
    """Read a bounded UTF-8-compatible system file."""

    try:
        with path.open("rb") as stream:
            content = stream.read(
                maximum_bytes + 1
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None

    if len(content) > maximum_bytes:
        content = content[:maximum_bytes]

    return content.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _read_first(
    paths: tuple[Path, ...],
    *,
    maximum_bytes: int = MAX_TEXT_FILE_BYTES,
) -> str | None:
    """Read the first available non-empty system file."""

    for path in paths:
        value = _read_text(
            path,
            maximum_bytes=maximum_bytes,
        )

        if value:
            return value

    return None


def _read_integer(
    path: Path,
) -> int | None:
    """Read one integer from a system file."""

    value = _read_text(
        path,
        maximum_bytes=4096,
    )

    if value is None:
        return None

    try:
        return int(
            value,
            10,
        )

    except ValueError:
        return None


# ---------------------------------------------------------------------------
# OS release
# ---------------------------------------------------------------------------

def parse_os_release(
    text: str,
) -> Mapping[str, str]:
    """Parse os-release shell-style assignments safely."""

    output: dict[str, str] = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if (
            not line
            or line.startswith("#")
            or "=" not in line
        ):
            continue

        key, value = line.split(
            "=",
            1,
        )

        key = key.strip()
        value = value.strip()

        if not re.fullmatch(
            r"[A-Z0-9_]+",
            key,
        ):
            continue

        if (
            len(value) >= 2
            and value[0] == value[-1]
            and value[0] in {
                '"',
                "'",
            }
        ):
            quote = value[0]
            value = value[1:-1]

            if quote == '"':
                value = (
                    value.replace(
                        r"\"",
                        '"',
                    )
                    .replace(
                        r"\\",
                        "\\",
                    )
                    .replace(
                        r"\n",
                        "\n",
                    )
                    .replace(
                        r"\t",
                        "\t",
                    )
                )

        output[key] = value

    return MappingProxyType(
        output
    )


def collect_os_release() -> Mapping[str, str]:
    """Collect Linux distribution metadata."""

    text = _read_first(
        (
            ETC_OS_RELEASE,
            USR_LIB_OS_RELEASE,
        )
    )

    if text is None:
        return MappingProxyType({})

    return parse_os_release(
        text
    )


# ---------------------------------------------------------------------------
# Identity
# ---------------------------------------------------------------------------

def _normalize_identifier(
    value: str | None,
) -> str | None:
    """Normalize machine/boot identifiers."""

    if value is None:
        return None

    normalized = value.strip().lower()

    if not normalized:
        return None

    if not re.fullmatch(
        r"[a-z0-9._:-]+",
        normalized,
    ):
        return None

    return normalized


def collect_system_identity() -> LinuxSystemIdentity:
    """Collect stable host identity."""

    hostname = (
        socket.gethostname().strip()
        or platform.node().strip()
        or "localhost"
    )

    try:
        fqdn = socket.getfqdn(
            hostname
        ).strip()

    except OSError:
        fqdn = ""

    machine_id = _normalize_identifier(
        _read_first(
            (
                ETC_MACHINE_ID,
                DBUS_MACHINE_ID,
            ),
            maximum_bytes=4096,
        )
    )

    boot_id = _normalize_identifier(
        _read_text(
            SYS_BOOT_ID,
            maximum_bytes=4096,
        )
    )

    # machine-id is preferred because it survives reboot. If unavailable,
    # derive a stable local identifier from hostname and DMI UUID. This is
    # not globally guaranteed but is preferable to using the per-boot ID.
    dmi_uuid = _normalize_identifier(
        _read_text(
            SYS_DMI / "product_uuid",
            maximum_bytes=4096,
        )
    )

    identity_material = (
        machine_id
        or dmi_uuid
        or hostname.lower()
    )

    host_id = (
        "linux-host:"
        + hashlib.sha256(
            identity_material.encode(
                "utf-8",
                errors="replace",
            )
        ).hexdigest()[:32]
    )

    return LinuxSystemIdentity(
        host_id=host_id,
        hostname=hostname,
        fqdn=(
            fqdn
            if fqdn
            else None
        ),
        machine_id=machine_id,
        boot_id=boot_id,
    )


# ---------------------------------------------------------------------------
# Uptime and boot time
# ---------------------------------------------------------------------------

def collect_uptime_seconds() -> float | None:
    """Read Linux uptime."""

    text = _read_text(
        PROC_UPTIME,
        maximum_bytes=4096,
    )

    if text:
        try:
            value = float(
                text.split(
                    None,
                    1,
                )[0]
            )

            if value >= 0:
                return value

        except (
            ValueError,
            IndexError,
        ):
            pass

    # CLOCK_BOOTTIME includes suspend time and is a useful fallback.
    clock_boottime = getattr(
        time,
        "CLOCK_BOOTTIME",
        None,
    )

    if clock_boottime is not None:
        try:
            value = time.clock_gettime(
                clock_boottime
            )

            if value >= 0:
                return value

        except (
            OSError,
            ValueError,
        ):
            pass

    return None


def collect_boot_time(
    *,
    observed_at: datetime,
    uptime_seconds: float | None,
) -> datetime | None:
    """Collect or derive host boot time."""

    text = _read_text(
        PROC_STAT,
        maximum_bytes=1024 * 1024,
    )

    if text is not None:
        for line in text.splitlines():
            if line.startswith("btime "):
                try:
                    timestamp = int(
                        line.split(
                            None,
                            1,
                        )[1]
                    )

                    return datetime.fromtimestamp(
                        timestamp,
                        tz=timezone.utc,
                    )

                except (
                    ValueError,
                    IndexError,
                    OSError,
                    OverflowError,
                ):
                    break

    if uptime_seconds is not None:
        return (
            observed_at
            - timedelta(
                seconds=uptime_seconds
            )
        )

    return None


# ---------------------------------------------------------------------------
# CPU
# ---------------------------------------------------------------------------

def _parse_cpuinfo_blocks(
    text: str,
) -> tuple[Mapping[str, str], ...]:
    """Parse /proc/cpuinfo processor blocks."""

    blocks: list[Mapping[str, str]] = []

    for raw_block in re.split(
        r"\n\s*\n",
        text.strip(),
    ):
        values: dict[str, str] = {}

        for line in raw_block.splitlines():
            if ":" not in line:
                continue

            key, value = line.split(
                ":",
                1,
            )

            values[
                key.strip()
            ] = value.strip()

        if values:
            blocks.append(
                MappingProxyType(values)
            )

    return tuple(
        blocks
    )


def collect_cpu_info() -> LinuxCPUInfo:
    """Collect CPU model and topology."""

    logical_count = (
        os.cpu_count()
        or 1
    )

    text = _read_text(
        PROC_CPUINFO,
        maximum_bytes=MAX_CPUINFO_BYTES,
    )

    blocks = (
        _parse_cpuinfo_blocks(text)
        if text
        else ()
    )

    model_name: str | None = None
    vendor_id: str | None = None
    flags: tuple[str, ...] = ()

    if blocks:
        first = blocks[0]

        model_name = (
            first.get("model name")
            or first.get("Processor")
            or first.get("cpu model")
            or first.get("machine")
        )

        vendor_id = (
            first.get("vendor_id")
            or first.get("CPU implementer")
        )

        raw_flags = (
            first.get("flags")
            or first.get("Features")
            or ""
        )

        flags = tuple(
            sorted(
                set(
                    raw_flags.split()
                )
            )
        )

    physical_pairs: set[tuple[str, str]] = set()
    socket_ids: set[str] = set()

    for block in blocks:
        physical_id = block.get(
            "physical id"
        )
        core_id = block.get(
            "core id"
        )

        if physical_id is not None:
            socket_ids.add(
                physical_id
            )

        if (
            physical_id is not None
            and core_id is not None
        ):
            physical_pairs.add(
                (
                    physical_id,
                    core_id,
                )
            )

    physical_core_count = (
        len(physical_pairs)
        if physical_pairs
        else None
    )

    socket_count = (
        len(socket_ids)
        if socket_ids
        else None
    )

    online_cpu_list = _read_text(
        SYS_CPU / "online",
        maximum_bytes=4096,
    )

    possible_cpu_list = _read_text(
        SYS_CPU / "possible",
        maximum_bytes=4096,
    )

    return LinuxCPUInfo(
        logical_count=logical_count,
        physical_core_count=physical_core_count,
        socket_count=socket_count,
        model_name=model_name,
        vendor_id=vendor_id,
        architecture=platform.machine() or None,
        byte_order=platform.architecture()[0] or None,
        flags=flags,
        online_cpu_list=online_cpu_list,
        possible_cpu_list=possible_cpu_list,
    )


# ---------------------------------------------------------------------------
# Memory
# ---------------------------------------------------------------------------

def parse_meminfo(
    text: str,
) -> Mapping[str, int]:
    """
    Parse /proc/meminfo into byte values.

    Count fields such as HugePages_Total remain counts. Size fields expressed
    in kB are converted to bytes.
    """

    output: dict[str, int] = {}

    count_fields = {
        "HugePages_Total",
        "HugePages_Free",
        "HugePages_Rsvd",
        "HugePages_Surp",
    }

    for line in text.splitlines():
        if ":" not in line:
            continue

        key, raw_value = line.split(
            ":",
            1,
        )

        parts = raw_value.strip().split()

        if not parts:
            continue

        try:
            value = int(
                parts[0]
            )

        except ValueError:
            continue

        if (
            key not in count_fields
            and len(parts) >= 2
            and parts[1].lower() == "kb"
        ):
            value *= 1024

        output[
            key
        ] = value

    return MappingProxyType(
        output
    )


def collect_memory_info() -> LinuxMemoryInfo | None:
    """Collect memory and swap inventory."""

    text = _read_text(
        PROC_MEMINFO,
        maximum_bytes=MAX_MEMINFO_BYTES,
    )

    if text is None:
        return None

    values = parse_meminfo(
        text
    )

    total = values.get(
        "MemTotal"
    )

    if total is None:
        return None

    return LinuxMemoryInfo(
        total_bytes=total,
        available_bytes=values.get(
            "MemAvailable"
        ),
        free_bytes=values.get(
            "MemFree"
        ),
        buffers_bytes=values.get(
            "Buffers"
        ),
        cached_bytes=values.get(
            "Cached"
        ),
        swap_total_bytes=values.get(
            "SwapTotal"
        ),
        swap_free_bytes=values.get(
            "SwapFree"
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


# ---------------------------------------------------------------------------
# Virtualization
# ---------------------------------------------------------------------------

def _dmi_value(
    name: str,
) -> str | None:
    """Read bounded DMI value."""

    return _read_text(
        SYS_DMI / name,
        maximum_bytes=4096,
    )


def collect_dmi_info() -> Mapping[str, str]:
    """Collect safe DMI/SMBIOS identifiers."""

    fields = {
        "bios_date": "bios_date",
        "bios_vendor": "bios_vendor",
        "bios_version": "bios_version",
        "board_name": "board_name",
        "board_vendor": "board_vendor",
        "board_version": "board_version",
        "chassis_type": "chassis_type",
        "product_name": "product_name",
        "product_serial": "product_serial",
        "product_uuid": "product_uuid",
        "product_version": "product_version",
        "sys_vendor": "sys_vendor",
    }

    output: dict[str, str] = {}

    for attribute, filename in fields.items():
        value = _dmi_value(
            filename
        )

        if value:
            output[
                attribute
            ] = value[:1024]

    return MappingProxyType(
        output
    )


def collect_virtualization_info(
    dmi: Mapping[str, str],
) -> LinuxVirtualizationInfo:
    """Detect common hypervisor and container environments."""

    evidence: list[str] = []

    virtualization_type: str | None = None
    container_runtime: str | None = None

    hypervisor_type = _read_text(
        SYS_HYPERVISOR_TYPE,
        maximum_bytes=4096,
    )

    if hypervisor_type:
        virtualization_type = (
            hypervisor_type.lower()
        )
        evidence.append(
            "sysfs_hypervisor"
        )

    dmi_material = " ".join(
        (
            dmi.get(
                "sys_vendor",
                "",
            ),
            dmi.get(
                "product_name",
                "",
            ),
            dmi.get(
                "board_vendor",
                "",
            ),
        )
    ).lower()

    vendor_patterns = (
        (
            "amazon ec2",
            "amazon-ec2",
        ),
        (
            "google compute engine",
            "google-compute-engine",
        ),
        (
            "microsoft corporation virtual machine",
            "hyper-v",
        ),
        (
            "vmware",
            "vmware",
        ),
        (
            "virtualbox",
            "virtualbox",
        ),
        (
            "kvm",
            "kvm",
        ),
        (
            "qemu",
            "qemu",
        ),
        (
            "xen",
            "xen",
        ),
        (
            "openstack",
            "openstack",
        ),
        (
            "bhyve",
            "bhyve",
        ),
    )

    if virtualization_type is None:
        for marker, detected in vendor_patterns:
            if marker in dmi_material:
                virtualization_type = detected
                evidence.append(
                    "dmi"
                )
                break

    container_marker = _read_text(
        Path("/run/systemd/container"),
        maximum_bytes=4096,
    )

    if container_marker:
        container_runtime = (
            container_marker.lower()
        )
        evidence.append(
            "systemd_container"
        )

    if container_runtime is None:
        for name, runtime in (
            (
                Path("/.dockerenv"),
                "docker",
            ),
            (
                Path("/run/.containerenv"),
                "podman",
            ),
        ):
            if name.exists():
                container_runtime = runtime
                evidence.append(
                    str(name)
                )
                break

    cgroup_text = _read_text(
        PROC_ONE_CGROUP,
        maximum_bytes=256 * 1024,
    )

    if (
        container_runtime is None
        and cgroup_text
    ):
        lowered = cgroup_text.lower()

        for marker, runtime in (
            (
                "docker",
                "docker",
            ),
            (
                "kubepods",
                "kubernetes",
            ),
            (
                "containerd",
                "containerd",
            ),
            (
                "libpod",
                "podman",
            ),
            (
                "lxc",
                "lxc",
            ),
        ):
            if marker in lowered:
                container_runtime = runtime
                evidence.append(
                    "cgroup"
                )
                break

    return LinuxVirtualizationInfo(
        virtualized=(
            True
            if virtualization_type
            else None
        ),
        virtualization_type=(
            virtualization_type
        ),
        containerized=(
            True
            if container_runtime
            else False
        ),
        container_runtime=(
            container_runtime
        ),
        evidence=tuple(
            dict.fromkeys(
                evidence
            )
        ),
    )


# ---------------------------------------------------------------------------
# Kernel command line
# ---------------------------------------------------------------------------

def collect_safe_kernel_command_line() -> tuple[str, ...]:
    """Collect kernel boot parameters with sensitive values redacted."""

    text = _read_text(
        PROC_CMDLINE,
        maximum_bytes=MAX_KERNEL_CMDLINE_BYTES,
    )

    if not text:
        return ()

    output: list[str] = []

    for argument in text.split():
        if "=" in argument:
            key, value = argument.split(
                "=",
                1,
            )

            if _SENSITIVE_COMMAND_LINE_KEY.search(
                key
            ):
                output.append(
                    key + "=[REDACTED]"
                )
            else:
                output.append(
                    (
                        key
                        + "="
                        + value[:4096]
                    )
                )

        else:
            output.append(
                argument[:4096]
            )

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Timezone
# ---------------------------------------------------------------------------

def collect_timezone() -> Mapping[str, Any]:
    """Collect timezone and current clock offset."""

    timezone_name = _read_text(
        ETC_TIMEZONE,
        maximum_bytes=4096,
    )

    now = datetime.now().astimezone()

    return MappingProxyType(
        {
            "name": (
                timezone_name
                or str(
                    now.tzinfo
                )
            ),
            "utc_offset_seconds": int(
                (
                    now.utcoffset()
                    or timedelta(0)
                ).total_seconds()
            ),
            "daylight_saving": bool(
                now.dst()
                and now.dst()
                != timedelta(0)
            ),
        }
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _memory_used_bytes(
    memory: LinuxMemoryInfo,
) -> int | None:
    """Calculate approximate used memory."""

    if (
        memory.available_bytes
        is not None
    ):
        return max(
            0,
            memory.total_bytes
            - memory.available_bytes,
        )

    if (
        memory.free_bytes
        is None
    ):
        return None

    return max(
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


def _system_metrics(
    host_id: str,
    *,
    observed_at: datetime,
    uptime_seconds: float | None,
    cpu: LinuxCPUInfo,
    memory: LinuxMemoryInfo | None,
) -> tuple[LinuxMetric, ...]:
    """Build system inventory/current-value metrics."""

    output: list[LinuxMetric] = [
        LinuxMetric(
            resource_id=host_id,
            name="system.cpu.logical",
            value=float(
                cpu.logical_count
            ),
            unit="{cpu}",
            metric_type=(
                LinuxMetricType.GAUGE
            ),
            timestamp=observed_at,
        ),
    ]

    if cpu.physical_core_count is not None:
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name="system.cpu.physical_cores",
                value=float(
                    cpu.physical_core_count
                ),
                unit="{core}",
                timestamp=observed_at,
            )
        )

    if cpu.socket_count is not None:
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name="system.cpu.sockets",
                value=float(
                    cpu.socket_count
                ),
                unit="{socket}",
                timestamp=observed_at,
            )
        )

    if uptime_seconds is not None:
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name="system.uptime",
                value=uptime_seconds,
                unit="s",
                timestamp=observed_at,
            )
        )

    if memory is not None:
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name="system.memory.total",
                value=float(
                    memory.total_bytes
                ),
                unit="By",
                timestamp=observed_at,
            )
        )

        used = _memory_used_bytes(
            memory
        )

        if used is not None:
            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name="system.memory.used",
                    value=float(used),
                    unit="By",
                    timestamp=observed_at,
                )
            )

            if memory.total_bytes > 0:
                output.append(
                    LinuxMetric(
                        resource_id=host_id,
                        name="system.memory.utilization",
                        value=(
                            used
                            / memory.total_bytes
                            * 100.0
                        ),
                        unit="%",
                        timestamp=observed_at,
                    )
                )

        if memory.available_bytes is not None:
            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name="system.memory.available",
                    value=float(
                        memory.available_bytes
                    ),
                    unit="By",
                    timestamp=observed_at,
                )
            )

        if memory.swap_total_bytes is not None:
            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name="system.swap.total",
                    value=float(
                        memory.swap_total_bytes
                    ),
                    unit="By",
                    timestamp=observed_at,
                )
            )

        if (
            memory.swap_total_bytes is not None
            and memory.swap_free_bytes is not None
        ):
            swap_used = max(
                0,
                memory.swap_total_bytes
                - memory.swap_free_bytes,
            )

            output.append(
                LinuxMetric(
                    resource_id=host_id,
                    name="system.swap.used",
                    value=float(
                        swap_used
                    ),
                    unit="By",
                    timestamp=observed_at,
                )
            )

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_system() -> LinuxSystemCollection:
    """Collect complete Linux system identity and base inventory."""

    observed_at = utc_now()
    issues: list[LinuxCollectorIssue] = []

    identity = collect_system_identity()
    os_release = collect_os_release()
    cpu = collect_cpu_info()
    memory = collect_memory_info()
    dmi = collect_dmi_info()
    virtualization = collect_virtualization_info(
        dmi
    )
    uptime_seconds = collect_uptime_seconds()
    boot_time = collect_boot_time(
        observed_at=observed_at,
        uptime_seconds=uptime_seconds,
    )
    timezone_info = collect_timezone()
    kernel_command_line = (
        collect_safe_kernel_command_line()
    )

    if not os_release:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SYSTEM,
                code="os_release_unavailable",
                message=(
                    "Operating-system release metadata "
                    "was not available."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    if memory is None:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SYSTEM,
                code="memory_inventory_unavailable",
                message=(
                    "Memory inventory could not be "
                    "read from /proc/meminfo."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
            )
        )

    host_attributes: dict[str, Any] = {
        "hostname": identity.hostname,
        "fqdn": identity.fqdn,
        "machine_id": identity.machine_id,
        "boot_id": identity.boot_id,
        "os.name": os_release.get("NAME"),
        "os.pretty_name": os_release.get(
            "PRETTY_NAME"
        ),
        "os.id": os_release.get("ID"),
        "os.id_like": os_release.get(
            "ID_LIKE"
        ),
        "os.version": os_release.get(
            "VERSION"
        ),
        "os.version_id": os_release.get(
            "VERSION_ID"
        ),
        "os.variant": os_release.get(
            "VARIANT"
        ),
        "os.variant_id": os_release.get(
            "VARIANT_ID"
        ),
        "os.build_id": os_release.get(
            "BUILD_ID"
        ),
        "os.image_id": os_release.get(
            "IMAGE_ID"
        ),
        "kernel.name": platform.system(),
        "kernel.release": platform.release(),
        "kernel.version": platform.version(),
        "kernel.architecture": (
            platform.machine()
        ),
        "kernel.command_line": (
            kernel_command_line
        ),
        "python.architecture": (
            platform.architecture()[0]
        ),
        "boot_time": (
            boot_time
        ),
        "uptime_seconds": (
            uptime_seconds
        ),
        "virtualized": (
            virtualization.virtualized
        ),
        "virtualization.type": (
            virtualization.virtualization_type
        ),
        "containerized": (
            virtualization.containerized
        ),
        "container.runtime": (
            virtualization.container_runtime
        ),
        "virtualization.evidence": (
            virtualization.evidence
        ),
        "timezone.name": (
            timezone_info.get("name")
        ),
        "timezone.utc_offset_seconds": (
            timezone_info.get(
                "utc_offset_seconds"
            )
        ),
        "timezone.daylight_saving": (
            timezone_info.get(
                "daylight_saving"
            )
        ),
        **{
            "dmi." + key: value
            for key, value
            in dmi.items()
        },
    }

    host_resource = LinuxResource(
        resource_id=identity.host_id,
        kind=LinuxResourceKind.HOST,
        name=identity.hostname,
        state=LinuxState.RUNNING,
        observed_at=observed_at,
        attributes={
            key: value
            for key, value
            in host_attributes.items()
            if value is not None
        },
        labels={
            "hostname": identity.hostname,
            **(
                {
                    "os.id": os_release["ID"],
                }
                if os_release.get("ID")
                else {}
            ),
        },
    )

    cpu_resource_id = (
        identity.host_id
        + "/cpu"
    )

    cpu_resource = LinuxResource(
        resource_id=cpu_resource_id,
        kind=LinuxResourceKind.CPU,
        name="CPU",
        state=LinuxState.ACTIVE,
        observed_at=observed_at,
        parent_resource_id=(
            identity.host_id
        ),
        attributes={
            "logical_count": (
                cpu.logical_count
            ),
            "physical_core_count": (
                cpu.physical_core_count
            ),
            "socket_count": (
                cpu.socket_count
            ),
            "model_name": (
                cpu.model_name
            ),
            "vendor_id": (
                cpu.vendor_id
            ),
            "architecture": (
                cpu.architecture
            ),
            "byte_order": (
                cpu.byte_order
            ),
            "flags": cpu.flags,
            "online_cpu_list": (
                cpu.online_cpu_list
            ),
            "possible_cpu_list": (
                cpu.possible_cpu_list
            ),
        },
    )

    resources: list[LinuxResource] = [
        host_resource,
        cpu_resource,
    ]

    relationships: list[
        LinuxRelationship
    ] = [
        LinuxRelationship(
            source_resource_id=(
                identity.host_id
            ),
            target_resource_id=(
                cpu_resource_id
            ),
            relationship=(
                LinuxRelationshipType.CONTAINS
            ),
            observed_at=observed_at,
        ),
    ]

    if memory is not None:
        memory_resource_id = (
            identity.host_id
            + "/memory"
        )

        resources.append(
            LinuxResource(
                resource_id=(
                    memory_resource_id
                ),
                kind=(
                    LinuxResourceKind.MEMORY
                ),
                name="Memory",
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "total_bytes": (
                        memory.total_bytes
                    ),
                    "available_bytes": (
                        memory.available_bytes
                    ),
                    "free_bytes": (
                        memory.free_bytes
                    ),
                    "buffers_bytes": (
                        memory.buffers_bytes
                    ),
                    "cached_bytes": (
                        memory.cached_bytes
                    ),
                    "swap_total_bytes": (
                        memory.swap_total_bytes
                    ),
                    "swap_free_bytes": (
                        memory.swap_free_bytes
                    ),
                    "huge_pages_total": (
                        memory.huge_pages_total
                    ),
                    "huge_pages_free": (
                        memory.huge_pages_free
                    ),
                    "huge_page_size_bytes": (
                        memory.huge_page_size_bytes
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
                    memory_resource_id
                ),
                relationship=(
                    LinuxRelationshipType.CONTAINS
                ),
                observed_at=observed_at,
            )
        )

    metrics = _system_metrics(
        identity.host_id,
        observed_at=observed_at,
        uptime_seconds=uptime_seconds,
        cpu=cpu,
        memory=memory,
    )

    return LinuxSystemCollection(
        identity=identity,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=metrics,
        issues=tuple(issues),
        attributes={
            "collector.source": (
                "linux_virtual_filesystems"
            ),
            "os_release_available": bool(
                os_release
            ),
            "dmi_available": bool(
                dmi
            ),
        },
    )


def collect_system_result() -> LinuxCollectionResult:
    """Collect system domain using the shared result contract."""

    collected = collect_system()

    return LinuxCollectionResult(
        domain=LinuxDomain.SYSTEM,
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
            "hostname": (
                collected.identity.hostname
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
    "LinuxCPUInfo",
    "LinuxMemoryInfo",
    "LinuxSystemCollection",
    "LinuxSystemIdentity",
    "LinuxVirtualizationInfo",
    "collect_boot_time",
    "collect_cpu_info",
    "collect_dmi_info",
    "collect_memory_info",
    "collect_os_release",
    "collect_safe_kernel_command_line",
    "collect_system",
    "collect_system_identity",
    "collect_system_result",
    "collect_timezone",
    "collect_uptime_seconds",
    "collect_virtualization_info",
    "parse_meminfo",
    "parse_os_release",
]
