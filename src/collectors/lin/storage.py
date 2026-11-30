"""
Linux storage inventory and telemetry collector.

Coverage:

- physical and virtual block devices
- partitions
- device-mapper devices
- filesystem identities
- mount points and mount namespaces visible to the collector
- filesystem capacity, free space, available space, and inode usage
- block-device size and sector information
- removable, rotational, read-only, and hotplug posture
- I/O scheduler and discard capabilities
- kernel block-device counters
- filesystem and mount options
- block-device parent/child relationships
- device -> filesystem -> mount relationships
- optional lsblk JSON enrichment
- common RAID, LVM, crypt, multipath, and loop-device evidence

Primary sources:

- /sys/class/block
- /sys/dev/block
- /proc/self/mountinfo
- /proc/diskstats
- os.statvfs
- lsblk --json --bytes

The lsblk command is optional. Basic device, partition, mount, capacity, and
I/O collection works through sysfs, procfs, and the Python standard library.

Security boundary:

This collector retains device names, filesystem types, mount points, labels,
UUIDs, options, capacities, and counters as operational evidence.

It does not:

- read filesystem contents
- inspect user documents
- mount or unmount devices
- unlock encrypted volumes
- retain encryption keys
- retain credentials embedded in remote mount options
- perform destructive filesystem checks

Potentially sensitive mount option values such as passwords, tokens, keys,
and credentials are redacted before retention.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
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

SYS_CLASS_BLOCK = Path("/sys/class/block")
SYS_DEV_BLOCK = Path("/sys/dev/block")
PROC_MOUNTINFO = Path("/proc/self/mountinfo")
PROC_DISKSTATS = Path("/proc/diskstats")

MAX_FILE_BYTES = 64 * 1024 * 1024
MAX_COMMAND_OUTPUT_BYTES = 128 * 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 30.0

MAX_BLOCK_DEVICES = 100_000
MAX_MOUNTS = 1_000_000
MAX_OPTIONS = 10_000

DEFAULT_LOGICAL_SECTOR_SIZE = 512


# ---------------------------------------------------------------------------
# Mount-option redaction
# ---------------------------------------------------------------------------

_SENSITIVE_OPTION = re.compile(
    r"(?i)(?:"
    r"password|passwd|pass|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key"
    r")"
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
class LinuxBlockDevice:
    """One Linux block device or partition."""

    name: str
    kernel_name: str
    device_path: str | None = None

    major: int | None = None
    minor: int | None = None

    device_type: str = "disk"
    parent_name: str | None = None

    size_bytes: int | None = None
    logical_sector_size: int | None = None
    physical_sector_size: int | None = None
    minimum_io_size: int | None = None
    optimal_io_size: int | None = None

    rotational: bool | None = None
    removable: bool | None = None
    read_only: bool | None = None
    hotplug: bool | None = None

    scheduler: str | None = None
    available_schedulers: tuple[str, ...] = ()

    discard_granularity_bytes: int | None = None
    discard_max_bytes: int | None = None
    write_same_max_bytes: int | None = None

    vendor: str | None = None
    model: str | None = None
    revision: str | None = None
    serial: str | None = None
    world_wide_name: str | None = None

    filesystem_type: str | None = None
    filesystem_label: str | None = None
    filesystem_uuid: str | None = None
    partition_uuid: str | None = None
    partition_type: str | None = None

    mount_points: tuple[str, ...] = ()

    device_mapper_name: str | None = None
    device_mapper_uuid: str | None = None

    raid_level: str | None = None
    raid_state: str | None = None

    subsystem: str | None = None
    sysfs_path: str | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxFilesystem:
    """One mounted filesystem identity."""

    filesystem_id: str
    source: str
    filesystem_type: str

    label: str | None = None
    uuid: str | None = None

    remote: bool = False
    pseudo: bool = False
    read_only: bool = False

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxMount:
    """One mount-info entry."""

    mount_id: int
    parent_mount_id: int
    major: int
    minor: int

    root: str
    mount_point: str
    mount_options: tuple[str, ...]

    optional_fields: tuple[str, ...]

    filesystem_type: str
    source: str
    super_options: tuple[str, ...]

    propagation_shared: int | None = None
    propagation_master: int | None = None
    propagation_from: int | None = None
    unbindable: bool = False

    total_bytes: int | None = None
    free_bytes: int | None = None
    available_bytes: int | None = None
    used_bytes: int | None = None

    total_inodes: int | None = None
    free_inodes: int | None = None
    available_inodes: int | None = None
    used_inodes: int | None = None

    block_size: int | None = None
    fragment_size: int | None = None
    name_maximum: int | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxBlockStatistics:
    """Kernel block-device counters."""

    name: str
    major: int
    minor: int

    reads_completed: int | None = None
    reads_merged: int | None = None
    sectors_read: int | None = None
    read_time_ms: int | None = None

    writes_completed: int | None = None
    writes_merged: int | None = None
    sectors_written: int | None = None
    write_time_ms: int | None = None

    io_in_progress: int | None = None
    io_time_ms: int | None = None
    weighted_io_time_ms: int | None = None

    discards_completed: int | None = None
    discards_merged: int | None = None
    sectors_discarded: int | None = None
    discard_time_ms: int | None = None

    flushes_completed: int | None = None
    flush_time_ms: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxStorageCollection:
    """Detailed storage-domain collection."""

    identity: LinuxSystemIdentity

    block_devices: tuple[
        LinuxBlockDevice,
        ...
    ] = ()

    filesystems: tuple[
        LinuxFilesystem,
        ...
    ] = ()

    mounts: tuple[
        LinuxMount,
        ...
    ] = ()

    block_statistics: tuple[
        LinuxBlockStatistics,
        ...
    ] = ()

    resources: tuple[
        LinuxResource,
        ...
    ] = ()

    relationships: tuple[
        LinuxRelationship,
        ...
    ] = ()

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
        for name in (
            "block_devices",
            "filesystems",
            "mounts",
            "block_statistics",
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
    """Read one bounded virtual-system file."""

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
    """Read one bounded system text file."""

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


def _read_link(
    path: Path,
) -> str | None:
    """Read symbolic-link target."""

    try:
        return os.readlink(path)

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return None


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
    *,
    base: int = 10,
) -> int | None:
    """Parse optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            base,
        )

    except ValueError:
        return None


def _safe_bool(
    value: Any,
) -> bool | None:
    """Parse 0/1 boolean."""

    numeric = _safe_int(value)

    if numeric is None:
        return None

    return numeric != 0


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


def _device_key(
    major: int,
    minor: int,
) -> str:
    """Build Linux device-number key."""

    return f"{major}:{minor}"


# ---------------------------------------------------------------------------
# Resource identifiers
# ---------------------------------------------------------------------------

def block_device_resource_id(
    host_id: str,
    device: LinuxBlockDevice,
) -> str:
    """Build stable block-device resource ID."""

    if (
        device.major is not None
        and device.minor is not None
    ):
        identity = _device_key(
            device.major,
            device.minor,
        )

    else:
        identity = device.kernel_name

    return (
        f"{host_id}/block-device/"
        f"{_digest(identity)}"
    )


def filesystem_resource_id(
    host_id: str,
    filesystem: LinuxFilesystem,
) -> str:
    """Build stable filesystem resource ID."""

    return (
        f"{host_id}/filesystem/"
        f"{_digest(filesystem.filesystem_id)}"
    )


def mount_resource_id(
    host_id: str,
    mount: LinuxMount,
) -> str:
    """Build stable mount resource ID."""

    return (
        f"{host_id}/mount/"
        f"{mount.mount_id}"
    )


# ---------------------------------------------------------------------------
# Mount-info decoding and redaction
# ---------------------------------------------------------------------------

_OCTAL_ESCAPE = re.compile(
    r"\\([0-7]{3})"
)


def decode_mount_field(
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


def redact_mount_options(
    options: Sequence[str],
) -> tuple[str, ...]:
    """Redact secret-bearing mount option values."""

    output: list[str] = []

    for raw_option in options[
        :MAX_OPTIONS
    ]:
        option = str(raw_option).strip()

        if not option:
            continue

        if "=" in option:
            key, value = option.split(
                "=",
                1,
            )

            if _SENSITIVE_OPTION.search(
                key
            ):
                output.append(
                    key
                    + "="
                    + _REDACTED
                )
                continue

            # CIFS credentials files and similar paths are useful as posture,
            # but retain only the fact that a credential source exists.
            if key.lower() in {
                "credentials",
                "cred",
                "keyfile",
                "secretfile",
            }:
                output.append(
                    key
                    + "="
                    + _REDACTED
                )
                continue

            output.append(
                key
                + "="
                + value[:16_384]
            )

        else:
            output.append(
                option[:16_384]
            )

    return tuple(
        dict.fromkeys(output)
    )


def _propagation_fields(
    optional_fields: Sequence[str],
) -> tuple[
    int | None,
    int | None,
    int | None,
    bool,
]:
    """Parse mount-propagation optional fields."""

    shared: int | None = None
    master: int | None = None
    propagate_from: int | None = None
    unbindable = False

    for value in optional_fields:
        if value.startswith("shared:"):
            shared = _safe_int(
                value.split(
                    ":",
                    1,
                )[1]
            )

        elif value.startswith("master:"):
            master = _safe_int(
                value.split(
                    ":",
                    1,
                )[1]
            )

        elif value.startswith(
            "propagate_from:"
        ):
            propagate_from = _safe_int(
                value.split(
                    ":",
                    1,
                )[1]
            )

        elif value == "unbindable":
            unbindable = True

    return (
        shared,
        master,
        propagate_from,
        unbindable,
    )


def filesystem_usage(
    mount_point: str,
) -> Mapping[str, int | None]:
    """Collect filesystem capacity and inode usage."""

    try:
        values = os.statvfs(
            mount_point
        )

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return MappingProxyType({})

    fragment_size = (
        values.f_frsize
        or values.f_bsize
    )

    total_bytes = (
        values.f_blocks
        * fragment_size
    )

    free_bytes = (
        values.f_bfree
        * fragment_size
    )

    available_bytes = (
        values.f_bavail
        * fragment_size
    )

    used_bytes = max(
        0,
        total_bytes
        - free_bytes,
    )

    total_inodes = values.f_files
    free_inodes = values.f_ffree
    available_inodes = values.f_favail

    used_inodes = (
        max(
            0,
            total_inodes
            - free_inodes,
        )
        if total_inodes > 0
        else None
    )

    return MappingProxyType(
        {
            "total_bytes": (
                total_bytes
            ),
            "free_bytes": (
                free_bytes
            ),
            "available_bytes": (
                available_bytes
            ),
            "used_bytes": (
                used_bytes
            ),
            "total_inodes": (
                total_inodes
                if total_inodes > 0
                else None
            ),
            "free_inodes": (
                free_inodes
                if total_inodes > 0
                else None
            ),
            "available_inodes": (
                available_inodes
                if total_inodes > 0
                else None
            ),
            "used_inodes": used_inodes,
            "block_size": (
                values.f_bsize
            ),
            "fragment_size": (
                values.f_frsize
            ),
            "name_maximum": (
                values.f_namemax
            ),
        }
    )


def parse_mountinfo(
    text: str,
    *,
    observed_at: Any | None = None,
    collect_usage: bool = True,
) -> tuple[
    LinuxMount,
    ...
]:
    """Parse /proc/self/mountinfo."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxMount
    ] = []

    for line in text.splitlines():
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

        mount_id = _safe_int(
            left_fields[0]
        )

        parent_mount_id = _safe_int(
            left_fields[1]
        )

        if (
            mount_id is None
            or parent_mount_id is None
            or ":" not in left_fields[2]
        ):
            continue

        major_text, minor_text = (
            left_fields[2].split(
                ":",
                1,
            )
        )

        major = _safe_int(
            major_text
        )

        minor = _safe_int(
            minor_text
        )

        if (
            major is None
            or minor is None
        ):
            continue

        root = decode_mount_field(
            left_fields[3]
        )

        mount_point = decode_mount_field(
            left_fields[4]
        )

        mount_options = (
            redact_mount_options(
                left_fields[5].split(",")
            )
        )

        optional_fields = tuple(
            left_fields[6:]
        )

        filesystem_type = (
            right_fields[0]
        )

        source = decode_mount_field(
            right_fields[1]
        )

        super_options = (
            redact_mount_options(
                right_fields[2].split(",")
            )
        )

        (
            shared,
            master,
            propagate_from,
            unbindable,
        ) = _propagation_fields(
            optional_fields
        )

        usage = (
            filesystem_usage(
                mount_point
            )
            if collect_usage
            else {}
        )

        output.append(
            LinuxMount(
                mount_id=mount_id,
                parent_mount_id=(
                    parent_mount_id
                ),
                major=major,
                minor=minor,
                root=root,
                mount_point=mount_point,
                mount_options=(
                    mount_options
                ),
                optional_fields=(
                    optional_fields
                ),
                filesystem_type=(
                    filesystem_type
                ),
                source=source,
                super_options=(
                    super_options
                ),
                propagation_shared=shared,
                propagation_master=master,
                propagation_from=(
                    propagate_from
                ),
                unbindable=unbindable,
                total_bytes=usage.get(
                    "total_bytes"
                ),
                free_bytes=usage.get(
                    "free_bytes"
                ),
                available_bytes=usage.get(
                    "available_bytes"
                ),
                used_bytes=usage.get(
                    "used_bytes"
                ),
                total_inodes=usage.get(
                    "total_inodes"
                ),
                free_inodes=usage.get(
                    "free_inodes"
                ),
                available_inodes=usage.get(
                    "available_inodes"
                ),
                used_inodes=usage.get(
                    "used_inodes"
                ),
                block_size=usage.get(
                    "block_size"
                ),
                fragment_size=usage.get(
                    "fragment_size"
                ),
                name_maximum=usage.get(
                    "name_maximum"
                ),
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_MOUNTS:
            break

    return tuple(output)


def collect_mounts(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxMount,
    ...
]:
    """Collect visible mount information."""

    text = _read_text(
        PROC_MOUNTINFO
    )

    if text is None:
        return ()

    return parse_mountinfo(
        text,
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Filesystem classification
# ---------------------------------------------------------------------------

_PSEUDO_FILESYSTEMS = frozenset(
    {
        "autofs",
        "bdev",
        "binfmt_misc",
        "bpf",
        "cgroup",
        "cgroup2",
        "configfs",
        "debugfs",
        "devpts",
        "devtmpfs",
        "efivarfs",
        "fusectl",
        "hugetlbfs",
        "mqueue",
        "nsfs",
        "proc",
        "pstore",
        "ramfs",
        "rpc_pipefs",
        "securityfs",
        "selinuxfs",
        "sysfs",
        "tmpfs",
        "tracefs",
    }
)

_REMOTE_FILESYSTEMS = frozenset(
    {
        "9p",
        "afs",
        "ceph",
        "cifs",
        "davfs",
        "fuse.sshfs",
        "glusterfs",
        "lustre",
        "nfs",
        "nfs4",
        "smb3",
    }
)


def filesystem_is_remote(
    filesystem_type: str,
    source: str,
) -> bool:
    """Return whether a filesystem is remote."""

    normalized = filesystem_type.lower()

    return (
        normalized
        in _REMOTE_FILESYSTEMS
        or source.startswith("//")
        or (
            ":"
            in source
            and not source.startswith(
                "/dev/"
            )
            and not source.startswith(
                "UUID="
            )
            and not source.startswith(
                "LABEL="
            )
        )
    )


def filesystem_is_pseudo(
    filesystem_type: str,
) -> bool:
    """Return whether a filesystem is virtual/pseudo."""

    normalized = filesystem_type.lower()

    return (
        normalized
        in _PSEUDO_FILESYSTEMS
        or normalized.startswith(
            "fusectl"
        )
    )


def _filesystem_identity(
    mount: LinuxMount,
    metadata: Mapping[str, Any] | None = None,
) -> str:
    """Build a stable filesystem identity."""

    metadata = metadata or {}

    uuid = _optional_text(
        metadata.get("uuid")
    )

    if uuid:
        return "uuid:" + uuid.lower()

    label = _optional_text(
        metadata.get("label")
    )

    if label:
        return (
            "label:"
            + label
            + "|"
            + mount.filesystem_type
        )

    return "|".join(
        (
            mount.filesystem_type,
            mount.source,
            mount.root,
        )
    )


def build_filesystems(
    mounts: Sequence[
        LinuxMount
    ],
    *,
    source_metadata: Mapping[
        str,
        Mapping[str, Any]
    ] | None = None,
) -> tuple[
    LinuxFilesystem,
    ...
]:
    """Build deduplicated filesystem identities from mounts."""

    source_metadata = (
        source_metadata
        or {}
    )

    output: dict[
        str,
        LinuxFilesystem,
    ] = {}

    for mount in mounts:
        metadata = (
            source_metadata.get(
                mount.source,
                {},
            )
        )

        filesystem_id = (
            _filesystem_identity(
                mount,
                metadata,
            )
        )

        if filesystem_id in output:
            continue

        output[filesystem_id] = (
            LinuxFilesystem(
                filesystem_id=(
                    filesystem_id
                ),
                source=mount.source,
                filesystem_type=(
                    mount.filesystem_type
                ),
                label=_optional_text(
                    metadata.get("label")
                ),
                uuid=_optional_text(
                    metadata.get("uuid")
                ),
                remote=(
                    filesystem_is_remote(
                        mount.filesystem_type,
                        mount.source,
                    )
                ),
                pseudo=(
                    filesystem_is_pseudo(
                        mount.filesystem_type
                    )
                ),
                read_only=(
                    "ro"
                    in mount.mount_options
                ),
                observed_at=(
                    mount.observed_at
                ),
            )
        )

    return tuple(
        output.values()
    )


# ---------------------------------------------------------------------------
# Sysfs block devices
# ---------------------------------------------------------------------------

def _parse_device_number(
    value: str | None,
) -> tuple[
    int | None,
    int | None,
]:
    """Parse a major:minor device number."""

    if (
        value is None
        or ":"
        not in value
    ):
        return (
            None,
            None,
        )

    major_text, minor_text = (
        value.split(
            ":",
            1,
        )
    )

    return (
        _safe_int(major_text),
        _safe_int(minor_text),
    )


def _scheduler_values(
    value: str | None,
) -> tuple[
    str | None,
    tuple[str, ...],
]:
    """Parse sysfs scheduler state."""

    if not value:
        return (
            None,
            (),
        )

    selected: str | None = None
    available: list[str] = []

    for item in value.split():
        if (
            item.startswith("[")
            and item.endswith("]")
        ):
            normalized = item[1:-1]
            selected = normalized
            available.append(normalized)

        else:
            available.append(item)

    return (
        selected,
        tuple(
            dict.fromkeys(
                available
            )
        ),
    )


def _parent_block_name(
    path: Path,
) -> str | None:
    """Resolve partition parent block device."""

    partition = _read_text(
        path / "partition",
        maximum_bytes=4096,
    )

    if partition is None:
        return None

    try:
        resolved = path.resolve()

    except (
        FileNotFoundError,
        OSError,
    ):
        return None

    parent = resolved.parent.name

    return (
        parent
        if parent
        and parent != path.name
        else None
    )


def _block_device_type(
    path: Path,
) -> str:
    """Infer block-device type."""

    name = path.name

    if (
        path / "partition"
    ).exists():
        return "partition"

    if (
        path / "dm"
    ).exists():
        dm_uuid = (
            _read_text(
                path / "dm" / "uuid",
                maximum_bytes=4096,
            )
            or ""
        ).lower()

        if dm_uuid.startswith(
            "crypt-"
        ):
            return "crypt"

        if dm_uuid.startswith(
            "lvm-"
        ):
            return "lvm"

        if dm_uuid.startswith(
            "mpath-"
        ):
            return "multipath"

        return "device_mapper"

    if (
        path / "md"
    ).exists():
        return "raid"

    if name.startswith("loop"):
        return "loop"

    if name.startswith("ram"):
        return "ram"

    if name.startswith("zram"):
        return "zram"

    if name.startswith("sr"):
        return "rom"

    return "disk"


def _block_subsystem(
    path: Path,
) -> str | None:
    """Read block subsystem name."""

    target = _read_link(
        path / "device" / "subsystem"
    )

    if target is None:
        return None

    return Path(target).name


def collect_sysfs_block_devices(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxBlockDevice,
    ...
]:
    """Collect block devices from sysfs."""

    observed_at = (
        observed_at
        or utc_now()
    )

    try:
        entries = tuple(
            SYS_CLASS_BLOCK.iterdir()
        )

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return ()

    output: list[
        LinuxBlockDevice
    ] = []

    for path in sorted(
        entries,
        key=lambda item: item.name,
    )[
        :MAX_BLOCK_DEVICES
    ]:
        major, minor = (
            _parse_device_number(
                _read_text(
                    path / "dev",
                    maximum_bytes=4096,
                )
            )
        )

        sectors = _safe_int(
            _read_text(
                path / "size",
                maximum_bytes=4096,
            )
        )

        logical_sector_size = _safe_int(
            _read_text(
                path
                / "queue"
                / "logical_block_size",
                maximum_bytes=4096,
            )
        )

        if logical_sector_size is None:
            logical_sector_size = (
                DEFAULT_LOGICAL_SECTOR_SIZE
            )

        size_bytes = (
            sectors
            * logical_sector_size
            if sectors is not None
            else None
        )

        (
            selected_scheduler,
            available_schedulers,
        ) = _scheduler_values(
            _read_text(
                path / "queue" / "scheduler",
                maximum_bytes=64 * 1024,
            )
        )

        device_type = (
            _block_device_type(path)
        )

        output.append(
            LinuxBlockDevice(
                name=path.name,
                kernel_name=path.name,
                device_path=(
                    "/dev/"
                    + path.name
                ),
                major=major,
                minor=minor,
                device_type=device_type,
                parent_name=(
                    _parent_block_name(path)
                ),
                size_bytes=size_bytes,
                logical_sector_size=(
                    logical_sector_size
                ),
                physical_sector_size=(
                    _safe_int(
                        _read_text(
                            path
                            / "queue"
                            / "physical_block_size",
                            maximum_bytes=4096,
                        )
                    )
                ),
                minimum_io_size=(
                    _safe_int(
                        _read_text(
                            path
                            / "queue"
                            / "minimum_io_size",
                            maximum_bytes=4096,
                        )
                    )
                ),
                optimal_io_size=(
                    _safe_int(
                        _read_text(
                            path
                            / "queue"
                            / "optimal_io_size",
                            maximum_bytes=4096,
                        )
                    )
                ),
                rotational=_safe_bool(
                    _read_text(
                        path
                        / "queue"
                        / "rotational",
                        maximum_bytes=4096,
                    )
                ),
                removable=_safe_bool(
                    _read_text(
                        path / "removable",
                        maximum_bytes=4096,
                    )
                ),
                read_only=_safe_bool(
                    _read_text(
                        path / "ro",
                        maximum_bytes=4096,
                    )
                ),
                scheduler=(
                    selected_scheduler
                ),
                available_schedulers=(
                    available_schedulers
                ),
                discard_granularity_bytes=(
                    _safe_int(
                        _read_text(
                            path
                            / "queue"
                            / "discard_granularity",
                            maximum_bytes=4096,
                        )
                    )
                ),
                discard_max_bytes=(
                    _safe_int(
                        _read_text(
                            path
                            / "queue"
                            / "discard_max_bytes",
                            maximum_bytes=4096,
                        )
                    )
                ),
                write_same_max_bytes=(
                    _safe_int(
                        _read_text(
                            path
                            / "queue"
                            / "write_same_max_bytes",
                            maximum_bytes=4096,
                        )
                    )
                ),
                vendor=_optional_text(
                    _read_text(
                        path
                        / "device"
                        / "vendor",
                        maximum_bytes=4096,
                    )
                ),
                model=_optional_text(
                    _read_text(
                        path
                        / "device"
                        / "model",
                        maximum_bytes=4096,
                    )
                ),
                revision=_optional_text(
                    _read_text(
                        path
                        / "device"
                        / "rev",
                        maximum_bytes=4096,
                    )
                ),
                serial=_optional_text(
                    _read_text(
                        path
                        / "device"
                        / "serial",
                        maximum_bytes=4096,
                    )
                ),
                world_wide_name=(
                    _optional_text(
                        _read_text(
                            path
                            / "device"
                            / "wwid",
                            maximum_bytes=4096,
                        )
                    )
                ),
                device_mapper_name=(
                    _optional_text(
                        _read_text(
                            path / "dm" / "name",
                            maximum_bytes=4096,
                        )
                    )
                ),
                device_mapper_uuid=(
                    _optional_text(
                        _read_text(
                            path / "dm" / "uuid",
                            maximum_bytes=4096,
                        )
                    )
                ),
                raid_level=(
                    _optional_text(
                        _read_text(
                            path / "md" / "level",
                            maximum_bytes=4096,
                        )
                    )
                ),
                raid_state=(
                    _optional_text(
                        _read_text(
                            path
                            / "md"
                            / "array_state",
                            maximum_bytes=4096,
                        )
                    )
                ),
                subsystem=(
                    _block_subsystem(path)
                ),
                sysfs_path=(
                    str(
                        path.resolve()
                    )
                ),
                observed_at=observed_at,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# lsblk enrichment
# ---------------------------------------------------------------------------

def _run_lsblk_json() -> Mapping[str, Any] | None:
    """Run bounded lsblk JSON enrichment."""

    executable = shutil.which(
        "lsblk"
    )

    if executable is None:
        return None

    columns = ",".join(
        (
            "NAME",
            "KNAME",
            "PATH",
            "MAJ:MIN",
            "TYPE",
            "PKNAME",
            "SIZE",
            "LOG-SEC",
            "PHY-SEC",
            "MIN-IO",
            "OPT-IO",
            "ROTA",
            "RM",
            "RO",
            "HOTPLUG",
            "SCHED",
            "VENDOR",
            "MODEL",
            "REV",
            "SERIAL",
            "WWN",
            "FSTYPE",
            "LABEL",
            "UUID",
            "PARTUUID",
            "PARTTYPE",
            "MOUNTPOINTS",
        )
    )

    try:
        completed = subprocess.run(
            (
                executable,
                "--json",
                "--bytes",
                "--paths",
                "--output",
                columns,
            ),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=COMMAND_TIMEOUT_SECONDS,
            env={
                "PATH": os.environ.get(
                    "PATH",
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
            },
        )

    except (
        OSError,
        subprocess.TimeoutExpired,
    ):
        return None

    if completed.returncode != 0:
        return None

    try:
        value = json.loads(
            completed.stdout[
                :MAX_COMMAND_OUTPUT_BYTES
            ].decode(
                "utf-8",
                errors="replace",
            )
        )

    except json.JSONDecodeError:
        return None

    return (
        value
        if isinstance(
            value,
            Mapping,
        )
        else None
    )


def _flatten_lsblk(
    nodes: Sequence[Any],
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Flatten the lsblk device tree."""

    output: list[
        Mapping[str, Any]
    ] = []

    def visit(
        node: Any,
        parent_name: str | None,
    ) -> None:
        if not isinstance(
            node,
            Mapping,
        ):
            return

        selected = dict(node)

        if (
            not selected.get("pkname")
            and parent_name
        ):
            selected["pkname"] = (
                parent_name
            )

        output.append(
            MappingProxyType(selected)
        )

        children = node.get(
            "children",
            (),
        )

        child_parent = (
            _optional_text(
                node.get("kname")
            )
            or _optional_text(
                node.get("name")
            )
        )

        if isinstance(
            children,
            list,
        ):
            for child in children:
                visit(
                    child,
                    child_parent,
                )

    for node in nodes:
        visit(
            node,
            None,
        )

    return tuple(output)


def _lsblk_index() -> Mapping[
    str,
    Mapping[str, Any]
]:
    """Build lsblk index by kernel name."""

    value = _run_lsblk_json()

    if value is None:
        return MappingProxyType({})

    nodes = value.get(
        "blockdevices",
        (),
    )

    if not isinstance(
        nodes,
        list,
    ):
        return MappingProxyType({})

    output: dict[
        str,
        Mapping[str, Any]
    ] = {}

    for item in _flatten_lsblk(
        nodes
    ):
        name = (
            _optional_text(
                item.get("kname")
            )
            or Path(
                _optional_text(
                    item.get("name")
                )
                or ""
            ).name
        )

        if name:
            output[name] = item

    return MappingProxyType(output)


def _mount_points_from_lsblk(
    value: Any,
) -> tuple[str, ...]:
    """Normalize lsblk mountpoint output."""

    if isinstance(
        value,
        list,
    ):
        return tuple(
            str(item)
            for item
            in value
            if item
        )

    selected = _optional_text(value)

    return (
        (
            selected,
        )
        if selected
        else ()
    )


def enrich_block_devices(
    devices: Sequence[
        LinuxBlockDevice
    ],
    *,
    lsblk: Mapping[
        str,
        Mapping[str, Any]
    ],
) -> tuple[
    LinuxBlockDevice,
    ...
]:
    """Merge optional lsblk metadata."""

    output: list[
        LinuxBlockDevice
    ] = []

    for device in devices:
        value = lsblk.get(
            device.kernel_name,
            {},
        )

        major = device.major
        minor = device.minor

        major_minor = _optional_text(
            value.get("maj:min")
        )

        if (
            major_minor
            and ":"
            in major_minor
        ):
            major_text, minor_text = (
                major_minor.split(
                    ":",
                    1,
                )
            )

            major = (
                _safe_int(major_text)
                if major is None
                else major
            )

            minor = (
                _safe_int(minor_text)
                if minor is None
                else minor
            )

        mount_points = (
            _mount_points_from_lsblk(
                value.get("mountpoints")
            )
        )

        output.append(
            LinuxBlockDevice(
                name=(
                    _optional_text(
                        value.get("name")
                    )
                    or device.name
                ),
                kernel_name=(
                    device.kernel_name
                ),
                device_path=(
                    _optional_text(
                        value.get("path")
                    )
                    or device.device_path
                ),
                major=major,
                minor=minor,
                device_type=(
                    _optional_text(
                        value.get("type")
                    )
                    or device.device_type
                ),
                parent_name=(
                    _optional_text(
                        value.get("pkname")
                    )
                    or device.parent_name
                ),
                size_bytes=(
                    _safe_int(
                        value.get("size")
                    )
                    if value.get("size")
                    is not None
                    else device.size_bytes
                ),
                logical_sector_size=(
                    _safe_int(
                        value.get("log-sec")
                    )
                    or device.logical_sector_size
                ),
                physical_sector_size=(
                    _safe_int(
                        value.get("phy-sec")
                    )
                    or device.physical_sector_size
                ),
                minimum_io_size=(
                    _safe_int(
                        value.get("min-io")
                    )
                    or device.minimum_io_size
                ),
                optimal_io_size=(
                    _safe_int(
                        value.get("opt-io")
                    )
                    or device.optimal_io_size
                ),
                rotational=(
                    _safe_bool(
                        value.get("rota")
                    )
                    if value.get("rota")
                    is not None
                    else device.rotational
                ),
                removable=(
                    _safe_bool(
                        value.get("rm")
                    )
                    if value.get("rm")
                    is not None
                    else device.removable
                ),
                read_only=(
                    _safe_bool(
                        value.get("ro")
                    )
                    if value.get("ro")
                    is not None
                    else device.read_only
                ),
                hotplug=(
                    _safe_bool(
                        value.get("hotplug")
                    )
                    if value.get("hotplug")
                    is not None
                    else device.hotplug
                ),
                scheduler=(
                    _optional_text(
                        value.get("sched")
                    )
                    or device.scheduler
                ),
                available_schedulers=(
                    device.available_schedulers
                ),
                discard_granularity_bytes=(
                    device.discard_granularity_bytes
                ),
                discard_max_bytes=(
                    device.discard_max_bytes
                ),
                write_same_max_bytes=(
                    device.write_same_max_bytes
                ),
                vendor=(
                    _optional_text(
                        value.get("vendor")
                    )
                    or device.vendor
                ),
                model=(
                    _optional_text(
                        value.get("model")
                    )
                    or device.model
                ),
                revision=(
                    _optional_text(
                        value.get("rev")
                    )
                    or device.revision
                ),
                serial=(
                    _optional_text(
                        value.get("serial")
                    )
                    or device.serial
                ),
                world_wide_name=(
                    _optional_text(
                        value.get("wwn")
                    )
                    or device.world_wide_name
                ),
                filesystem_type=(
                    _optional_text(
                        value.get("fstype")
                    )
                    or device.filesystem_type
                ),
                filesystem_label=(
                    _optional_text(
                        value.get("label")
                    )
                    or device.filesystem_label
                ),
                filesystem_uuid=(
                    _optional_text(
                        value.get("uuid")
                    )
                    or device.filesystem_uuid
                ),
                partition_uuid=(
                    _optional_text(
                        value.get("partuuid")
                    )
                    or device.partition_uuid
                ),
                partition_type=(
                    _optional_text(
                        value.get("parttype")
                    )
                    or device.partition_type
                ),
                mount_points=(
                    mount_points
                    or device.mount_points
                ),
                device_mapper_name=(
                    device.device_mapper_name
                ),
                device_mapper_uuid=(
                    device.device_mapper_uuid
                ),
                raid_level=(
                    device.raid_level
                ),
                raid_state=(
                    device.raid_state
                ),
                subsystem=device.subsystem,
                sysfs_path=(
                    device.sysfs_path
                ),
                observed_at=(
                    device.observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Disk statistics
# ---------------------------------------------------------------------------

def parse_diskstats(
    text: str,
) -> tuple[
    LinuxBlockStatistics,
    ...
]:
    """Parse /proc/diskstats."""

    output: list[
        LinuxBlockStatistics
    ] = []

    for line in text.splitlines():
        fields = line.split()

        if len(fields) < 14:
            continue

        major = _safe_int(fields[0])
        minor = _safe_int(fields[1])

        if (
            major is None
            or minor is None
        ):
            continue

        values = [
            _safe_int(value)
            for value
            in fields[3:]
        ]

        def selected(
            index: int,
        ) -> int | None:
            return (
                values[index]
                if index
                < len(values)
                else None
            )

        output.append(
            LinuxBlockStatistics(
                name=fields[2],
                major=major,
                minor=minor,
                reads_completed=selected(0),
                reads_merged=selected(1),
                sectors_read=selected(2),
                read_time_ms=selected(3),
                writes_completed=selected(4),
                writes_merged=selected(5),
                sectors_written=selected(6),
                write_time_ms=selected(7),
                io_in_progress=selected(8),
                io_time_ms=selected(9),
                weighted_io_time_ms=(
                    selected(10)
                ),
                discards_completed=(
                    selected(11)
                ),
                discards_merged=(
                    selected(12)
                ),
                sectors_discarded=(
                    selected(13)
                ),
                discard_time_ms=(
                    selected(14)
                ),
                flushes_completed=(
                    selected(15)
                ),
                flush_time_ms=selected(16),
            )
        )

    return tuple(output)


def collect_block_statistics(
) -> tuple[
    LinuxBlockStatistics,
    ...
]:
    """Collect kernel block statistics."""

    text = _read_text(
        PROC_DISKSTATS
    )

    if text is None:
        return ()

    return parse_diskstats(text)


# ---------------------------------------------------------------------------
# Device/source resolution
# ---------------------------------------------------------------------------

def _source_metadata(
    devices: Sequence[
        LinuxBlockDevice
    ],
) -> Mapping[
    str,
    Mapping[str, Any]
]:
    """Index filesystem metadata by device source."""

    output: dict[
        str,
        Mapping[str, Any]
    ] = {}

    for device in devices:
        metadata = MappingProxyType(
            {
                "uuid": (
                    device.filesystem_uuid
                ),
                "label": (
                    device.filesystem_label
                ),
                "filesystem_type": (
                    device.filesystem_type
                ),
            }
        )

        candidates = {
            device.device_path,
            (
                "/dev/"
                + device.kernel_name
            ),
        }

        if device.device_mapper_name:
            candidates.add(
                (
                    "/dev/mapper/"
                    + device.device_mapper_name
                )
            )

        if device.filesystem_uuid:
            candidates.add(
                (
                    "UUID="
                    + device.filesystem_uuid
                )
            )

        if device.filesystem_label:
            candidates.add(
                (
                    "LABEL="
                    + device.filesystem_label
                )
            )

        for candidate in candidates:
            if candidate:
                output[candidate] = metadata

    return MappingProxyType(output)


def _device_by_number(
    devices: Sequence[
        LinuxBlockDevice
    ],
) -> Mapping[
    str,
    LinuxBlockDevice
]:
    """Index devices by major:minor."""

    return MappingProxyType(
        {
            _device_key(
                device.major,
                device.minor,
            ): device
            for device
            in devices
            if (
                device.major is not None
                and device.minor is not None
            )
        }
    )


def _device_by_path(
    devices: Sequence[
        LinuxBlockDevice
    ],
) -> Mapping[
    str,
    LinuxBlockDevice
]:
    """Index devices by supported source path."""

    output: dict[
        str,
        LinuxBlockDevice
    ] = {}

    for device in devices:
        paths = {
            device.device_path,
            (
                "/dev/"
                + device.kernel_name
            ),
        }

        if device.device_mapper_name:
            paths.add(
                (
                    "/dev/mapper/"
                    + device.device_mapper_name
                )
            )

        if device.filesystem_uuid:
            paths.add(
                (
                    "UUID="
                    + device.filesystem_uuid
                )
            )

        if device.filesystem_label:
            paths.add(
                (
                    "LABEL="
                    + device.filesystem_label
                )
            )

        for path in paths:
            if path:
                output[path] = device

    return MappingProxyType(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _block_metrics(
    host_id: str,
    device: LinuxBlockDevice,
    statistics: LinuxBlockStatistics | None,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build block-device metrics."""

    resource_id = block_device_resource_id(
        host_id,
        device,
    )

    output: list[
        LinuxMetric
    ] = []

    if device.size_bytes is not None:
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name="system.disk.size",
                value=float(
                    device.size_bytes
                ),
                unit="By",
                timestamp=device.observed_at,
                dimensions={
                    "device.name": (
                        device.kernel_name
                    ),
                },
            )
        )

    if statistics is None:
        return tuple(output)

    sector_size = (
        device.logical_sector_size
        or DEFAULT_LOGICAL_SECTOR_SIZE
    )

    values = (
        (
            "system.disk.operations.read",
            statistics.reads_completed,
            "{operation}",
        ),
        (
            "system.disk.operations.write",
            statistics.writes_completed,
            "{operation}",
        ),
        (
            "system.disk.merged.read",
            statistics.reads_merged,
            "{operation}",
        ),
        (
            "system.disk.merged.write",
            statistics.writes_merged,
            "{operation}",
        ),
        (
            "system.disk.io.read",
            (
                statistics.sectors_read
                * sector_size
                if statistics.sectors_read
                is not None
                else None
            ),
            "By",
        ),
        (
            "system.disk.io.write",
            (
                statistics.sectors_written
                * sector_size
                if statistics.sectors_written
                is not None
                else None
            ),
            "By",
        ),
        (
            "system.disk.operation_time.read",
            (
                statistics.read_time_ms
                / 1000
                if statistics.read_time_ms
                is not None
                else None
            ),
            "s",
        ),
        (
            "system.disk.operation_time.write",
            (
                statistics.write_time_ms
                / 1000
                if statistics.write_time_ms
                is not None
                else None
            ),
            "s",
        ),
        (
            "system.disk.io.active",
            statistics.io_in_progress,
            "{operation}",
        ),
        (
            "system.disk.io.time",
            (
                statistics.io_time_ms
                / 1000
                if statistics.io_time_ms
                is not None
                else None
            ),
            "s",
        ),
        (
            "system.disk.io.weighted_time",
            (
                statistics.weighted_io_time_ms
                / 1000
                if statistics.weighted_io_time_ms
                is not None
                else None
            ),
            "s",
        ),
        (
            "system.disk.discards",
            statistics.discards_completed,
            "{operation}",
        ),
        (
            "system.disk.flushes",
            statistics.flushes_completed,
            "{operation}",
        ),
    )

    for name, value, unit in values:
        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=name,
                value=float(value),
                unit=unit,
                metric_type=(
                    LinuxMetricType.GAUGE
                    if name
                    == "system.disk.io.active"
                    else LinuxMetricType.COUNTER
                ),
                timestamp=device.observed_at,
                dimensions={
                    "device.name": (
                        device.kernel_name
                    ),
                },
            )
        )

    return tuple(output)


def _mount_metrics(
    host_id: str,
    mount: LinuxMount,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build filesystem and inode metrics."""

    resource_id = mount_resource_id(
        host_id,
        mount,
    )

    output: list[
        LinuxMetric
    ] = []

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
            "system.filesystem.free",
            mount.free_bytes,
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
        (
            "system.filesystem.inodes.free",
            mount.free_inodes,
            "{inode}",
        ),
    )

    for name, value, unit in values:
        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=name,
                value=float(value),
                unit=unit,
                timestamp=mount.observed_at,
                dimensions={
                    "filesystem.mountpoint": (
                        mount.mount_point
                    ),
                    "filesystem.type": (
                        mount.filesystem_type
                    ),
                },
            )
        )

    if (
        mount.total_bytes is not None
        and mount.total_bytes > 0
        and mount.used_bytes is not None
    ):
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=(
                    "system.filesystem.utilization"
                ),
                value=(
                    mount.used_bytes
                    / mount.total_bytes
                    * 100.0
                ),
                unit="%",
                timestamp=mount.observed_at,
                dimensions={
                    "filesystem.mountpoint": (
                        mount.mount_point
                    ),
                    "filesystem.type": (
                        mount.filesystem_type
                    ),
                },
            )
        )

    if (
        mount.total_inodes is not None
        and mount.total_inodes > 0
        and mount.used_inodes is not None
    ):
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=(
                    "system.filesystem.inodes.utilization"
                ),
                value=(
                    mount.used_inodes
                    / mount.total_inodes
                    * 100.0
                ),
                unit="%",
                timestamp=mount.observed_at,
                dimensions={
                    "filesystem.mountpoint": (
                        mount.mount_point
                    ),
                    "filesystem.type": (
                        mount.filesystem_type
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_storage_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxStorageCollection:
    """Collect Linux storage inventory and telemetry."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    devices = collect_sysfs_block_devices(
        observed_at=observed_at
    )

    lsblk = _lsblk_index()

    if lsblk:
        devices = enrich_block_devices(
            devices,
            lsblk=lsblk,
        )

    elif shutil.which("lsblk") is None:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.STORAGE,
                code="lsblk_unavailable",
                message=(
                    "The lsblk command was unavailable; "
                    "filesystem labels, UUIDs, partition "
                    "metadata, and device topology may be incomplete."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    mounts = collect_mounts(
        observed_at=observed_at
    )

    source_metadata = _source_metadata(
        devices
    )

    filesystems = build_filesystems(
        mounts,
        source_metadata=(
            source_metadata
        ),
    )

    block_statistics = (
        collect_block_statistics()
    )

    statistics_by_device = {
        _device_key(
            value.major,
            value.minor,
        ): value
        for value
        in block_statistics
    }

    device_by_number = (
        _device_by_number(devices)
    )

    device_by_path = (
        _device_by_path(devices)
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

    devices_by_name = {
        device.kernel_name: device
        for device
        in devices
    }

    for device in devices:
        resource_id = (
            block_device_resource_id(
                identity.host_id,
                device,
            )
        )

        resource_kind = (
            LinuxResourceKind.PARTITION
            if device.device_type
            == "partition"
            else LinuxResourceKind.BLOCK_DEVICE
        )

        state = (
            LinuxState.INACTIVE
            if device.read_only
            and device.size_bytes == 0
            else LinuxState.ACTIVE
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=resource_kind,
                name=(
                    device.device_mapper_name
                    or device.name
                ),
                state=state,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "kernel_name": (
                        device.kernel_name
                    ),
                    "device_path": (
                        device.device_path
                    ),
                    "major": device.major,
                    "minor": device.minor,
                    "device_type": (
                        device.device_type
                    ),
                    "parent_name": (
                        device.parent_name
                    ),
                    "size_bytes": (
                        device.size_bytes
                    ),
                    "logical_sector_size": (
                        device.logical_sector_size
                    ),
                    "physical_sector_size": (
                        device.physical_sector_size
                    ),
                    "minimum_io_size": (
                        device.minimum_io_size
                    ),
                    "optimal_io_size": (
                        device.optimal_io_size
                    ),
                    "rotational": (
                        device.rotational
                    ),
                    "removable": (
                        device.removable
                    ),
                    "read_only": (
                        device.read_only
                    ),
                    "hotplug": device.hotplug,
                    "scheduler": (
                        device.scheduler
                    ),
                    "available_schedulers": (
                        device.available_schedulers
                    ),
                    "discard_granularity_bytes": (
                        device.discard_granularity_bytes
                    ),
                    "discard_max_bytes": (
                        device.discard_max_bytes
                    ),
                    "write_same_max_bytes": (
                        device.write_same_max_bytes
                    ),
                    "vendor": device.vendor,
                    "model": device.model,
                    "revision": (
                        device.revision
                    ),
                    "serial": device.serial,
                    "world_wide_name": (
                        device.world_wide_name
                    ),
                    "filesystem_type": (
                        device.filesystem_type
                    ),
                    "filesystem_label": (
                        device.filesystem_label
                    ),
                    "filesystem_uuid": (
                        device.filesystem_uuid
                    ),
                    "partition_uuid": (
                        device.partition_uuid
                    ),
                    "partition_type": (
                        device.partition_type
                    ),
                    "mount_points": (
                        device.mount_points
                    ),
                    "device_mapper_name": (
                        device.device_mapper_name
                    ),
                    "device_mapper_uuid": (
                        device.device_mapper_uuid
                    ),
                    "raid_level": (
                        device.raid_level
                    ),
                    "raid_state": (
                        device.raid_state
                    ),
                    "subsystem": (
                        device.subsystem
                    ),
                    "sysfs_path": (
                        device.sysfs_path
                    ),
                },
                labels={
                    "device.name": (
                        device.kernel_name
                    ),
                    "device.type": (
                        device.device_type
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

        if (
            device.parent_name
            and device.parent_name
            in devices_by_name
        ):
            parent = devices_by_name[
                device.parent_name
            ]

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        block_device_resource_id(
                            identity.host_id,
                            parent,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.BACKED_BY
                    ),
                    observed_at=observed_at,
                    attributes={
                        "storage.relationship": (
                            "parent_device"
                        ),
                    },
                )
            )

        statistics = (
            statistics_by_device.get(
                _device_key(
                    device.major,
                    device.minor,
                )
            )
            if (
                device.major is not None
                and device.minor is not None
            )
            else None
        )

        metrics.extend(
            _block_metrics(
                identity.host_id,
                device,
                statistics,
            )
        )

    filesystem_ids: dict[
        str,
        str,
    ] = {}

    for filesystem in filesystems:
        resource_id = (
            filesystem_resource_id(
                identity.host_id,
                filesystem,
            )
        )

        filesystem_ids[
            filesystem.filesystem_id
        ] = resource_id

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.FILESYSTEM
                ),
                name=(
                    filesystem.label
                    or filesystem.source
                    or filesystem.filesystem_type
                ),
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "filesystem_id": (
                        filesystem.filesystem_id
                    ),
                    "source": (
                        filesystem.source
                    ),
                    "filesystem_type": (
                        filesystem.filesystem_type
                    ),
                    "label": filesystem.label,
                    "uuid": filesystem.uuid,
                    "remote": (
                        filesystem.remote
                    ),
                    "pseudo": (
                        filesystem.pseudo
                    ),
                    "read_only": (
                        filesystem.read_only
                    ),
                },
                labels={
                    "filesystem.type": (
                        filesystem.filesystem_type
                    ),
                },
            )
        )

        source_device = (
            device_by_path.get(
                filesystem.source
            )
        )

        if source_device is not None:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        block_device_resource_id(
                            identity.host_id,
                            source_device,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.BACKED_BY
                    ),
                    observed_at=observed_at,
                )
            )

    filesystems_by_identity = {
        filesystem.filesystem_id:
            filesystem
        for filesystem
        in filesystems
    }

    mount_to_filesystem: dict[
        int,
        str,
    ] = {}

    for mount in mounts:
        metadata = source_metadata.get(
            mount.source,
            {},
        )

        filesystem_identity = (
            _filesystem_identity(
                mount,
                metadata,
            )
        )

        filesystem_id = (
            filesystem_ids.get(
                filesystem_identity
            )
        )

        if filesystem_id is None:
            # Defensive fallback for unexpected deduplication mismatch.
            fallback = LinuxFilesystem(
                filesystem_id=(
                    filesystem_identity
                ),
                source=mount.source,
                filesystem_type=(
                    mount.filesystem_type
                ),
                observed_at=observed_at,
            )

            filesystem_id = (
                filesystem_resource_id(
                    identity.host_id,
                    fallback,
                )
            )

        mount_to_filesystem[
            mount.mount_id
        ] = filesystem_id

        resource_id = mount_resource_id(
            identity.host_id,
            mount,
        )

        mount_state = (
            LinuxState.ACTIVE
            if os.path.ismount(
                mount.mount_point
            )
            or mount.mount_point == "/"
            else LinuxState.UNKNOWN
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=LinuxResourceKind.MOUNT,
                name=mount.mount_point,
                state=mount_state,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "mount_id": (
                        mount.mount_id
                    ),
                    "parent_mount_id": (
                        mount.parent_mount_id
                    ),
                    "major": mount.major,
                    "minor": mount.minor,
                    "root": mount.root,
                    "mount_point": (
                        mount.mount_point
                    ),
                    "mount_options": (
                        mount.mount_options
                    ),
                    "optional_fields": (
                        mount.optional_fields
                    ),
                    "filesystem_type": (
                        mount.filesystem_type
                    ),
                    "source": mount.source,
                    "super_options": (
                        mount.super_options
                    ),
                    "propagation_shared": (
                        mount.propagation_shared
                    ),
                    "propagation_master": (
                        mount.propagation_master
                    ),
                    "propagation_from": (
                        mount.propagation_from
                    ),
                    "unbindable": (
                        mount.unbindable
                    ),
                    "total_bytes": (
                        mount.total_bytes
                    ),
                    "free_bytes": (
                        mount.free_bytes
                    ),
                    "available_bytes": (
                        mount.available_bytes
                    ),
                    "used_bytes": (
                        mount.used_bytes
                    ),
                    "total_inodes": (
                        mount.total_inodes
                    ),
                    "free_inodes": (
                        mount.free_inodes
                    ),
                    "available_inodes": (
                        mount.available_inodes
                    ),
                    "used_inodes": (
                        mount.used_inodes
                    ),
                    "block_size": (
                        mount.block_size
                    ),
                    "fragment_size": (
                        mount.fragment_size
                    ),
                    "name_maximum": (
                        mount.name_maximum
                    ),
                },
                labels={
                    "filesystem.mountpoint": (
                        mount.mount_point
                    ),
                    "filesystem.type": (
                        mount.filesystem_type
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

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    filesystem_id
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.MOUNTED_ON
                ),
                observed_at=observed_at,
            )
        )

        source_device = device_by_number.get(
            _device_key(
                mount.major,
                mount.minor,
            )
        )

        if source_device is None:
            source_device = (
                device_by_path.get(
                    mount.source
                )
            )

        if source_device is not None:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        filesystem_id
                    ),
                    target_resource_id=(
                        block_device_resource_id(
                            identity.host_id,
                            source_device,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.BACKED_BY
                    ),
                    observed_at=observed_at,
                )
            )

        metrics.extend(
            _mount_metrics(
                identity.host_id,
                mount,
            )
        )

    for mount in mounts:
        if (
            mount.mount_id
            == mount.parent_mount_id
        ):
            continue

        child_id = mount_resource_id(
            identity.host_id,
            mount,
        )

        parent_mount = next(
            (
                candidate
                for candidate
                in mounts
                if candidate.mount_id
                == mount.parent_mount_id
            ),
            None,
        )

        if parent_mount is None:
            continue

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    child_id
                ),
                target_resource_id=(
                    mount_resource_id(
                        identity.host_id,
                        parent_mount,
                    )
                ),
                relationship=(
                    LinuxRelationshipType.BELONGS_TO
                ),
                observed_at=observed_at,
                attributes={
                    "storage.relationship": (
                        "parent_mount"
                    ),
                },
            )
        )

    device_type_counts = Counter(
        device.device_type
        for device
        in devices
    )

    filesystem_type_counts = Counter(
        mount.filesystem_type
        for mount
        in mounts
    )

    remote_mount_count = sum(
        1
        for filesystem
        in filesystems
        if filesystem.remote
    )

    read_only_mount_count = sum(
        1
        for mount
        in mounts
        if "ro"
        in mount.mount_options
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.devices"
                ),
                value=float(
                    len(devices)
                ),
                unit="{device}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.filesystems"
                ),
                value=float(
                    len(filesystems)
                ),
                unit="{filesystem}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.mounts"
                ),
                value=float(
                    len(mounts)
                ),
                unit="{mount}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.remote_mounts"
                ),
                value=float(
                    remote_mount_count
                ),
                unit="{mount}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.read_only_mounts"
                ),
                value=float(
                    read_only_mount_count
                ),
                unit="{mount}",
                timestamp=observed_at,
            ),
        )
    )

    for device_type, count in sorted(
        device_type_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.devices.by_type"
                ),
                value=float(count),
                unit="{device}",
                timestamp=observed_at,
                dimensions={
                    "device.type": (
                        device_type
                    ),
                },
            )
        )

    for filesystem_type, count in sorted(
        filesystem_type_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.storage.mounts.by_filesystem"
                ),
                value=float(count),
                unit="{mount}",
                timestamp=observed_at,
                dimensions={
                    "filesystem.type": (
                        filesystem_type
                    ),
                },
            )
        )

    highly_used_mounts = tuple(
        mount.mount_point
        for mount
        in mounts
        if (
            mount.total_bytes is not None
            and mount.total_bytes > 0
            and mount.used_bytes is not None
            and (
                mount.used_bytes
                / mount.total_bytes
            )
            >= 0.90
            and not filesystem_is_pseudo(
                mount.filesystem_type
            )
        )
    )

    if highly_used_mounts:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.STORAGE,
                code=(
                    "filesystem_high_utilization"
                ),
                message=(
                    f"{len(highly_used_mounts)} "
                    "filesystem mount(s) are at or "
                    "above 90% capacity."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "mount_points": (
                        highly_used_mounts[
                            :1000
                        ]
                    ),
                    "threshold": 0.90,
                },
            )
        )

    return LinuxStorageCollection(
        identity=identity,
        block_devices=devices,
        filesystems=filesystems,
        mounts=mounts,
        block_statistics=(
            block_statistics
        ),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "block_device_count": len(
                devices
            ),
            "filesystem_count": len(
                filesystems
            ),
            "mount_count": len(
                mounts
            ),
            "remote_mount_count": (
                remote_mount_count
            ),
            "read_only_mount_count": (
                read_only_mount_count
            ),
            "high_utilization_mount_count": (
                len(
                    highly_used_mounts
                )
            ),
            "lsblk_available": (
                shutil.which("lsblk")
                is not None
            ),
        },
    )


def collect_storage_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect storage through the common domain contract."""

    collected = collect_storage_domain(
        identity=identity
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.STORAGE,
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
    "LinuxBlockDevice",
    "LinuxBlockStatistics",
    "LinuxFilesystem",
    "LinuxMount",
    "LinuxStorageCollection",
    "block_device_resource_id",
    "build_filesystems",
    "collect_block_statistics",
    "collect_mounts",
    "collect_storage_domain",
    "collect_storage_result",
    "collect_sysfs_block_devices",
    "decode_mount_field",
    "enrich_block_devices",
    "filesystem_is_pseudo",
    "filesystem_is_remote",
    "filesystem_resource_id",
    "filesystem_usage",
    "mount_resource_id",
    "parse_diskstats",
    "parse_mountinfo",
    "redact_mount_options",
]
