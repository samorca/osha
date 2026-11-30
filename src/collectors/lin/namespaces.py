"""
Linux namespace inventory and relationship collector.

Coverage:

- mount namespaces
- PID namespaces
- PID-for-children namespaces
- network namespaces
- UTS namespaces
- IPC namespaces
- user namespaces
- cgroup namespaces
- time namespaces
- time-for-children namespaces
- namespace device and inode identity
- process membership
- host namespace identification using PID 1
- namespace ownership metadata from procfs links
- user namespace UID and GID mappings
- user namespace setgroups posture
- PID namespace nesting level where visible
- namespace-to-process relationships
- host-to-namespace relationships
- lightweight container correlation through init PIDs
- namespace inventory metrics

Primary sources:

- /proc/<pid>/ns/*
- /proc/<pid>/uid_map
- /proc/<pid>/gid_map
- /proc/<pid>/setgroups
- /proc/<pid>/status

Namespace identity is based on both namespace type and inode. The same inode
number can theoretically appear in different namespace types and must not be
treated as globally unique.

Security boundary:

This collector reads kernel-generated namespace metadata only. It does not:

- enter namespaces
- call setns or unshare
- inspect process memory
- read process environment values
- modify UID/GID mappings
- move processes
- access container filesystem contents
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

MAX_NAMESPACE_TYPES = 64
MAX_NAMESPACES = 2_000_000
MAX_PROCESSES = 2_000_000
MAX_MEMBERS_PER_NAMESPACE = 2_000_000
MAX_MAPPING_ENTRIES = 100_000
MAX_FILE_BYTES = 16 * 1024 * 1024

_NAMESPACE_LINK = re.compile(
    r"^(?P<type>[A-Za-z0-9_]+):"
    r"\[(?P<inode>\d+)\]$"
)

# Canonical names used by current Linux kernels. Unknown namespace names are
# still collected because a future kernel may add another namespace type.
KNOWN_NAMESPACE_TYPES = frozenset(
    {
        "mnt",
        "pid",
        "pid_for_children",
        "net",
        "uts",
        "ipc",
        "user",
        "cgroup",
        "time",
        "time_for_children",
    }
)

_NAMESPACE_DISPLAY_NAMES = MappingProxyType(
    {
        "mnt": "mount",
        "pid": "pid",
        "pid_for_children": (
            "pid_for_children"
        ),
        "net": "network",
        "uts": "uts",
        "ipc": "ipc",
        "user": "user",
        "cgroup": "cgroup",
        "time": "time",
        "time_for_children": (
            "time_for_children"
        ),
    }
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxIDMapping:
    """One user-namespace identity mapping."""

    inside_id: int
    outside_id: int
    length: int

    @property
    def inside_end(
        self,
    ) -> int:
        """Return inclusive final namespace-local ID."""

        return (
            self.inside_id
            + self.length
            - 1
        )

    @property
    def outside_end(
        self,
    ) -> int:
        """Return inclusive final host-visible ID."""

        return (
            self.outside_id
            + self.length
            - 1
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNamespaceMember:
    """One process associated with a namespace."""

    pid: int
    process_resource_id: str | None = None

    process_name: str | None = None
    process_state: str | None = None

    namespace_pid: int | None = None
    namespace_pid_hierarchy: tuple[
        int,
        ...
    ] = ()

    leader: bool = False


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxNamespace:
    """One deduplicated Linux namespace."""

    namespace_type: str
    inode: int
    device: int | None = None

    identifier: str | None = None

    host_namespace: bool = False

    representative_pid: int | None = None
    owner_uid: int | None = None
    owner_gid: int | None = None

    members: tuple[
        LinuxNamespaceMember,
        ...
    ] = ()

    uid_mappings: tuple[
        LinuxIDMapping,
        ...
    ] = ()

    gid_mappings: tuple[
        LinuxIDMapping,
        ...
    ] = ()

    setgroups_allowed: bool | None = None

    nesting_level: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "members",
            "uid_mappings",
            "gid_mappings",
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
class LinuxNamespacesCollection:
    """Detailed namespace-domain result."""

    identity: LinuxSystemIdentity

    namespaces: tuple[
        LinuxNamespace,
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
            "namespaces",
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
        IsADirectoryError,
        OSError,
    ):
        return None


def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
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
    ).strip()


def _read_link(
    path: Path,
) -> str | None:
    """Read one procfs symbolic link."""

    try:
        return os.readlink(path)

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
    """Parse an optional decimal integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            10,
        )

    except ValueError:
        return None


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(value).strip()

    return text if text else None


def _stable_digest(
    value: str,
) -> str:
    """Return short deterministic digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


# ---------------------------------------------------------------------------
# IDs
# ---------------------------------------------------------------------------

def namespace_resource_id(
    host_id: str,
    namespace_type: str,
    inode: int,
) -> str:
    """Build the canonical namespace resource ID."""

    return (
        f"{host_id}/namespace/"
        f"{namespace_type}/"
        f"{inode}"
    )


def namespace_identity(
    namespace_type: str,
    inode: int,
) -> tuple[str, int]:
    """Return deduplication identity."""

    return (
        namespace_type,
        inode,
    )


# ---------------------------------------------------------------------------
# Link and status parsing
# ---------------------------------------------------------------------------

def parse_namespace_link(
    value: str,
) -> tuple[
    str,
    int,
] | None:
    """Parse `net:[4026531992]`-style namespace links."""

    match = _NAMESPACE_LINK.fullmatch(
        value.strip()
    )

    if match is None:
        return None

    return (
        match.group("type"),
        int(
            match.group("inode")
        ),
    )


def parse_status(
    text: str,
) -> Mapping[str, str]:
    """Parse selected process-status fields."""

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

    return MappingProxyType(output)


def parse_id_mapping(
    text: str | None,
) -> tuple[
    LinuxIDMapping,
    ...
]:
    """Parse /proc/<pid>/{uid,gid}_map."""

    if not text:
        return ()

    output: list[
        LinuxIDMapping
    ] = []

    for line in text.splitlines():
        fields = line.split()

        if len(fields) < 3:
            continue

        inside_id = _safe_int(
            fields[0]
        )

        outside_id = _safe_int(
            fields[1]
        )

        length = _safe_int(
            fields[2]
        )

        if (
            inside_id is None
            or outside_id is None
            or length is None
            or length <= 0
        ):
            continue

        output.append(
            LinuxIDMapping(
                inside_id=inside_id,
                outside_id=outside_id,
                length=length,
            )
        )

        if len(output) >= MAX_MAPPING_ENTRIES:
            break

    return tuple(output)


def parse_namespace_pid_hierarchy(
    value: str | None,
) -> tuple[int, ...]:
    """Parse NSpid from /proc/<pid>/status."""

    if not value:
        return ()

    output: list[int] = []

    for field in value.split():
        pid = _safe_int(field)

        if pid is not None and pid >= 0:
            output.append(pid)

    return tuple(output)


def parse_setgroups(
    value: str | None,
) -> bool | None:
    """Parse user namespace setgroups posture."""

    normalized = (
        value.strip().lower()
        if value
        else ""
    )

    if normalized == "allow":
        return True

    if normalized == "deny":
        return False

    return None


# ---------------------------------------------------------------------------
# Process namespace scanning
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class _ProcessNamespaceReference:
    """Internal namespace reference discovered from one process."""

    pid: int
    namespace_type: str
    inode: int
    device: int | None
    identifier: str

    process_name: str | None
    process_state: str | None

    namespace_pid: int | None
    namespace_pid_hierarchy: tuple[int, ...]

    owner_uid: int | None
    owner_gid: int | None


def visible_process_ids() -> tuple[int, ...]:
    """Return all numeric process directories visible in procfs."""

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
    )[
        :MAX_PROCESSES
    ]


def _namespace_stat(
    path: Path,
) -> tuple[
    int | None,
    int | None,
    int | None,
]:
    """Return namespace inode, device, and owner UID."""

    try:
        metadata = path.stat()

    except (
        FileNotFoundError,
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return (
            None,
            None,
            None,
        )

    return (
        metadata.st_ino,
        metadata.st_dev,
        metadata.st_uid,
    )


def collect_process_namespace_references(
    pid: int,
) -> tuple[
    _ProcessNamespaceReference,
    ...
]:
    """Collect all namespace references for one process."""

    process_path = (
        PROC / str(pid)
    )

    namespace_path = (
        process_path / "ns"
    )

    status_text = _read_text(
        process_path / "status",
        maximum_bytes=1024 * 1024,
    )

    status = (
        parse_status(status_text)
        if status_text is not None
        else {}
    )

    process_name = _optional_text(
        status.get("Name")
    )

    process_state = _optional_text(
        status.get("State")
    )

    namespace_pid_hierarchy = (
        parse_namespace_pid_hierarchy(
            status.get("NSpid")
        )
    )

    namespace_pid = (
        namespace_pid_hierarchy[-1]
        if namespace_pid_hierarchy
        else pid
    )

    try:
        entries = tuple(
            namespace_path.iterdir()
        )[
            :MAX_NAMESPACE_TYPES
        ]

    except (
        FileNotFoundError,
        ProcessLookupError,
        PermissionError,
        OSError,
    ):
        return ()

    output: list[
        _ProcessNamespaceReference
    ] = []

    for path in entries:
        target = _read_link(path)

        if target is None:
            continue

        parsed = parse_namespace_link(
            target
        )

        if parsed is None:
            continue

        namespace_type, link_inode = (
            parsed
        )

        (
            stat_inode,
            device,
            owner_uid,
        ) = _namespace_stat(path)

        inode = (
            stat_inode
            if stat_inode is not None
            else link_inode
        )

        try:
            owner_gid = path.stat().st_gid

        except (
            FileNotFoundError,
            ProcessLookupError,
            PermissionError,
            OSError,
        ):
            owner_gid = None

        output.append(
            _ProcessNamespaceReference(
                pid=pid,
                namespace_type=(
                    namespace_type
                ),
                inode=inode,
                device=device,
                identifier=target,
                process_name=process_name,
                process_state=(
                    process_state
                ),
                namespace_pid=(
                    namespace_pid
                ),
                namespace_pid_hierarchy=(
                    namespace_pid_hierarchy
                ),
                owner_uid=owner_uid,
                owner_gid=owner_gid,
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


def collect_host_namespace_identities(
) -> frozenset[
    tuple[str, int]
]:
    """
    Return namespace identities associated with PID 1.

    In a containerized collector PID 1 represents the collector's visible
    namespace set, which may differ from the physical host. The result is
    therefore the visible host namespace boundary, not a claim about a
    namespace outside the collector's procfs view.
    """

    return frozenset(
        namespace_identity(
            reference.namespace_type,
            reference.inode,
        )
        for reference
        in collect_process_namespace_references(
            1
        )
    )


# ---------------------------------------------------------------------------
# Namespace aggregation
# ---------------------------------------------------------------------------

def _representative_pid(
    references: Sequence[
        _ProcessNamespaceReference
    ],
) -> int | None:
    """Choose a stable representative process."""

    if not references:
        return None

    pid_one = next(
        (
            reference.pid
            for reference
            in references
            if reference.pid == 1
        ),
        None,
    )

    if pid_one is not None:
        return pid_one

    namespace_init = next(
        (
            reference.pid
            for reference
            in references
            if reference.namespace_pid == 1
        ),
        None,
    )

    if namespace_init is not None:
        return namespace_init

    return min(
        reference.pid
        for reference
        in references
    )


def _member_is_leader(
    reference: _ProcessNamespaceReference,
    namespace_type: str,
    representative_pid: int | None,
) -> bool:
    """Determine namespace leader semantics."""

    if namespace_type in {
        "pid",
        "pid_for_children",
    }:
        return (
            reference.namespace_pid == 1
        )

    return (
        reference.pid
        == representative_pid
    )


def _collect_user_namespace_metadata(
    representative_pid: int | None,
) -> tuple[
    tuple[LinuxIDMapping, ...],
    tuple[LinuxIDMapping, ...],
    bool | None,
]:
    """Collect user namespace identity maps."""

    if representative_pid is None:
        return (
            (),
            (),
            None,
        )

    process_path = (
        PROC
        / str(
            representative_pid
        )
    )

    uid_mappings = parse_id_mapping(
        _read_text(
            process_path / "uid_map",
            maximum_bytes=1024 * 1024,
        )
    )

    gid_mappings = parse_id_mapping(
        _read_text(
            process_path / "gid_map",
            maximum_bytes=1024 * 1024,
        )
    )

    setgroups_allowed = parse_setgroups(
        _read_text(
            process_path / "setgroups",
            maximum_bytes=4096,
        )
    )

    return (
        uid_mappings,
        gid_mappings,
        setgroups_allowed,
    )


def aggregate_namespaces(
    references: Sequence[
        _ProcessNamespaceReference
    ],
    *,
    host_identities: frozenset[
        tuple[str, int]
    ],
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
    observed_at: Any | None = None,
) -> tuple[
    LinuxNamespace,
    ...
]:
    """Deduplicate process namespace references."""

    observed_at = (
        observed_at
        or utc_now()
    )

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    grouped: defaultdict[
        tuple[str, int],
        list[
            _ProcessNamespaceReference
        ],
    ] = defaultdict(list)

    for reference in references:
        grouped[
            namespace_identity(
                reference.namespace_type,
                reference.inode,
            )
        ].append(reference)

    output: list[
        LinuxNamespace
    ] = []

    for (
        namespace_type,
        inode,
    ), selected_references in grouped.items():
        representative_pid = (
            _representative_pid(
                selected_references
            )
        )

        members = tuple(
            LinuxNamespaceMember(
                pid=reference.pid,
                process_resource_id=(
                    process_resource_ids.get(
                        reference.pid
                    )
                    or process_resource_id(
                        "",
                        reference.pid,
                    ).lstrip("/")
                ),
                process_name=(
                    reference.process_name
                ),
                process_state=(
                    reference.process_state
                ),
                namespace_pid=(
                    reference.namespace_pid
                ),
                namespace_pid_hierarchy=(
                    reference.namespace_pid_hierarchy
                ),
                leader=(
                    _member_is_leader(
                        reference,
                        namespace_type,
                        representative_pid,
                    )
                ),
            )
            for reference
            in sorted(
                selected_references,
                key=lambda item: item.pid,
            )[
                :MAX_MEMBERS_PER_NAMESPACE
            ]
        )

        uid_mappings: tuple[
            LinuxIDMapping,
            ...
        ] = ()

        gid_mappings: tuple[
            LinuxIDMapping,
            ...
        ] = ()

        setgroups_allowed: bool | None = None

        if namespace_type == "user":
            (
                uid_mappings,
                gid_mappings,
                setgroups_allowed,
            ) = (
                _collect_user_namespace_metadata(
                    representative_pid
                )
            )

        representative = min(
            selected_references,
            key=lambda item: (
                0
                if item.pid
                == representative_pid
                else 1,
                item.pid,
            ),
        )

        nesting_level = (
            len(
                representative.namespace_pid_hierarchy
            )
            - 1
            if (
                namespace_type
                in {
                    "pid",
                    "pid_for_children",
                }
                and representative.namespace_pid_hierarchy
            )
            else None
        )

        output.append(
            LinuxNamespace(
                namespace_type=(
                    namespace_type
                ),
                inode=inode,
                device=(
                    representative.device
                ),
                identifier=(
                    representative.identifier
                ),
                host_namespace=(
                    (
                        namespace_type,
                        inode,
                    )
                    in host_identities
                ),
                representative_pid=(
                    representative_pid
                ),
                owner_uid=(
                    representative.owner_uid
                ),
                owner_gid=(
                    representative.owner_gid
                ),
                members=members,
                uid_mappings=(
                    uid_mappings
                ),
                gid_mappings=(
                    gid_mappings
                ),
                setgroups_allowed=(
                    setgroups_allowed
                ),
                nesting_level=(
                    nesting_level
                ),
                attributes={
                    "known_type": (
                        namespace_type
                        in KNOWN_NAMESPACE_TYPES
                    ),
                },
                observed_at=(
                    observed_at
                ),
            )
        )

        if len(output) >= MAX_NAMESPACES:
            break

    return tuple(
        sorted(
            output,
            key=lambda item: (
                item.namespace_type,
                0
                if item.host_namespace
                else 1,
                item.inode,
            ),
        )
    )


def collect_namespaces(
    *,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
    observed_at: Any | None = None,
) -> tuple[
    tuple[LinuxNamespace, ...],
    int,
    int,
]:
    """
    Collect all namespaces visible through procfs.

    Returns:

    - namespace tuple
    - visible PID count
    - process namespace directories that were unreadable or disappeared
    """

    observed_at = (
        observed_at
        or utc_now()
    )

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    process_ids = visible_process_ids()

    references: list[
        _ProcessNamespaceReference
    ] = []

    unreadable_processes = 0

    for pid in process_ids:
        selected = (
            collect_process_namespace_references(
                pid
            )
        )

        if not selected:
            unreadable_processes += 1
            continue

        references.extend(selected)

    host_identities = (
        frozenset(
            namespace_identity(
                reference.namespace_type,
                reference.inode,
            )
            for reference
            in references
            if reference.pid == 1
        )
    )

    if not host_identities:
        host_identities = (
            collect_host_namespace_identities()
        )

    namespaces = aggregate_namespaces(
        references,
        host_identities=(
            host_identities
        ),
        process_resource_ids=(
            process_resource_ids
        ),
        observed_at=observed_at,
    )

    return (
        namespaces,
        len(process_ids),
        unreadable_processes,
    )


# ---------------------------------------------------------------------------
# State and metrics
# ---------------------------------------------------------------------------

def _namespace_state(
    namespace: LinuxNamespace,
) -> LinuxState:
    """Map namespace observation to generic state."""

    if namespace.members:
        return LinuxState.ACTIVE

    return LinuxState.INACTIVE


def _namespace_metrics(
    host_id: str,
    namespace: LinuxNamespace,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build namespace-level metrics."""

    resource_id = (
        namespace_resource_id(
            host_id,
            namespace.namespace_type,
            namespace.inode,
        )
    )

    output = [
        LinuxMetric(
            resource_id=resource_id,
            name=(
                "system.namespace.processes"
            ),
            value=float(
                len(
                    namespace.members
                )
            ),
            unit="{process}",
            timestamp=(
                namespace.observed_at
            ),
            dimensions={
                "namespace.type": (
                    namespace.namespace_type
                ),
                "namespace.host": str(
                    namespace.host_namespace
                ).lower(),
            },
        ),
    ]

    if namespace.nesting_level is not None:
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=(
                    "system.namespace.nesting_level"
                ),
                value=float(
                    namespace.nesting_level
                ),
                unit="1",
                timestamp=(
                    namespace.observed_at
                ),
                dimensions={
                    "namespace.type": (
                        namespace.namespace_type
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Correlation helpers
# ---------------------------------------------------------------------------

def namespace_ids_for_pid(
    namespaces: Sequence[
        LinuxNamespace
    ],
    *,
    host_id: str,
    pid: int,
) -> Mapping[str, str]:
    """Return namespace resource IDs by type for one PID."""

    output: dict[str, str] = {}

    for namespace in namespaces:
        if any(
            member.pid == pid
            for member
            in namespace.members
        ):
            output[
                namespace.namespace_type
            ] = namespace_resource_id(
                host_id,
                namespace.namespace_type,
                namespace.inode,
            )

    return MappingProxyType(output)


def container_namespace_relationships(
    namespaces: Sequence[
        LinuxNamespace
    ],
    *,
    host_id: str,
    container_process_ids: Mapping[
        str,
        int,
    ],
    observed_at: Any | None = None,
) -> tuple[
    LinuxRelationship,
    ...
]:
    """
    Build container-to-namespace relationships from container init PIDs.

    `container_process_ids` maps the canonical container resource ID to the
    container's host-visible init PID.
    """

    observed_at = (
        observed_at
        or utc_now()
    )

    namespaces_by_pid: defaultdict[
        int,
        list[
            LinuxNamespace
        ],
    ] = defaultdict(list)

    for namespace in namespaces:
        for member in namespace.members:
            namespaces_by_pid[
                member.pid
            ].append(namespace)

    output: list[
        LinuxRelationship
    ] = []

    for (
        container_resource,
        pid,
    ) in container_process_ids.items():
        for namespace in namespaces_by_pid.get(
            pid,
            (),
        ):
            output.append(
                LinuxRelationship(
                    source_resource_id=(
                        container_resource
                    ),
                    target_resource_id=(
                        namespace_resource_id(
                            host_id,
                            namespace.namespace_type,
                            namespace.inode,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.BELONGS_TO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "membership_type": (
                            "namespace"
                        ),
                        "namespace.type": (
                            namespace.namespace_type
                        ),
                        "container_init_pid": (
                            pid
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_namespaces_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
    container_process_ids: Mapping[
        str,
        int,
    ] | None = None,
) -> LinuxNamespacesCollection:
    """Collect all visible Linux namespaces."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    container_process_ids = (
        container_process_ids
        or {}
    )

    (
        namespaces,
        visible_pid_count,
        unreadable_process_count,
    ) = collect_namespaces(
        process_resource_ids=(
            process_resource_ids
        ),
        observed_at=observed_at,
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    if not namespaces:
        issues.append(
            LinuxCollectorIssue(
                domain=(
                    LinuxDomain.NAMESPACE
                ),
                code=(
                    "namespace_inventory_unavailable"
                ),
                message=(
                    "No Linux namespace inventory "
                    "could be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    if unreadable_process_count:
        issues.append(
            LinuxCollectorIssue(
                domain=(
                    LinuxDomain.NAMESPACE
                ),
                code=(
                    "process_namespaces_unreadable"
                ),
                message=(
                    f"Namespace metadata was unavailable "
                    f"or disappeared for "
                    f"{unreadable_process_count} process(es)."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "process_count": (
                        unreadable_process_count
                    ),
                },
            )
        )

    if len(namespaces) >= MAX_NAMESPACES:
        issues.append(
            LinuxCollectorIssue(
                domain=(
                    LinuxDomain.NAMESPACE
                ),
                code=(
                    "namespace_limit_reached"
                ),
                message=(
                    "The maximum namespace collection "
                    "limit was reached."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "limit": MAX_NAMESPACES,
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

    for namespace in namespaces:
        resource_id = (
            namespace_resource_id(
                identity.host_id,
                namespace.namespace_type,
                namespace.inode,
            )
        )

        display_type = (
            _NAMESPACE_DISPLAY_NAMES.get(
                namespace.namespace_type,
                namespace.namespace_type,
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.NAMESPACE
                ),
                name=(
                    display_type
                    + ":["
                    + str(namespace.inode)
                    + "]"
                ),
                state=_namespace_state(
                    namespace
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "namespace_type": (
                        namespace.namespace_type
                    ),
                    "display_type": (
                        display_type
                    ),
                    "inode": (
                        namespace.inode
                    ),
                    "device": (
                        namespace.device
                    ),
                    "identifier": (
                        namespace.identifier
                    ),
                    "host_namespace": (
                        namespace.host_namespace
                    ),
                    "representative_pid": (
                        namespace.representative_pid
                    ),
                    "owner_uid": (
                        namespace.owner_uid
                    ),
                    "owner_gid": (
                        namespace.owner_gid
                    ),
                    "member_count": len(
                        namespace.members
                    ),
                    "members": tuple(
                        {
                            "pid": member.pid,
                            "process_resource_id": (
                                member.process_resource_id
                            ),
                            "process_name": (
                                member.process_name
                            ),
                            "process_state": (
                                member.process_state
                            ),
                            "namespace_pid": (
                                member.namespace_pid
                            ),
                            "namespace_pid_hierarchy": (
                                member.namespace_pid_hierarchy
                            ),
                            "leader": (
                                member.leader
                            ),
                        }
                        for member
                        in namespace.members
                    ),
                    "uid_mappings": tuple(
                        {
                            "inside_id": (
                                mapping.inside_id
                            ),
                            "outside_id": (
                                mapping.outside_id
                            ),
                            "length": (
                                mapping.length
                            ),
                            "inside_end": (
                                mapping.inside_end
                            ),
                            "outside_end": (
                                mapping.outside_end
                            ),
                        }
                        for mapping
                        in namespace.uid_mappings
                    ),
                    "gid_mappings": tuple(
                        {
                            "inside_id": (
                                mapping.inside_id
                            ),
                            "outside_id": (
                                mapping.outside_id
                            ),
                            "length": (
                                mapping.length
                            ),
                            "inside_end": (
                                mapping.inside_end
                            ),
                            "outside_end": (
                                mapping.outside_end
                            ),
                        }
                        for mapping
                        in namespace.gid_mappings
                    ),
                    "setgroups_allowed": (
                        namespace.setgroups_allowed
                    ),
                    "nesting_level": (
                        namespace.nesting_level
                    ),
                    **dict(
                        namespace.attributes
                    ),
                },
                labels={
                    "namespace.type": (
                        namespace.namespace_type
                    ),
                    "namespace.inode": str(
                        namespace.inode
                    ),
                    "namespace.host": str(
                        namespace.host_namespace
                    ).lower(),
                },
            )
        )

        host_relationship = (
            LinuxRelationshipType.CONTAINS
            if namespace.host_namespace
            else LinuxRelationshipType.USES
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
                    host_relationship
                ),
                observed_at=observed_at,
                attributes={
                    "namespace.host": (
                        namespace.host_namespace
                    ),
                },
            )
        )

        for member in namespace.members:
            process_id = (
                process_resource_ids.get(
                    member.pid
                )
                or process_resource_id(
                    identity.host_id,
                    member.pid,
                )
            )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        process_id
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
                            "namespace"
                        ),
                        "namespace.type": (
                            namespace.namespace_type
                        ),
                        "namespace_pid": (
                            member.namespace_pid
                        ),
                        "namespace_pid_hierarchy": (
                            member.namespace_pid_hierarchy
                        ),
                        "leader": (
                            member.leader
                        ),
                    },
                )
            )

        metrics.extend(
            _namespace_metrics(
                identity.host_id,
                namespace,
            )
        )

    relationships.extend(
        container_namespace_relationships(
            namespaces,
            host_id=identity.host_id,
            container_process_ids=(
                container_process_ids
            ),
            observed_at=observed_at,
        )
    )

    type_counts = Counter(
        namespace.namespace_type
        for namespace
        in namespaces
    )

    host_namespace_count = sum(
        1
        for namespace
        in namespaces
        if namespace.host_namespace
    )

    isolated_namespace_count = (
        len(namespaces)
        - host_namespace_count
    )

    isolated_process_ids = {
        member.pid
        for namespace
        in namespaces
        if not namespace.host_namespace
        for member
        in namespace.members
    }

    user_namespace_count = sum(
        1
        for namespace
        in namespaces
        if namespace.namespace_type
        == "user"
    )

    nested_pid_namespace_count = sum(
        1
        for namespace
        in namespaces
        if (
            namespace.namespace_type
            in {
                "pid",
                "pid_for_children",
            }
            and (
                namespace.nesting_level
                or 0
            )
            > 0
        )
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespaces.total"
                ),
                value=float(
                    len(namespaces)
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespaces.host"
                ),
                value=float(
                    host_namespace_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespaces.isolated"
                ),
                value=float(
                    isolated_namespace_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespace_isolated_processes"
                ),
                value=float(
                    len(
                        isolated_process_ids
                    )
                ),
                unit="{process}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespaces.user"
                ),
                value=float(
                    user_namespace_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespaces.nested_pid"
                ),
                value=float(
                    nested_pid_namespace_count
                ),
                unit="{namespace}",
                timestamp=observed_at,
            ),
        )
    )

    for namespace_type, count in sorted(
        type_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.namespaces.by_type"
                ),
                value=float(count),
                unit="{namespace}",
                timestamp=observed_at,
                dimensions={
                    "namespace.type": (
                        namespace_type
                    ),
                },
            )
        )

    return LinuxNamespacesCollection(
        identity=identity,
        namespaces=namespaces,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "namespace_count": len(
                namespaces
            ),
            "namespace_types": tuple(
                sorted(type_counts)
            ),
            "host_namespace_count": (
                host_namespace_count
            ),
            "isolated_namespace_count": (
                isolated_namespace_count
            ),
            "isolated_process_count": len(
                isolated_process_ids
            ),
            "user_namespace_count": (
                user_namespace_count
            ),
            "nested_pid_namespace_count": (
                nested_pid_namespace_count
            ),
            "visible_pid_count": (
                visible_pid_count
            ),
            "unreadable_process_count": (
                unreadable_process_count
            ),
            "container_namespace_relationship_count": (
                sum(
                    1
                    for relationship
                    in relationships
                    if (
                        relationship.attributes.get(
                            "container_init_pid"
                        )
                        is not None
                    )
                )
            ),
        },
    )


def collect_namespaces_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
    container_process_ids: Mapping[
        str,
        int,
    ] | None = None,
) -> LinuxCollectionResult:
    """Collect namespaces through the shared domain contract."""

    collected = collect_namespaces_domain(
        identity=identity,
        process_resource_ids=(
            process_resource_ids
        ),
        container_process_ids=(
            container_process_ids
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.NAMESPACE,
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
    "KNOWN_NAMESPACE_TYPES",
    "LinuxIDMapping",
    "LinuxNamespace",
    "LinuxNamespaceMember",
    "LinuxNamespacesCollection",
    "aggregate_namespaces",
    "collect_host_namespace_identities",
    "collect_namespaces",
    "collect_namespaces_domain",
    "collect_namespaces_result",
    "collect_process_namespace_references",
    "container_namespace_relationships",
    "namespace_identity",
    "namespace_ids_for_pid",
    "namespace_resource_id",
    "parse_id_mapping",
    "parse_namespace_link",
    "parse_namespace_pid_hierarchy",
    "parse_setgroups",
    "parse_status",
    "visible_process_ids",
]
