"""
Linux socket inventory and telemetry collector.

Coverage:

- IPv4 and IPv6 TCP sockets
- IPv4 and IPv6 UDP sockets
- IPv4 and IPv6 raw sockets
- UNIX-domain sockets
- local and remote endpoints
- TCP connection states
- socket inode, UID, queue sizes, and retransmit count
- process ownership through /proc/<pid>/fd socket inode links
- listener, connection, and remote-endpoint relationships
- host and per-protocol socket metrics

Primary sources:

- /proc/net/tcp
- /proc/net/tcp6
- /proc/net/udp
- /proc/net/udp6
- /proc/net/raw
- /proc/net/raw6
- /proc/net/unix
- /proc/<pid>/fd

Security boundary:

Socket endpoints, states, owning processes, and UNIX socket paths are
operational evidence.

This collector does not:

- capture packet payloads
- inspect application protocol content
- read TLS key material
- read process memory
- copy file contents
- perform active network probes
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import struct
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
PROC_NET = PROC / "net"

MAX_SOCKET_TABLE_BYTES = 64 * 1024 * 1024
MAX_SOCKETS = 2_000_000
MAX_PROCESS_FDS = 1_000_000
MAX_OWNERS_PER_SOCKET = 1_000
MAX_UNIX_PATH_LENGTH = 16 * 1024

_SOCKET_LINK = re.compile(
    r"^socket:\[(\d+)\]$"
)


# ---------------------------------------------------------------------------
# Socket types and states
# ---------------------------------------------------------------------------

_TCP_STATES = MappingProxyType(
    {
        "01": "established",
        "02": "syn_sent",
        "03": "syn_received",
        "04": "fin_wait_1",
        "05": "fin_wait_2",
        "06": "time_wait",
        "07": "close",
        "08": "close_wait",
        "09": "last_ack",
        "0A": "listen",
        "0B": "closing",
        "0C": "new_syn_received",
        "0D": "bound_inactive",
    }
)

_UNIX_TYPES = MappingProxyType(
    {
        1: "stream",
        2: "datagram",
        3: "raw",
        4: "reliable_datagram",
        5: "seqpacket",
        10: "packet",
    }
)

_UNIX_FLAGS = MappingProxyType(
    {
        0x00010000: "listening",
    }
)

_UNIX_STATES = MappingProxyType(
    {
        0: "free",
        1: "unconnected",
        2: "connecting",
        3: "connected",
        4: "disconnecting",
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
class LinuxSocketEndpoint:
    """One local or remote socket endpoint."""

    address: str | None = None

    port: int | None = None

    path: str | None = None

    family: str | None = None

    def display(
        self,
    ) -> str:
        """Return a display-safe endpoint."""

        if self.path is not None:
            return self.path

        if self.address is None:
            return "*"

        if self.port is None:
            return self.address

        if ":" in self.address:
            return (
                "["
                + self.address
                + "]:"
                + str(
                    self.port
                )
            )

        return (
            self.address
            + ":"
            + str(
                self.port
            )
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSocketOwner:
    """One process owning a socket inode."""

    pid: int

    file_descriptor: int | None = None

    process_resource_id: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSocket:
    """One observed Linux socket."""

    protocol: str

    family: str

    socket_type: str

    inode: int

    local_endpoint: LinuxSocketEndpoint

    remote_endpoint: LinuxSocketEndpoint | None = None

    state: str | None = None

    uid: int | None = None

    transmit_queue_bytes: int | None = None

    receive_queue_bytes: int | None = None

    retransmit_count: int | None = None

    timer_active: int | None = None

    timeout_jiffies: int | None = None

    reference_count: int | None = None

    kernel_pointer: str | None = None

    owners: tuple[
        LinuxSocketOwner,
        ...
    ] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSocketsCollection:
    """Detailed socket-domain collection."""

    identity: LinuxSystemIdentity

    sockets: tuple[
        LinuxSocket,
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
            "sockets",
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
# Resource identifiers
# ---------------------------------------------------------------------------

def _digest(
    value: str,
) -> str:
    """Return a stable digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[
        :32
    ]


def socket_resource_id(
    host_id: str,
    observed_socket: LinuxSocket,
) -> str:
    """Build a stable socket resource ID."""

    return (
        f"{host_id}/socket/"
        f"{observed_socket.inode}"
    )


def endpoint_resource_id(
    host_id: str,
    endpoint: LinuxSocketEndpoint,
    *,
    protocol: str,
) -> str:
    """Build a stable endpoint resource ID."""

    material = (
        protocol
        + "|"
        + (
            endpoint.family
            or ""
        )
        + "|"
        + endpoint.display()
    )

    return (
        f"{host_id}/endpoint/"
        f"{_digest(material)}"
    )


# ---------------------------------------------------------------------------
# File helpers
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
) -> str | None:
    """Read a bounded socket table."""

    try:
        with path.open(
            "rb"
        ) as stream:
            content = stream.read(
                MAX_SOCKET_TABLE_BYTES
                + 1
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None

    return content[
        :MAX_SOCKET_TABLE_BYTES
    ].decode(
        "utf-8",
        errors="replace",
    )


def _safe_int(
    value: Any,
    *,
    base: int = 10,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(
                value
            ).strip(),
            base,
        )

    except ValueError:
        return None


# ---------------------------------------------------------------------------
# Address parsing
# ---------------------------------------------------------------------------

def decode_ipv4_address(
    value: str,
) -> str | None:
    """Decode the little-endian IPv4 form used by procfs."""

    if len(
        value
    ) != 8:
        return None

    try:
        packed = struct.pack(
            "<I",
            int(
                value,
                16,
            ),
        )

        return socket.inet_ntop(
            socket.AF_INET,
            packed,
        )

    except (
        ValueError,
        OSError,
        struct.error,
    ):
        return None


def decode_ipv6_address(
    value: str,
) -> str | None:
    """
    Decode the word-little-endian IPv6 form used by Linux procfs.

    Linux formats /proc/net/tcp6 addresses as four native-endian 32-bit
    words. Reverse each word, not the complete sixteen-byte sequence.
    """

    if len(
        value
    ) != 32:
        return None

    try:
        raw = bytes.fromhex(
            value
        )

    except ValueError:
        return None

    converted = b"".join(
        raw[index:index + 4][::-1]
        for index
        in range(
            0,
            16,
            4,
        )
    )

    try:
        return str(
            ipaddress.IPv6Address(
                converted
            )
        )

    except ipaddress.AddressValueError:
        return None


def parse_inet_endpoint(
    value: str,
    *,
    family: str,
) -> LinuxSocketEndpoint | None:
    """Parse a procfs address:port endpoint."""

    if ":" not in value:
        return None

    address_text, port_text = value.rsplit(
        ":",
        1,
    )

    port = _safe_int(
        port_text,
        base=16,
    )

    if port is None:
        return None

    if family == "ipv4":
        address = decode_ipv4_address(
            address_text
        )

    elif family == "ipv6":
        address = decode_ipv6_address(
            address_text
        )

    else:
        return None

    if address is None:
        return None

    return LinuxSocketEndpoint(
        address=address,
        port=port,
        family=family,
    )


def endpoint_is_unspecified(
    endpoint: LinuxSocketEndpoint | None,
) -> bool:
    """Return whether endpoint represents an unspecified remote peer."""

    if endpoint is None:
        return True

    if (
        endpoint.path is not None
        or endpoint.address is None
    ):
        return False

    try:
        address = ipaddress.ip_address(
            endpoint.address
        )

    except ValueError:
        return False

    return (
        address.is_unspecified
        and (
            endpoint.port is None
            or endpoint.port == 0
        )
    )


def endpoint_is_local(
    endpoint: LinuxSocketEndpoint | None,
) -> bool:
    """Return whether endpoint is loopback or unspecified."""

    if endpoint is None:
        return False

    if endpoint.path is not None:
        return True

    if endpoint.address is None:
        return False

    try:
        address = ipaddress.ip_address(
            endpoint.address
        )

    except ValueError:
        return False

    return (
        address.is_loopback
        or address.is_unspecified
    )


# ---------------------------------------------------------------------------
# Internet socket parser
# ---------------------------------------------------------------------------

def parse_inet_socket_table(
    text: str,
    *,
    protocol: str,
    family: str,
    observed_at: Any | None = None,
) -> tuple[
    LinuxSocket,
    ...
]:
    """Parse a TCP, UDP, or raw procfs socket table."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxSocket
    ] = []

    lines = text.splitlines()

    for line in lines[1:]:
        fields = line.split()

        # Common columns:
        # sl local_address rem_address st tx_queue:rx_queue
        # tr:tm->when retrnsmt uid timeout inode ...
        if len(
            fields
        ) < 10:
            continue

        local_endpoint = (
            parse_inet_endpoint(
                fields[1],
                family=family,
            )
        )

        remote_endpoint = (
            parse_inet_endpoint(
                fields[2],
                family=family,
            )
        )

        if local_endpoint is None:
            continue

        state_code = fields[3].upper()

        queue_parts = fields[4].split(
            ":",
            1,
        )

        transmit_queue = (
            _safe_int(
                queue_parts[0],
                base=16,
            )
            if queue_parts
            else None
        )

        receive_queue = (
            _safe_int(
                queue_parts[1],
                base=16,
            )
            if len(
                queue_parts
            ) > 1
            else None
        )

        timer_parts = fields[5].split(
            ":",
            1,
        )

        timer_active = (
            _safe_int(
                timer_parts[0],
                base=16,
            )
            if timer_parts
            else None
        )

        timeout_jiffies = (
            _safe_int(
                timer_parts[1],
                base=16,
            )
            if len(
                timer_parts
            ) > 1
            else None
        )

        retransmit_count = _safe_int(
            fields[6],
            base=16,
        )

        uid = _safe_int(
            fields[7]
        )

        inode = _safe_int(
            fields[9]
        )

        if (
            inode is None
            or inode <= 0
        ):
            continue

        if protocol == "tcp":
            state = _TCP_STATES.get(
                state_code,
                "unknown",
            )

        else:
            # UDP state 07 generally represents an unconnected socket.
            state = {
                "01": "established",
                "07": "unconnected",
                "0A": "listen",
            }.get(
                state_code,
                state_code.lower(),
            )

        socket_type = (
            "stream"
            if protocol == "tcp"
            else "datagram"
            if protocol == "udp"
            else "raw"
        )

        output.append(
            LinuxSocket(
                protocol=protocol,
                family=family,
                socket_type=(
                    socket_type
                ),
                inode=inode,
                local_endpoint=(
                    local_endpoint
                ),
                remote_endpoint=(
                    remote_endpoint
                ),
                state=state,
                uid=uid,
                transmit_queue_bytes=(
                    transmit_queue
                ),
                receive_queue_bytes=(
                    receive_queue
                ),
                retransmit_count=(
                    retransmit_count
                ),
                timer_active=(
                    timer_active
                ),
                timeout_jiffies=(
                    timeout_jiffies
                ),
                observed_at=(
                    observed_at
                ),
            )
        )

        if len(
            output
        ) >= MAX_SOCKETS:
            break

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# UNIX socket parser
# ---------------------------------------------------------------------------

def parse_unix_socket_table(
    text: str,
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxSocket,
    ...
]:
    """Parse /proc/net/unix."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxSocket
    ] = []

    lines = text.splitlines()

    for line in lines[1:]:
        # Num RefCount Protocol Flags Type St Inode Path
        fields = line.split(
            None,
            7,
        )

        if len(
            fields
        ) < 7:
            continue

        reference_count = _safe_int(
            fields[1],
            base=16,
        )

        flags = (
            _safe_int(
                fields[3],
                base=16,
            )
            or 0
        )

        socket_type_number = _safe_int(
            fields[4],
            base=16,
        )

        state_number = _safe_int(
            fields[5],
            base=16,
        )

        inode = _safe_int(
            fields[6]
        )

        if (
            inode is None
            or inode <= 0
        ):
            continue

        path = (
            fields[7][
                :MAX_UNIX_PATH_LENGTH
            ]
            if len(
                fields
            ) > 7
            else None
        )

        socket_type = (
            _UNIX_TYPES.get(
                socket_type_number,
                "unknown",
            )
        )

        state = _UNIX_STATES.get(
            state_number,
            "unknown",
        )

        if (
            flags
            & 0x00010000
        ):
            state = (
                _UNIX_FLAGS[
                    0x00010000
                ]
            )

        output.append(
            LinuxSocket(
                protocol="unix",
                family="unix",
                socket_type=(
                    socket_type
                ),
                inode=inode,
                local_endpoint=(
                    LinuxSocketEndpoint(
                        path=path,
                        family="unix",
                    )
                ),
                state=state,
                reference_count=(
                    reference_count
                ),
                kernel_pointer=(
                    fields[0].rstrip(
                        ":"
                    )
                ),
                observed_at=(
                    observed_at
                ),
            )
        )

        if len(
            output
        ) >= MAX_SOCKETS:
            break

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Process ownership
# ---------------------------------------------------------------------------

def discover_socket_owners(
    *,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> tuple[
    Mapping[
        int,
        tuple[
            LinuxSocketOwner,
            ...
        ],
    ],
    int,
]:
    """
    Map socket inode numbers to owning processes.

    Returns the ownership map and count of process fd directories that could
    not be inspected.
    """

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    owners: defaultdict[
        int,
        list[
            LinuxSocketOwner
        ],
    ] = defaultdict(list)

    denied = 0

    try:
        process_entries = tuple(
            PROC.iterdir()
        )

    except OSError:
        return (
            MappingProxyType({}),
            0,
        )

    for process_path in process_entries:
        if not process_path.name.isdigit():
            continue

        pid = int(
            process_path.name
        )

        fd_path = process_path / "fd"

        try:
            with os.scandir(
                fd_path
            ) as descriptors:
                descriptor_count = 0

                for descriptor in descriptors:
                    descriptor_count += 1

                    if (
                        descriptor_count
                        > MAX_PROCESS_FDS
                    ):
                        break

                    try:
                        target = os.readlink(
                            descriptor.path
                        )

                    except (
                        FileNotFoundError,
                        ProcessLookupError,
                        PermissionError,
                        OSError,
                    ):
                        continue

                    match = _SOCKET_LINK.fullmatch(
                        target
                    )

                    if match is None:
                        continue

                    inode = int(
                        match.group(1)
                    )

                    current = owners[
                        inode
                    ]

                    if (
                        len(
                            current
                        )
                        >= MAX_OWNERS_PER_SOCKET
                    ):
                        continue

                    current.append(
                        LinuxSocketOwner(
                            pid=pid,
                            file_descriptor=(
                                _safe_int(
                                    descriptor.name
                                )
                            ),
                            process_resource_id=(
                                process_resource_ids.get(
                                    pid
                                )
                                or process_resource_id(
                                    "",
                                    pid,
                                ).lstrip("/")
                            ),
                        )
                    )

        except PermissionError:
            denied += 1

        except (
            FileNotFoundError,
            ProcessLookupError,
            OSError,
        ):
            continue

    return (
        MappingProxyType(
            {
                inode: tuple(
                    sorted(
                        values,
                        key=lambda item: (
                            item.pid,
                            item.file_descriptor
                            if item.file_descriptor
                            is not None
                            else -1,
                        ),
                    )
                )
                for inode, values
                in owners.items()
            }
        ),
        denied,
    )


def attach_socket_owners(
    sockets: Sequence[
        LinuxSocket
    ],
    owners: Mapping[
        int,
        Sequence[
            LinuxSocketOwner
        ],
    ],
    *,
    host_id: str,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> tuple[
    LinuxSocket,
    ...
]:
    """Attach process owners to socket observations."""

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    output: list[
        LinuxSocket
    ] = []

    for observed_socket in sockets:
        selected_owners = tuple(
            LinuxSocketOwner(
                pid=owner.pid,
                file_descriptor=(
                    owner.file_descriptor
                ),
                process_resource_id=(
                    process_resource_ids.get(
                        owner.pid
                    )
                    or process_resource_id(
                        host_id,
                        owner.pid,
                    )
                ),
            )
            for owner
            in owners.get(
                observed_socket.inode,
                (),
            )
        )

        output.append(
            LinuxSocket(
                protocol=(
                    observed_socket.protocol
                ),
                family=(
                    observed_socket.family
                ),
                socket_type=(
                    observed_socket.socket_type
                ),
                inode=(
                    observed_socket.inode
                ),
                local_endpoint=(
                    observed_socket.local_endpoint
                ),
                remote_endpoint=(
                    observed_socket.remote_endpoint
                ),
                state=(
                    observed_socket.state
                ),
                uid=observed_socket.uid,
                transmit_queue_bytes=(
                    observed_socket.transmit_queue_bytes
                ),
                receive_queue_bytes=(
                    observed_socket.receive_queue_bytes
                ),
                retransmit_count=(
                    observed_socket.retransmit_count
                ),
                timer_active=(
                    observed_socket.timer_active
                ),
                timeout_jiffies=(
                    observed_socket.timeout_jiffies
                ),
                reference_count=(
                    observed_socket.reference_count
                ),
                kernel_pointer=(
                    observed_socket.kernel_pointer
                ),
                owners=(
                    selected_owners
                ),
                observed_at=(
                    observed_socket.observed_at
                ),
            )
        )

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Table collection
# ---------------------------------------------------------------------------

_INET_TABLES = (
    (
        "tcp",
        "ipv4",
        PROC_NET / "tcp",
    ),
    (
        "tcp",
        "ipv6",
        PROC_NET / "tcp6",
    ),
    (
        "udp",
        "ipv4",
        PROC_NET / "udp",
    ),
    (
        "udp",
        "ipv6",
        PROC_NET / "udp6",
    ),
    (
        "raw",
        "ipv4",
        PROC_NET / "raw",
    ),
    (
        "raw",
        "ipv6",
        PROC_NET / "raw6",
    ),
)


def collect_socket_tables(
    *,
    observed_at: Any | None = None,
) -> tuple[
    tuple[
        LinuxSocket,
        ...
    ],
    tuple[
        LinuxCollectorIssue,
        ...
    ],
]:
    """Collect all supported socket tables."""

    observed_at = (
        observed_at
        or utc_now()
    )

    sockets: list[
        LinuxSocket
    ] = []

    issues: list[
        LinuxCollectorIssue
    ] = []

    for protocol, family, path in _INET_TABLES:
        text = _read_text(
            path
        )

        if text is None:
            continue

        sockets.extend(
            parse_inet_socket_table(
                text,
                protocol=protocol,
                family=family,
                observed_at=(
                    observed_at
                ),
            )
        )

        if len(
            sockets
        ) >= MAX_SOCKETS:
            issues.append(
                LinuxCollectorIssue(
                    domain=LinuxDomain.SOCKET,
                    code="socket_limit_reached",
                    message=(
                        "The maximum socket collection "
                        "limit was reached."
                    ),
                    severity=(
                        LinuxCollectorIssueSeverity.WARNING
                    ),
                    observed_at=(
                        observed_at
                    ),
                    attributes={
                        "limit": MAX_SOCKETS,
                    },
                )
            )

            return (
                tuple(
                    sockets[
                        :MAX_SOCKETS
                    ]
                ),
                tuple(issues),
            )

    unix_text = _read_text(
        PROC_NET / "unix"
    )

    if unix_text is not None:
        remaining = max(
            0,
            MAX_SOCKETS
            - len(
                sockets
            ),
        )

        sockets.extend(
            parse_unix_socket_table(
                unix_text,
                observed_at=(
                    observed_at
                ),
            )[
                :remaining
            ]
        )

    return (
        tuple(sockets),
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _resource_state(
    observed_socket: LinuxSocket,
) -> LinuxState:
    """Map socket state to generic resource state."""

    state = (
        observed_socket.state
        or ""
    ).lower()

    if state == "listen":
        return LinuxState.LISTENING

    if state in {
        "established",
        "connected",
    }:
        return LinuxState.ESTABLISHED

    if state in {
        "failed",
        "close",
        "closing",
    }:
        return LinuxState.FAILED

    if state in {
        "connecting",
        "syn_sent",
        "syn_received",
        "new_syn_received",
    }:
        return LinuxState.WAITING

    if state in {
        "unconnected",
        "unconnected",
        "free",
        "close_wait",
        "time_wait",
        "fin_wait_1",
        "fin_wait_2",
        "last_ack",
        "disconnecting",
        "bound_inactive",
    }:
        return LinuxState.INACTIVE

    return LinuxState.UNKNOWN


def _socket_name(
    observed_socket: LinuxSocket,
) -> str:
    """Build socket display name."""

    local = (
        observed_socket.local_endpoint.display()
    )

    remote = (
        observed_socket.remote_endpoint.display()
        if (
            observed_socket.remote_endpoint
            is not None
            and not endpoint_is_unspecified(
                observed_socket.remote_endpoint
            )
        )
        else None
    )

    if remote:
        return (
            observed_socket.protocol.upper()
            + " "
            + local
            + " -> "
            + remote
        )

    return (
        observed_socket.protocol.upper()
        + " "
        + local
    )


def _socket_attributes(
    observed_socket: LinuxSocket,
) -> Mapping[str, Any]:
    """Build socket resource attributes."""

    return MappingProxyType(
        {
            "protocol": (
                observed_socket.protocol
            ),
            "family": (
                observed_socket.family
            ),
            "socket_type": (
                observed_socket.socket_type
            ),
            "inode": (
                observed_socket.inode
            ),
            "state": (
                observed_socket.state
            ),
            "uid": observed_socket.uid,
            "local.address": (
                observed_socket.local_endpoint.address
            ),
            "local.port": (
                observed_socket.local_endpoint.port
            ),
            "local.path": (
                observed_socket.local_endpoint.path
            ),
            "remote.address": (
                observed_socket.remote_endpoint.address
                if observed_socket.remote_endpoint
                else None
            ),
            "remote.port": (
                observed_socket.remote_endpoint.port
                if observed_socket.remote_endpoint
                else None
            ),
            "remote.path": (
                observed_socket.remote_endpoint.path
                if observed_socket.remote_endpoint
                else None
            ),
            "transmit_queue_bytes": (
                observed_socket.transmit_queue_bytes
            ),
            "receive_queue_bytes": (
                observed_socket.receive_queue_bytes
            ),
            "retransmit_count": (
                observed_socket.retransmit_count
            ),
            "timer_active": (
                observed_socket.timer_active
            ),
            "timeout_jiffies": (
                observed_socket.timeout_jiffies
            ),
            "reference_count": (
                observed_socket.reference_count
            ),
            "owner_count": len(
                observed_socket.owners
            ),
            "owners": tuple(
                {
                    "pid": owner.pid,
                    "file_descriptor": (
                        owner.file_descriptor
                    ),
                    "process_resource_id": (
                        owner.process_resource_id
                    ),
                }
                for owner
                in observed_socket.owners
            ),
        }
    )


def _socket_metrics(
    host_id: str,
    observed_socket: LinuxSocket,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build per-socket metrics."""

    resource_id = socket_resource_id(
        host_id,
        observed_socket,
    )

    values = (
        (
            "socket.queue.transmit",
            observed_socket.transmit_queue_bytes,
            "By",
        ),
        (
            "socket.queue.receive",
            observed_socket.receive_queue_bytes,
            "By",
        ),
        (
            "socket.retransmits",
            observed_socket.retransmit_count,
            "{retransmission}",
        ),
    )

    return tuple(
        LinuxMetric(
            resource_id=resource_id,
            name=name,
            value=float(value),
            unit=unit,
            timestamp=(
                observed_socket.observed_at
            ),
            dimensions={
                "network.protocol.name": (
                    observed_socket.protocol
                ),
                "network.transport": (
                    observed_socket.protocol
                ),
                "network.type": (
                    observed_socket.family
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

def collect_sockets_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxSocketsCollection:
    """Collect every visible Linux socket."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    sockets, table_issues = (
        collect_socket_tables(
            observed_at=observed_at
        )
    )

    owner_map, denied_fd_directories = (
        discover_socket_owners(
            process_resource_ids=(
                process_resource_ids
            )
        )
    )

    sockets = attach_socket_owners(
        sockets,
        owner_map,
        host_id=identity.host_id,
        process_resource_ids=(
            process_resource_ids
        ),
    )

    issues: list[
        LinuxCollectorIssue
    ] = list(
        table_issues
    )

    if denied_fd_directories:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SOCKET,
                code="socket_owner_access_denied",
                message=(
                    "Some socket owners could not be "
                    "resolved because process file "
                    "descriptor directories were not readable."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "process_fd_directories_denied": (
                        denied_fd_directories
                    ),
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

    endpoint_resources: set[str] = set()

    for observed_socket in sockets:
        resource_id = socket_resource_id(
            identity.host_id,
            observed_socket,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.SOCKET
                ),
                name=_socket_name(
                    observed_socket
                ),
                state=_resource_state(
                    observed_socket
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes=(
                    _socket_attributes(
                        observed_socket
                    )
                ),
                labels={
                    "network.protocol.name": (
                        observed_socket.protocol
                    ),
                    "network.type": (
                        observed_socket.family
                    ),
                    "socket.inode": str(
                        observed_socket.inode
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

        for owner in observed_socket.owners:
            process_id = (
                owner.process_resource_id
                or process_resource_ids.get(
                    owner.pid
                )
                or process_resource_id(
                    identity.host_id,
                    owner.pid,
                )
            )

            relationship_type = (
                LinuxRelationshipType.LISTENS_ON
                if observed_socket.state
                in {
                    "listen",
                    "listening",
                }
                else LinuxRelationshipType.CONNECTS_TO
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
                        relationship_type
                    ),
                    observed_at=observed_at,
                    attributes={
                        "process.pid": (
                            owner.pid
                        ),
                        "file_descriptor": (
                            owner.file_descriptor
                        ),
                    },
                )
            )

        remote = (
            observed_socket.remote_endpoint
        )

        if (
            remote is not None
            and not endpoint_is_unspecified(
                remote
            )
        ):
            endpoint_id = (
                endpoint_resource_id(
                    identity.host_id,
                    remote,
                    protocol=(
                        observed_socket.protocol
                    ),
                )
            )

            if (
                endpoint_id
                not in endpoint_resources
            ):
                endpoint_resources.add(
                    endpoint_id
                )

                resources.append(
                    LinuxResource(
                        resource_id=(
                            endpoint_id
                        ),
                        kind=(
                            LinuxResourceKind.ADDRESS
                        ),
                        name=remote.display(),
                        state=(
                            LinuxState.ACTIVE
                        ),
                        observed_at=(
                            observed_at
                        ),
                        parent_resource_id=(
                            identity.host_id
                            if endpoint_is_local(
                                remote
                            )
                            else None
                        ),
                        attributes={
                            "endpoint.address": (
                                remote.address
                            ),
                            "endpoint.port": (
                                remote.port
                            ),
                            "endpoint.path": (
                                remote.path
                            ),
                            "endpoint.family": (
                                remote.family
                            ),
                            "network.protocol.name": (
                                observed_socket.protocol
                            ),
                            "endpoint.local": (
                                endpoint_is_local(
                                    remote
                                )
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
                        endpoint_id
                    ),
                    relationship=(
                        LinuxRelationshipType.CONNECTS_TO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "network.protocol.name": (
                            observed_socket.protocol
                        ),
                    },
                )
            )

        metrics.extend(
            _socket_metrics(
                identity.host_id,
                observed_socket,
            )
        )

    protocol_counts = Counter(
        (
            observed_socket.protocol,
            observed_socket.family,
        )
        for observed_socket
        in sockets
    )

    state_counts = Counter(
        observed_socket.state
        or "unknown"
        for observed_socket
        in sockets
    )

    listener_count = sum(
        1
        for observed_socket
        in sockets
        if observed_socket.state
        in {
            "listen",
            "listening",
        }
    )

    established_count = sum(
        1
        for observed_socket
        in sockets
        if observed_socket.state
        in {
            "established",
            "connected",
        }
    )

    unowned_count = sum(
        1
        for observed_socket
        in sockets
        if not observed_socket.owners
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.sockets.total",
                value=float(
                    len(sockets)
                ),
                unit="{socket}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.sockets.listening",
                value=float(
                    listener_count
                ),
                unit="{socket}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.sockets.established",
                value=float(
                    established_count
                ),
                unit="{socket}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name="system.sockets.unowned",
                value=float(
                    unowned_count
                ),
                unit="{socket}",
                timestamp=observed_at,
            ),
        )
    )

    for (
        protocol,
        family,
    ), count in sorted(
        protocol_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.sockets.by_protocol"
                ),
                value=float(count),
                unit="{socket}",
                timestamp=observed_at,
                dimensions={
                    "network.protocol.name": (
                        protocol
                    ),
                    "network.type": family,
                },
            )
        )

    for state, count in sorted(
        state_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.sockets.by_state"
                ),
                value=float(count),
                unit="{socket}",
                timestamp=observed_at,
                dimensions={
                    "socket.state": state,
                },
            )
        )

    return LinuxSocketsCollection(
        identity=identity,
        sockets=sockets,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "socket_count": len(
                sockets
            ),
            "listener_count": (
                listener_count
            ),
            "established_count": (
                established_count
            ),
            "owned_socket_count": sum(
                1
                for observed_socket
                in sockets
                if observed_socket.owners
            ),
            "unowned_socket_count": (
                unowned_count
            ),
            "endpoint_resource_count": len(
                endpoint_resources
            ),
            "owner_access_denied_count": (
                denied_fd_directories
            ),
        },
    )


def collect_sockets_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxCollectionResult:
    """Collect sockets through the shared domain contract."""

    collected = collect_sockets_domain(
        identity=identity,
        process_resource_ids=(
            process_resource_ids
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.SOCKET,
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
    "LinuxSocket",
    "LinuxSocketEndpoint",
    "LinuxSocketOwner",
    "LinuxSocketsCollection",
    "attach_socket_owners",
    "collect_socket_tables",
    "collect_sockets_domain",
    "collect_sockets_result",
    "decode_ipv4_address",
    "decode_ipv6_address",
    "discover_socket_owners",
    "endpoint_is_local",
    "endpoint_is_unspecified",
    "endpoint_resource_id",
    "parse_inet_endpoint",
    "parse_inet_socket_table",
    "parse_unix_socket_table",
    "socket_resource_id",
]
