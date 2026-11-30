"""
Linux container runtime inventory and telemetry collector.

Supported local runtime interfaces:

- Docker through `docker`
- Podman through `podman`
- CRI-compatible runtimes through `crictl`
- containerd through `ctr`

Collection coverage:

- runtime presence and version
- running and stopped containers
- image identity, tags, digests, size, architecture, and OS
- container state, PID, timestamps, exit status, restart count, and health
- labels and annotations with secret-bearing values removed
- entrypoint and command arguments with sensitive values redacted
- environment variable names only
- OCI runtime and isolation metadata
- CPU, memory, process, and device limits
- network addresses, MAC addresses, gateways, aliases, and published ports
- bind mounts, named volumes, tmpfs mounts, and overlay storage metadata
- cgroup and namespace references
- container-to-image relationships
- container-to-process relationships
- container-to-network relationships
- container-to-storage relationships
- host and per-container metrics

Security boundary:

This collector does not retain:

- environment variable values
- mounted secret contents
- Docker registry credentials
- Kubernetes Secret data
- OCI credential specifications
- private keys
- authentication tokens
- container filesystem contents
- packet payloads

Container labels and annotations are filtered because orchestrators frequently
place credentials in metadata despite that being unsafe practice.

All runtime commands are local, read-only, bounded by timeout, and executed
without a shell.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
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
# Limits
# ---------------------------------------------------------------------------

COMMAND_TIMEOUT_SECONDS = 60.0
STATS_TIMEOUT_SECONDS = 30.0
MAX_COMMAND_OUTPUT_BYTES = 256 * 1024 * 1024
MAX_CONTAINERS = 1_000_000
MAX_IMAGES = 1_000_000
MAX_LABELS = 10_000
MAX_ENVIRONMENT_NAMES = 10_000
MAX_MOUNTS = 100_000
MAX_NETWORKS = 100_000
MAX_PORTS = 100_000
MAX_TEXT_LENGTH = 64 * 1024


# ---------------------------------------------------------------------------
# Secret filtering
# ---------------------------------------------------------------------------

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key|connection[_-]?string|"
    r"docker[_-]?config|registry[_-]?auth"
    r")"
)

_ENVIRONMENT_NAME = re.compile(
    r"^[A-Za-z_][A-Za-z0-9_]{0,255}$"
)


# ---------------------------------------------------------------------------
# Enumerations
# ---------------------------------------------------------------------------

class LinuxContainerRuntime(StrEnum):
    """Supported container runtime interfaces."""

    DOCKER = "docker"
    PODMAN = "podman"
    CRI = "cri"
    CONTAINERD = "containerd"


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainerPort:
    """One container port binding."""

    container_port: int
    protocol: str = "tcp"
    host_ip: str | None = None
    host_port: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainerMount:
    """One container filesystem mount."""

    source: str | None
    destination: str
    mount_type: str
    read_only: bool = False
    propagation: str | None = None
    name: str | None = None
    driver: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainerNetwork:
    """Container attachment to one network."""

    name: str
    network_id: str | None = None
    endpoint_id: str | None = None
    ipv4_address: str | None = None
    ipv4_prefix_length: int | None = None
    ipv6_address: str | None = None
    ipv6_prefix_length: int | None = None
    gateway: str | None = None
    ipv6_gateway: str | None = None
    mac_address: str | None = None
    aliases: tuple[str, ...] = ()


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainerImage:
    """One local container image."""

    image_id: str
    runtime: LinuxContainerRuntime

    repository_tags: tuple[str, ...] = ()
    repository_digests: tuple[str, ...] = ()

    created_at: datetime | None = None
    size_bytes: int | None = None
    virtual_size_bytes: int | None = None

    architecture: str | None = None
    os_name: str | None = None
    os_version: str | None = None
    variant: str | None = None

    author: str | None = None
    comment: str | None = None

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "repository_tags",
            tuple(self.repository_tags),
        )
        object.__setattr__(
            self,
            "repository_digests",
            tuple(self.repository_digests),
        )
        object.__setattr__(
            self,
            "labels",
            MappingProxyType(dict(self.labels)),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainer:
    """One container runtime instance."""

    container_id: str
    runtime: LinuxContainerRuntime

    name: str | None = None
    image: str | None = None
    image_id: str | None = None

    state: str | None = None
    status: str | None = None
    health: str | None = None

    pid: int | None = None
    parent_pid: int | None = None

    created_at: datetime | None = None
    started_at: datetime | None = None
    finished_at: datetime | None = None

    exit_code: int | None = None
    restart_count: int | None = None
    oom_killed: bool | None = None
    dead: bool | None = None
    paused: bool | None = None
    restarting: bool | None = None

    hostname: str | None = None
    domain_name: str | None = None
    user: str | None = None
    working_directory: str | None = None

    entrypoint: tuple[str, ...] = ()
    command: tuple[str, ...] = ()
    environment_names: tuple[str, ...] = ()

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )
    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    privileged: bool | None = None
    read_only_rootfs: bool | None = None
    no_new_privileges: bool | None = None

    network_mode: str | None = None
    ipc_mode: str | None = None
    pid_mode: str | None = None
    uts_mode: str | None = None
    userns_mode: str | None = None
    cgroup_namespace_mode: str | None = None

    cgroup_parent: str | None = None
    cgroup_path: str | None = None

    cpu_shares: int | None = None
    cpu_quota: int | None = None
    cpu_period: int | None = None
    cpuset_cpus: str | None = None
    cpuset_mems: str | None = None

    memory_limit_bytes: int | None = None
    memory_reservation_bytes: int | None = None
    memory_swap_limit_bytes: int | None = None
    memory_swappiness: int | None = None
    oom_score_adjustment: int | None = None
    pids_limit: int | None = None

    capabilities_add: tuple[str, ...] = ()
    capabilities_drop: tuple[str, ...] = ()
    security_options: tuple[str, ...] = ()
    devices: tuple[str, ...] = ()

    ports: tuple[LinuxContainerPort, ...] = ()
    mounts: tuple[LinuxContainerMount, ...] = ()
    networks: tuple[LinuxContainerNetwork, ...] = ()

    rootfs_driver: str | None = None
    rootfs_path: str | None = None
    log_driver: str | None = None
    log_path: str | None = None

    orchestrator_kind: str | None = None
    orchestrator_namespace: str | None = None
    orchestrator_name: str | None = None
    orchestrator_uid: str | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "entrypoint",
            "command",
            "environment_names",
            "capabilities_add",
            "capabilities_drop",
            "security_options",
            "devices",
            "ports",
            "mounts",
            "networks",
        ):
            object.__setattr__(
                self,
                name,
                tuple(getattr(self, name)),
            )

        object.__setattr__(
            self,
            "labels",
            MappingProxyType(dict(self.labels)),
        )
        object.__setattr__(
            self,
            "annotations",
            MappingProxyType(dict(self.annotations)),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainerStatistics:
    """One container runtime metrics sample."""

    container_id: str
    runtime: LinuxContainerRuntime

    cpu_usage_nanoseconds: int | None = None
    system_cpu_usage_nanoseconds: int | None = None
    online_cpus: int | None = None

    memory_usage_bytes: int | None = None
    memory_limit_bytes: int | None = None
    memory_cache_bytes: int | None = None

    process_count: int | None = None

    network_receive_bytes: int | None = None
    network_transmit_bytes: int | None = None
    network_receive_packets: int | None = None
    network_transmit_packets: int | None = None
    network_receive_errors: int | None = None
    network_transmit_errors: int | None = None
    network_receive_dropped: int | None = None
    network_transmit_dropped: int | None = None

    block_read_bytes: int | None = None
    block_write_bytes: int | None = None

    observed_at: datetime = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxContainersCollection:
    """Detailed container-domain result."""

    identity: LinuxSystemIdentity

    containers: tuple[LinuxContainer, ...] = ()
    images: tuple[LinuxContainerImage, ...] = ()
    statistics: tuple[LinuxContainerStatistics, ...] = ()

    resources: tuple[LinuxResource, ...] = ()
    relationships: tuple[LinuxRelationship, ...] = ()
    metrics: tuple[LinuxMetric, ...] = ()
    issues: tuple[LinuxCollectorIssue, ...] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "containers",
            "images",
            "statistics",
            "resources",
            "relationships",
            "metrics",
            "issues",
        ):
            object.__setattr__(
                self,
                name,
                tuple(getattr(self, name)),
            )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(dict(self.attributes)),
        )


# ---------------------------------------------------------------------------
# Generic helpers
# ---------------------------------------------------------------------------

def _optional_text(
    value: Any,
) -> str | None:
    """Normalize bounded optional text."""

    if value is None:
        return None

    text = str(value).strip()

    return text[:MAX_TEXT_LENGTH] if text else None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse optional integer."""

    if value is None:
        return None

    if isinstance(value, bool):
        return int(value)

    try:
        return int(float(str(value).strip()))
    except ValueError:
        return None


def _safe_bool(
    value: Any,
) -> bool | None:
    """Parse optional boolean."""

    if isinstance(value, bool):
        return value

    text = _optional_text(value)

    if text is None:
        return None

    if text.lower() in {
        "true",
        "yes",
        "1",
        "enabled",
    }:
        return True

    if text.lower() in {
        "false",
        "no",
        "0",
        "disabled",
    }:
        return False

    return None


def _parse_timestamp(
    value: Any,
) -> datetime | None:
    """Parse common OCI/runtime timestamps."""

    text = _optional_text(value)

    if (
        text is None
        or text.startswith(
            "0001-01-01"
        )
    ):
        return None

    normalized = text.replace(
        "Z",
        "+00:00",
    )

    try:
        parsed = datetime.fromisoformat(
            normalized
        )

        if parsed.tzinfo is None:
            parsed = parsed.replace(
                tzinfo=timezone.utc
            )

        return parsed.astimezone(
            timezone.utc
        )

    except ValueError:
        pass

    numeric = _safe_int(value)

    if numeric is None or numeric <= 0:
        return None

    # CRI frequently uses nanoseconds.
    if numeric > 10**17:
        numeric /= 1_000_000_000
    elif numeric > 10**14:
        numeric /= 1_000_000
    elif numeric > 10**11:
        numeric /= 1_000

    try:
        return datetime.fromtimestamp(
            numeric,
            tz=timezone.utc,
        )
    except (
        OSError,
        OverflowError,
        ValueError,
    ):
        return None


def _digest(
    value: str,
) -> str:
    """Return a short deterministic digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


def _mapping(
    value: Any,
) -> Mapping[str, Any]:
    """Return value when it is a mapping."""

    return value if isinstance(
        value,
        Mapping,
    ) else {}


def _sequence(
    value: Any,
) -> tuple[Any, ...]:
    """Normalize a runtime value to a tuple."""

    if value is None:
        return ()

    if isinstance(value, tuple):
        return value

    if isinstance(
        value,
        (
            list,
            set,
            frozenset,
        ),
    ):
        return tuple(value)

    return (value,)


def _filtered_metadata(
    value: Any,
) -> Mapping[str, str]:
    """Retain safe labels and annotations."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    output: dict[str, str] = {}

    for raw_key, raw_value in list(
        value.items()
    )[:MAX_LABELS]:
        key = str(raw_key).strip()

        if (
            not key
            or _SENSITIVE_KEY.search(key)
        ):
            continue

        selected_value = _optional_text(
            raw_value
        )

        if selected_value is None:
            continue

        output[key] = selected_value

    return MappingProxyType(output)


def _environment_names(
    value: Any,
) -> tuple[str, ...]:
    """Extract environment variable names without values."""

    names: set[str] = set()

    for item in _sequence(value):
        if isinstance(item, Mapping):
            name = _optional_text(
                item.get("name")
                or item.get("key")
            )
        else:
            text = str(item)

            name = (
                text.split(
                    "=",
                    1,
                )[0].strip()
                if "=" in text
                else None
            )

        if (
            name is not None
            and _ENVIRONMENT_NAME.fullmatch(
                name
            )
        ):
            names.add(name)

        if len(names) >= MAX_ENVIRONMENT_NAMES:
            break

    return tuple(sorted(names))


def _command_arguments(
    value: Any,
) -> tuple[str, ...]:
    """Normalize and redact container command arguments."""

    if isinstance(value, str):
        arguments = tuple(
            value.split()
        )
    else:
        arguments = tuple(
            str(item)
            for item in _sequence(value)
        )

    return redact_command_arguments(
        arguments
    )


def _run_command(
    arguments: Sequence[str],
    *,
    timeout: float = COMMAND_TIMEOUT_SECONDS,
) -> tuple[int, str]:
    """Execute one bounded local read-only runtime command."""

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
                    "/usr/local/sbin:/usr/local/bin:"
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
                "DOCKER_CLI_HINTS": "false",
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

    return (
        completed.returncode,
        completed.stdout[
            :MAX_COMMAND_OUTPUT_BYTES
        ].decode(
            "utf-8",
            errors="replace",
        ),
    )


def _run_json(
    arguments: Sequence[str],
    *,
    timeout: float = COMMAND_TIMEOUT_SECONDS,
) -> Any | None:
    """Run a local command and parse one JSON document."""

    code, output = _run_command(
        arguments,
        timeout=timeout,
    )

    if code != 0 or not output.strip():
        return None

    try:
        return json.loads(output)
    except json.JSONDecodeError:
        return None


def _run_json_lines(
    arguments: Sequence[str],
    *,
    timeout: float = COMMAND_TIMEOUT_SECONDS,
) -> tuple[Mapping[str, Any], ...]:
    """Run a command producing JSON objects one per line."""

    code, output = _run_command(
        arguments,
        timeout=timeout,
    )

    if code != 0:
        return ()

    records: list[
        Mapping[str, Any]
    ] = []

    for line in output.splitlines():
        if not line.strip():
            continue

        try:
            value = json.loads(line)
        except json.JSONDecodeError:
            continue

        if isinstance(value, Mapping):
            records.append(
                MappingProxyType(dict(value))
            )

    return tuple(records)


# ---------------------------------------------------------------------------
# Resource IDs
# ---------------------------------------------------------------------------

def container_resource_id(
    host_id: str,
    container: LinuxContainer,
) -> str:
    """Build stable container resource ID."""

    return (
        f"{host_id}/container/"
        f"{container.runtime.value}/"
        f"{_digest(container.container_id)}"
    )


def image_resource_id(
    host_id: str,
    image: LinuxContainerImage,
) -> str:
    """Build stable image resource ID."""

    return (
        f"{host_id}/container-image/"
        f"{image.runtime.value}/"
        f"{_digest(image.image_id)}"
    )


def network_resource_id(
    host_id: str,
    runtime: LinuxContainerRuntime,
    network: LinuxContainerNetwork,
) -> str:
    """Build stable container-network resource ID."""

    identity = (
        network.network_id
        or network.name
    )

    return (
        f"{host_id}/container-network/"
        f"{runtime.value}/"
        f"{_digest(identity)}"
    )


def mount_resource_id(
    host_id: str,
    runtime: LinuxContainerRuntime,
    mount: LinuxContainerMount,
) -> str:
    """Build container-mount reference ID."""

    material = "|".join(
        (
            runtime.value,
            mount.mount_type,
            mount.source or "",
            mount.destination,
            mount.name or "",
        )
    )

    return (
        f"{host_id}/container-mount/"
        f"{_digest(material)}"
    )


def cgroup_resource_id(
    host_id: str,
    cgroup_path: str,
) -> str:
    """Build stable cgroup reference ID."""

    return (
        f"{host_id}/cgroup/"
        f"{_digest('2||' + cgroup_path)}"
    )


# ---------------------------------------------------------------------------
# Docker parsing
# ---------------------------------------------------------------------------

def _docker_ports(
    value: Mapping[str, Any],
) -> tuple[LinuxContainerPort, ...]:
    """Parse Docker NetworkSettings.Ports."""

    output: list[
        LinuxContainerPort
    ] = []

    network_settings = _mapping(
        value.get("NetworkSettings")
    )

    ports = _mapping(
        network_settings.get("Ports")
    )

    for container_spec, bindings in ports.items():
        spec = str(container_spec)

        if "/" in spec:
            port_text, protocol = (
                spec.split(
                    "/",
                    1,
                )
            )
        else:
            port_text = spec
            protocol = "tcp"

        container_port = _safe_int(
            port_text
        )

        if container_port is None:
            continue

        binding_values = _sequence(
            bindings
        )

        if not binding_values:
            output.append(
                LinuxContainerPort(
                    container_port=(
                        container_port
                    ),
                    protocol=protocol,
                )
            )
            continue

        for binding in binding_values[
            :MAX_PORTS
        ]:
            selected = _mapping(binding)

            output.append(
                LinuxContainerPort(
                    container_port=(
                        container_port
                    ),
                    protocol=protocol,
                    host_ip=_optional_text(
                        selected.get(
                            "HostIp"
                        )
                    ),
                    host_port=_safe_int(
                        selected.get(
                            "HostPort"
                        )
                    ),
                )
            )

    return tuple(output[:MAX_PORTS])


def _docker_mounts(
    value: Mapping[str, Any],
) -> tuple[LinuxContainerMount, ...]:
    """Parse Docker Mounts."""

    output: list[
        LinuxContainerMount
    ] = []

    for item in _sequence(
        value.get("Mounts")
    )[:MAX_MOUNTS]:
        selected = _mapping(item)

        destination = _optional_text(
            selected.get(
                "Destination"
            )
        )

        if destination is None:
            continue

        output.append(
            LinuxContainerMount(
                source=_optional_text(
                    selected.get("Source")
                ),
                destination=destination,
                mount_type=(
                    _optional_text(
                        selected.get("Type")
                    )
                    or "unknown"
                ),
                read_only=(
                    selected.get("RW")
                    is False
                ),
                propagation=_optional_text(
                    selected.get(
                        "Propagation"
                    )
                ),
                name=_optional_text(
                    selected.get("Name")
                ),
                driver=_optional_text(
                    selected.get("Driver")
                ),
            )
        )

    return tuple(output)


def _address_and_prefix(
    value: Any,
    prefix: Any,
) -> tuple[str | None, int | None]:
    """Normalize runtime address and prefix."""

    address = _optional_text(value)

    if address and "/" in address:
        address, prefix_text = (
            address.split(
                "/",
                1,
            )
        )

        return (
            address,
            _safe_int(prefix_text),
        )

    return (
        address,
        _safe_int(prefix),
    )


def _docker_networks(
    value: Mapping[str, Any],
) -> tuple[LinuxContainerNetwork, ...]:
    """Parse Docker network attachments."""

    network_settings = _mapping(
        value.get("NetworkSettings")
    )

    networks = _mapping(
        network_settings.get(
            "Networks"
        )
    )

    output: list[
        LinuxContainerNetwork
    ] = []

    for name, raw_network in list(
        networks.items()
    )[:MAX_NETWORKS]:
        selected = _mapping(
            raw_network
        )

        ipv4_address, ipv4_prefix = (
            _address_and_prefix(
                selected.get(
                    "IPAddress"
                ),
                selected.get(
                    "IPPrefixLen"
                ),
            )
        )

        ipv6_address, ipv6_prefix = (
            _address_and_prefix(
                selected.get(
                    "GlobalIPv6Address"
                ),
                selected.get(
                    "GlobalIPv6PrefixLen"
                ),
            )
        )

        output.append(
            LinuxContainerNetwork(
                name=str(name),
                network_id=_optional_text(
                    selected.get(
                        "NetworkID"
                    )
                ),
                endpoint_id=_optional_text(
                    selected.get(
                        "EndpointID"
                    )
                ),
                ipv4_address=ipv4_address,
                ipv4_prefix_length=(
                    ipv4_prefix
                ),
                ipv6_address=ipv6_address,
                ipv6_prefix_length=(
                    ipv6_prefix
                ),
                gateway=_optional_text(
                    selected.get(
                        "Gateway"
                    )
                ),
                ipv6_gateway=_optional_text(
                    selected.get(
                        "IPv6Gateway"
                    )
                ),
                mac_address=_optional_text(
                    selected.get(
                        "MacAddress"
                    )
                ),
                aliases=tuple(
                    str(item)
                    for item
                    in _sequence(
                        selected.get(
                            "Aliases"
                        )
                    )
                    if item
                ),
            )
        )

    return tuple(output)


def _docker_orchestration(
    labels: Mapping[str, str],
) -> tuple[
    str | None,
    str | None,
    str | None,
    str | None,
]:
    """Extract non-secret orchestrator identity from labels."""

    if (
        "io.kubernetes.pod.name"
        in labels
    ):
        return (
            "kubernetes.pod",
            labels.get(
                "io.kubernetes.pod.namespace"
            ),
            labels.get(
                "io.kubernetes.pod.name"
            ),
            labels.get(
                "io.kubernetes.pod.uid"
            ),
        )

    if (
        "com.docker.swarm.service.name"
        in labels
    ):
        return (
            "docker.swarm.service",
            None,
            labels.get(
                "com.docker.swarm.service.name"
            ),
            labels.get(
                "com.docker.swarm.service.id"
            ),
        )

    if (
        "com.docker.compose.project"
        in labels
    ):
        return (
            "docker.compose.service",
            labels.get(
                "com.docker.compose.project"
            ),
            labels.get(
                "com.docker.compose.service"
            ),
            labels.get(
                "com.docker.compose.container-number"
            ),
        )

    return (
        None,
        None,
        None,
        None,
    )


def docker_container_from_inspect(
    value: Mapping[str, Any],
    *,
    observed_at: datetime,
) -> LinuxContainer | None:
    """Convert Docker inspect JSON."""

    container_id = _optional_text(
        value.get("Id")
    )

    if container_id is None:
        return None

    configuration = _mapping(
        value.get("Config")
    )

    host_config = _mapping(
        value.get("HostConfig")
    )

    state = _mapping(
        value.get("State")
    )

    graph_driver = _mapping(
        value.get("GraphDriver")
    )

    graph_data = _mapping(
        graph_driver.get("Data")
    )

    labels = _filtered_metadata(
        configuration.get("Labels")
    )

    (
        orchestrator_kind,
        orchestrator_namespace,
        orchestrator_name,
        orchestrator_uid,
    ) = _docker_orchestration(
        labels
    )

    security_options = tuple(
        str(item)
        for item
        in _sequence(
            host_config.get("SecurityOpt")
        )
    )

    no_new_privileges = any(
        item.lower()
        in {
            "no-new-privileges",
            "no-new-privileges:true",
        }
        for item
        in security_options
    )

    devices = tuple(
        path
        for item
        in _sequence(
            host_config.get("Devices")
        )
        if (
            path := _optional_text(
                _mapping(item).get(
                    "PathOnHost"
                )
            )
        )
    )

    rootfs_path = (
        _optional_text(
            graph_data.get(
                "MergedDir"
            )
        )
        or _optional_text(
            graph_data.get(
                "UpperDir"
            )
        )
    )

    health = _mapping(
        state.get("Health")
    )

    return LinuxContainer(
        container_id=container_id,
        runtime=(
            LinuxContainerRuntime.DOCKER
        ),
        name=(
            _optional_text(
                value.get("Name")
            )
            or ""
        ).lstrip("/") or None,
        image=_optional_text(
            configuration.get("Image")
        ),
        image_id=_optional_text(
            value.get("Image")
        ),
        state=_optional_text(
            state.get("Status")
        ),
        status=_optional_text(
            state.get("Error")
        ),
        health=_optional_text(
            health.get("Status")
        ),
        pid=_safe_int(
            state.get("Pid")
        ),
        created_at=_parse_timestamp(
            value.get("Created")
        ),
        started_at=_parse_timestamp(
            state.get("StartedAt")
        ),
        finished_at=_parse_timestamp(
            state.get("FinishedAt")
        ),
        exit_code=_safe_int(
            state.get("ExitCode")
        ),
        restart_count=_safe_int(
            value.get("RestartCount")
        ),
        oom_killed=_safe_bool(
            state.get("OOMKilled")
        ),
        dead=_safe_bool(
            state.get("Dead")
        ),
        paused=_safe_bool(
            state.get("Paused")
        ),
        restarting=_safe_bool(
            state.get("Restarting")
        ),
        hostname=_optional_text(
            configuration.get("Hostname")
        ),
        domain_name=_optional_text(
            configuration.get(
                "Domainname"
            )
        ),
        user=_optional_text(
            configuration.get("User")
        ),
        working_directory=(
            _optional_text(
                configuration.get(
                    "WorkingDir"
                )
            )
        ),
        entrypoint=_command_arguments(
            configuration.get(
                "Entrypoint"
            )
        ),
        command=_command_arguments(
            configuration.get("Cmd")
        ),
        environment_names=(
            _environment_names(
                configuration.get("Env")
            )
        ),
        labels=labels,
        privileged=_safe_bool(
            host_config.get(
                "Privileged"
            )
        ),
        read_only_rootfs=_safe_bool(
            host_config.get(
                "ReadonlyRootfs"
            )
        ),
        no_new_privileges=(
            no_new_privileges
        ),
        network_mode=_optional_text(
            host_config.get(
                "NetworkMode"
            )
        ),
        ipc_mode=_optional_text(
            host_config.get("IpcMode")
        ),
        pid_mode=_optional_text(
            host_config.get("PidMode")
        ),
        uts_mode=_optional_text(
            host_config.get("UTSMode")
        ),
        userns_mode=_optional_text(
            host_config.get(
                "UsernsMode"
            )
        ),
        cgroup_namespace_mode=(
            _optional_text(
                host_config.get(
                    "CgroupnsMode"
                )
            )
        ),
        cgroup_parent=_optional_text(
            host_config.get(
                "CgroupParent"
            )
        ),
        cpu_shares=_safe_int(
            host_config.get("CpuShares")
        ),
        cpu_quota=_safe_int(
            host_config.get("CpuQuota")
        ),
        cpu_period=_safe_int(
            host_config.get("CpuPeriod")
        ),
        cpuset_cpus=_optional_text(
            host_config.get(
                "CpusetCpus"
            )
        ),
        cpuset_mems=_optional_text(
            host_config.get(
                "CpusetMems"
            )
        ),
        memory_limit_bytes=_safe_int(
            host_config.get("Memory")
        ),
        memory_reservation_bytes=(
            _safe_int(
                host_config.get(
                    "MemoryReservation"
                )
            )
        ),
        memory_swap_limit_bytes=(
            _safe_int(
                host_config.get(
                    "MemorySwap"
                )
            )
        ),
        memory_swappiness=_safe_int(
            host_config.get(
                "MemorySwappiness"
            )
        ),
        oom_score_adjustment=_safe_int(
            host_config.get(
                "OomScoreAdj"
            )
        ),
        pids_limit=_safe_int(
            host_config.get(
                "PidsLimit"
            )
        ),
        capabilities_add=tuple(
            str(item)
            for item
            in _sequence(
                host_config.get("CapAdd")
            )
        ),
        capabilities_drop=tuple(
            str(item)
            for item
            in _sequence(
                host_config.get("CapDrop")
            )
        ),
        security_options=(
            security_options
        ),
        devices=devices,
        ports=_docker_ports(value),
        mounts=_docker_mounts(value),
        networks=_docker_networks(
            value
        ),
        rootfs_driver=_optional_text(
            graph_driver.get("Name")
        ),
        rootfs_path=rootfs_path,
        log_driver=_optional_text(
            _mapping(
                host_config.get(
                    "LogConfig"
                )
            ).get("Type")
        ),
        log_path=_optional_text(
            value.get("LogPath")
        ),
        orchestrator_kind=(
            orchestrator_kind
        ),
        orchestrator_namespace=(
            orchestrator_namespace
        ),
        orchestrator_name=(
            orchestrator_name
        ),
        orchestrator_uid=(
            orchestrator_uid
        ),
        observed_at=observed_at,
    )


def docker_image_from_inspect(
    value: Mapping[str, Any],
    *,
    observed_at: datetime,
) -> LinuxContainerImage | None:
    """Convert Docker image inspection JSON."""

    image_id = _optional_text(
        value.get("Id")
    )

    if image_id is None:
        return None

    configuration = _mapping(
        value.get("Config")
    )

    return LinuxContainerImage(
        image_id=image_id,
        runtime=(
            LinuxContainerRuntime.DOCKER
        ),
        repository_tags=tuple(
            str(item)
            for item
            in _sequence(
                value.get("RepoTags")
            )
            if item
        ),
        repository_digests=tuple(
            str(item)
            for item
            in _sequence(
                value.get("RepoDigests")
            )
            if item
        ),
        created_at=_parse_timestamp(
            value.get("Created")
        ),
        size_bytes=_safe_int(
            value.get("Size")
        ),
        virtual_size_bytes=_safe_int(
            value.get("VirtualSize")
        ),
        architecture=_optional_text(
            value.get("Architecture")
        ),
        os_name=_optional_text(
            value.get("Os")
        ),
        os_version=_optional_text(
            value.get("OsVersion")
        ),
        variant=_optional_text(
            value.get("Variant")
        ),
        author=_optional_text(
            value.get("Author")
        ),
        comment=_optional_text(
            value.get("Comment")
        ),
        labels=_filtered_metadata(
            configuration.get("Labels")
        ),
        observed_at=observed_at,
    )


def collect_docker(
    *,
    observed_at: datetime,
) -> tuple[
    tuple[LinuxContainer, ...],
    tuple[LinuxContainerImage, ...],
    tuple[LinuxContainerStatistics, ...],
    tuple[LinuxCollectorIssue, ...],
]:
    """Collect Docker inventory through the local Docker CLI."""

    if shutil.which("docker") is None:
        return (
            (),
            (),
            (),
            (),
        )

    issues: list[
        LinuxCollectorIssue
    ] = []

    container_ids: list[str] = []

    code, output = _run_command(
        (
            "docker",
            "ps",
            "--all",
            "--no-trunc",
            "--quiet",
        )
    )

    if code == 0:
        container_ids = [
            line.strip()
            for line in output.splitlines()
            if line.strip()
        ][
            :MAX_CONTAINERS
        ]

    elif code not in {
        0,
        125,
        126,
        127,
    }:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CONTAINER,
                code="docker_inventory_failed",
                message=(
                    "Docker container inventory "
                    "could not be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    containers: list[
        LinuxContainer
    ] = []

    if container_ids:
        value = _run_json(
            (
                "docker",
                "inspect",
                *container_ids,
            )
        )

        if isinstance(value, list):
            for item in value:
                if not isinstance(
                    item,
                    Mapping,
                ):
                    continue

                container = (
                    docker_container_from_inspect(
                        item,
                        observed_at=observed_at,
                    )
                )

                if container is not None:
                    containers.append(
                        container
                    )

    image_ids: list[str] = []

    code, output = _run_command(
        (
            "docker",
            "image",
            "ls",
            "--all",
            "--no-trunc",
            "--quiet",
        )
    )

    if code == 0:
        image_ids = list(
            dict.fromkeys(
                line.strip()
                for line
                in output.splitlines()
                if line.strip()
            )
        )[
            :MAX_IMAGES
        ]

    images: list[
        LinuxContainerImage
    ] = []

    if image_ids:
        value = _run_json(
            (
                "docker",
                "image",
                "inspect",
                *image_ids,
            )
        )

        if isinstance(value, list):
            for item in value:
                if not isinstance(
                    item,
                    Mapping,
                ):
                    continue

                image = (
                    docker_image_from_inspect(
                        item,
                        observed_at=observed_at,
                    )
                )

                if image is not None:
                    images.append(image)

    statistics = collect_docker_statistics(
        observed_at=observed_at
    )

    return (
        tuple(containers),
        tuple(images),
        statistics,
        tuple(issues),
    )


def collect_docker_statistics(
    *,
    observed_at: datetime,
) -> tuple[
    LinuxContainerStatistics,
    ...
]:
    """Collect one non-streaming Docker metrics sample."""

    code, output = _run_command(
        (
            "docker",
            "stats",
            "--all",
            "--no-stream",
            "--no-trunc",
            "--format",
            "{{json .}}",
        ),
        timeout=STATS_TIMEOUT_SECONDS,
    )

    if code != 0:
        return ()

    statistics: list[
        LinuxContainerStatistics
    ] = []

    for line in output.splitlines():
        try:
            item = json.loads(line)
        except json.JSONDecodeError:
            continue

        if not isinstance(
            item,
            Mapping,
        ):
            continue

        container_id = _optional_text(
            item.get("ID")
            or item.get("Container")
        )

        if container_id is None:
            continue

        statistics.append(
            LinuxContainerStatistics(
                container_id=container_id,
                runtime=(
                    LinuxContainerRuntime.DOCKER
                ),
                memory_usage_bytes=(
                    _parse_size_pair(
                        item.get("MemUsage")
                    )[0]
                ),
                memory_limit_bytes=(
                    _parse_size_pair(
                        item.get("MemUsage")
                    )[1]
                ),
                process_count=_safe_int(
                    item.get("PIDs")
                ),
                network_receive_bytes=(
                    _parse_size_pair(
                        item.get("NetIO")
                    )[0]
                ),
                network_transmit_bytes=(
                    _parse_size_pair(
                        item.get("NetIO")
                    )[1]
                ),
                block_read_bytes=(
                    _parse_size_pair(
                        item.get("BlockIO")
                    )[0]
                ),
                block_write_bytes=(
                    _parse_size_pair(
                        item.get("BlockIO")
                    )[1]
                ),
                observed_at=observed_at,
            )
        )

    return tuple(statistics)


# ---------------------------------------------------------------------------
# Human-readable sizes
# ---------------------------------------------------------------------------

_SIZE_PATTERN = re.compile(
    r"^\s*([0-9]+(?:\.[0-9]+)?)\s*"
    r"([kmgtpe]?i?b|b)?\s*$",
    re.IGNORECASE,
)

_SIZE_MULTIPLIERS = MappingProxyType(
    {
        "": 1,
        "b": 1,
        "kb": 1000,
        "mb": 1000**2,
        "gb": 1000**3,
        "tb": 1000**4,
        "pb": 1000**5,
        "eb": 1000**6,
        "kib": 1024,
        "mib": 1024**2,
        "gib": 1024**3,
        "tib": 1024**4,
        "pib": 1024**5,
        "eib": 1024**6,
    }
)


def parse_size_bytes(
    value: Any,
) -> int | None:
    """Parse a Docker/Podman human-readable size."""

    text = _optional_text(value)

    if text is None:
        return None

    match = _SIZE_PATTERN.fullmatch(
        text
    )

    if match is None:
        return _safe_int(text)

    number = float(
        match.group(1)
    )

    suffix = (
        match.group(2)
        or ""
    ).lower()

    return int(
        number
        * _SIZE_MULTIPLIERS.get(
            suffix,
            1,
        )
    )


def _parse_size_pair(
    value: Any,
) -> tuple[
    int | None,
    int | None,
]:
    """Parse `used / limit` or `rx / tx` values."""

    text = _optional_text(value)

    if text is None:
        return (
            None,
            None,
        )

    if "/" not in text:
        return (
            parse_size_bytes(text),
            None,
        )

    left, right = text.split(
        "/",
        1,
    )

    return (
        parse_size_bytes(left),
        parse_size_bytes(right),
    )


# ---------------------------------------------------------------------------
# Podman
# ---------------------------------------------------------------------------

def podman_container_from_inspect(
    value: Mapping[str, Any],
    *,
    observed_at: datetime,
) -> LinuxContainer | None:
    """Convert Podman inspect JSON."""

    container_id = _optional_text(
        value.get("Id")
        or value.get("ID")
    )

    if container_id is None:
        return None

    configuration = _mapping(
        value.get("Config")
    )

    host_config = _mapping(
        value.get("HostConfig")
    )

    state = _mapping(
        value.get("State")
    )

    labels = _filtered_metadata(
        configuration.get("Labels")
        or value.get("Labels")
    )

    (
        orchestrator_kind,
        orchestrator_namespace,
        orchestrator_name,
        orchestrator_uid,
    ) = _docker_orchestration(labels)

    mounts: list[
        LinuxContainerMount
    ] = []

    for item in _sequence(
        value.get("Mounts")
    )[:MAX_MOUNTS]:
        selected = _mapping(item)

        destination = _optional_text(
            selected.get(
                "Destination"
            )
        )

        if destination is None:
            continue

        mounts.append(
            LinuxContainerMount(
                source=_optional_text(
                    selected.get("Source")
                ),
                destination=destination,
                mount_type=(
                    _optional_text(
                        selected.get("Type")
                    )
                    or "unknown"
                ),
                read_only=(
                    selected.get("RW")
                    is False
                ),
                propagation=_optional_text(
                    selected.get(
                        "Propagation"
                    )
                ),
                name=_optional_text(
                    selected.get("Name")
                ),
                driver=_optional_text(
                    selected.get("Driver")
                ),
            )
        )

    network_settings = _mapping(
        value.get("NetworkSettings")
    )

    networks_value = _mapping(
        network_settings.get(
            "Networks"
        )
    )

    networks: list[
        LinuxContainerNetwork
    ] = []

    for name, network_value in list(
        networks_value.items()
    )[:MAX_NETWORKS]:
        selected = _mapping(
            network_value
        )

        ipv4, ipv4_prefix = (
            _address_and_prefix(
                selected.get(
                    "IPAddress"
                ),
                selected.get(
                    "IPPrefixLen"
                ),
            )
        )

        ipv6, ipv6_prefix = (
            _address_and_prefix(
                selected.get(
                    "GlobalIPv6Address"
                ),
                selected.get(
                    "GlobalIPv6PrefixLen"
                ),
            )
        )

        networks.append(
            LinuxContainerNetwork(
                name=str(name),
                network_id=_optional_text(
                    selected.get(
                        "NetworkID"
                    )
                ),
                endpoint_id=_optional_text(
                    selected.get(
                        "EndpointID"
                    )
                ),
                ipv4_address=ipv4,
                ipv4_prefix_length=(
                    ipv4_prefix
                ),
                ipv6_address=ipv6,
                ipv6_prefix_length=(
                    ipv6_prefix
                ),
                gateway=_optional_text(
                    selected.get("Gateway")
                ),
                ipv6_gateway=_optional_text(
                    selected.get(
                        "IPv6Gateway"
                    )
                ),
                mac_address=_optional_text(
                    selected.get(
                        "MacAddress"
                    )
                ),
                aliases=tuple(
                    str(item)
                    for item
                    in _sequence(
                        selected.get(
                            "Aliases"
                        )
                    )
                    if item
                ),
            )
        )

    security_options = tuple(
        str(item)
        for item
        in _sequence(
            host_config.get("SecurityOpt")
        )
    )

    return LinuxContainer(
        container_id=container_id,
        runtime=(
            LinuxContainerRuntime.PODMAN
        ),
        name=_optional_text(
            value.get("Name")
        ),
        image=_optional_text(
            configuration.get("Image")
            or value.get("ImageName")
        ),
        image_id=_optional_text(
            value.get("Image")
            or value.get("ImageDigest")
        ),
        state=_optional_text(
            state.get("Status")
        ),
        status=_optional_text(
            state.get("Error")
        ),
        health=_optional_text(
            _mapping(
                state.get("Health")
            ).get("Status")
        ),
        pid=_safe_int(
            state.get("Pid")
        ),
        created_at=_parse_timestamp(
            value.get("Created")
            or value.get("CreatedTime")
        ),
        started_at=_parse_timestamp(
            state.get("StartedAt")
        ),
        finished_at=_parse_timestamp(
            state.get("FinishedAt")
        ),
        exit_code=_safe_int(
            state.get("ExitCode")
        ),
        restart_count=_safe_int(
            value.get("RestartCount")
        ),
        oom_killed=_safe_bool(
            state.get("OOMKilled")
        ),
        dead=_safe_bool(
            state.get("Dead")
        ),
        paused=_safe_bool(
            state.get("Paused")
        ),
        restarting=_safe_bool(
            state.get("Restarting")
        ),
        hostname=_optional_text(
            configuration.get("Hostname")
        ),
        domain_name=_optional_text(
            configuration.get(
                "Domainname"
            )
        ),
        user=_optional_text(
            configuration.get("User")
        ),
        working_directory=(
            _optional_text(
                configuration.get(
                    "WorkingDir"
                )
            )
        ),
        entrypoint=_command_arguments(
            configuration.get(
                "Entrypoint"
            )
        ),
        command=_command_arguments(
            configuration.get("Cmd")
        ),
        environment_names=(
            _environment_names(
                configuration.get("Env")
            )
        ),
        labels=labels,
        annotations=_filtered_metadata(
            value.get("Annotations")
        ),
        privileged=_safe_bool(
            host_config.get("Privileged")
        ),
        read_only_rootfs=_safe_bool(
            host_config.get(
                "ReadonlyRootfs"
            )
        ),
        no_new_privileges=any(
            item.lower().startswith(
                "no-new-privileges"
            )
            for item
            in security_options
        ),
        network_mode=_optional_text(
            host_config.get(
                "NetworkMode"
            )
        ),
        ipc_mode=_optional_text(
            host_config.get("IpcMode")
        ),
        pid_mode=_optional_text(
            host_config.get("PidMode")
        ),
        uts_mode=_optional_text(
            host_config.get("UTSMode")
        ),
        userns_mode=_optional_text(
            host_config.get(
                "UsernsMode"
            )
        ),
        cgroup_namespace_mode=(
            _optional_text(
                host_config.get(
                    "CgroupnsMode"
                )
            )
        ),
        cgroup_parent=_optional_text(
            host_config.get(
                "CgroupParent"
            )
        ),
        cgroup_path=_optional_text(
            value.get("CgroupPath")
        ),
        cpu_shares=_safe_int(
            host_config.get("CpuShares")
        ),
        cpu_quota=_safe_int(
            host_config.get("CpuQuota")
        ),
        cpu_period=_safe_int(
            host_config.get("CpuPeriod")
        ),
        cpuset_cpus=_optional_text(
            host_config.get(
                "CpusetCpus"
            )
        ),
        cpuset_mems=_optional_text(
            host_config.get(
                "CpusetMems"
            )
        ),
        memory_limit_bytes=_safe_int(
            host_config.get("Memory")
        ),
        memory_reservation_bytes=(
            _safe_int(
                host_config.get(
                    "MemoryReservation"
                )
            )
        ),
        memory_swap_limit_bytes=(
            _safe_int(
                host_config.get(
                    "MemorySwap"
                )
            )
        ),
        memory_swappiness=_safe_int(
            host_config.get(
                "MemorySwappiness"
            )
        ),
        oom_score_adjustment=_safe_int(
            host_config.get(
                "OomScoreAdj"
            )
        ),
        pids_limit=_safe_int(
            host_config.get(
                "PidsLimit"
            )
        ),
        capabilities_add=tuple(
            str(item)
            for item
            in _sequence(
                host_config.get("CapAdd")
            )
        ),
        capabilities_drop=tuple(
            str(item)
            for item
            in _sequence(
                host_config.get("CapDrop")
            )
        ),
        security_options=(
            security_options
        ),
        ports=_docker_ports(value),
        mounts=tuple(mounts),
        networks=tuple(networks),
        rootfs_driver=_optional_text(
            value.get("Driver")
        ),
        rootfs_path=_optional_text(
            value.get("StaticDir")
        ),
        log_driver=_optional_text(
            value.get("LogDriver")
        ),
        log_path=_optional_text(
            value.get("LogPath")
        ),
        orchestrator_kind=(
            orchestrator_kind
        ),
        orchestrator_namespace=(
            orchestrator_namespace
        ),
        orchestrator_name=(
            orchestrator_name
        ),
        orchestrator_uid=(
            orchestrator_uid
        ),
        observed_at=observed_at,
    )


def collect_podman(
    *,
    observed_at: datetime,
) -> tuple[
    tuple[LinuxContainer, ...],
    tuple[LinuxContainerImage, ...],
    tuple[LinuxContainerStatistics, ...],
    tuple[LinuxCollectorIssue, ...],
]:
    """Collect Podman inventory."""

    if shutil.which("podman") is None:
        return (
            (),
            (),
            (),
            (),
        )

    issues: list[
        LinuxCollectorIssue
    ] = []

    values = _run_json(
        (
            "podman",
            "container",
            "inspect",
            "--all",
        )
    )

    containers: list[
        LinuxContainer
    ] = []

    if isinstance(values, list):
        for item in values[
            :MAX_CONTAINERS
        ]:
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            container = (
                podman_container_from_inspect(
                    item,
                    observed_at=observed_at,
                )
            )

            if container is not None:
                containers.append(container)

    elif values is None:
        # Some Podman releases do not support inspect --all.
        records = _run_json_lines(
            (
                "podman",
                "ps",
                "--all",
                "--no-trunc",
                "--format",
                "json",
            )
        )

        ids = tuple(
            container_id
            for record
            in records
            if (
                container_id := _optional_text(
                    record.get("Id")
                    or record.get("ID")
                )
            )
        )

        if ids:
            values = _run_json(
                (
                    "podman",
                    "inspect",
                    *ids,
                )
            )

            if isinstance(values, list):
                for item in values[
                    :MAX_CONTAINERS
                ]:
                    if not isinstance(
                        item,
                        Mapping,
                    ):
                        continue

                    container = (
                        podman_container_from_inspect(
                            item,
                            observed_at=(
                                observed_at
                            ),
                        )
                    )

                    if container is not None:
                        containers.append(
                            container
                        )

    image_values = _run_json(
        (
            "podman",
            "image",
            "list",
            "--all",
            "--no-trunc",
            "--format",
            "json",
        )
    )

    images: list[
        LinuxContainerImage
    ] = []

    if isinstance(image_values, list):
        for item in image_values[
            :MAX_IMAGES
        ]:
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            image_id = _optional_text(
                item.get("Id")
                or item.get("ID")
            )

            if image_id is None:
                continue

            images.append(
                LinuxContainerImage(
                    image_id=image_id,
                    runtime=(
                        LinuxContainerRuntime.PODMAN
                    ),
                    repository_tags=tuple(
                        str(value)
                        for value
                        in _sequence(
                            item.get(
                                "Names"
                            )
                            or item.get(
                                "RepoTags"
                            )
                        )
                        if value
                    ),
                    repository_digests=tuple(
                        str(value)
                        for value
                        in _sequence(
                            item.get(
                                "Digest"
                            )
                            or item.get(
                                "RepoDigests"
                            )
                        )
                        if value
                    ),
                    created_at=_parse_timestamp(
                        item.get("CreatedAt")
                        or item.get("Created")
                    ),
                    size_bytes=_safe_int(
                        item.get("Size")
                    ),
                    architecture=_optional_text(
                        item.get(
                            "Architecture"
                        )
                    ),
                    os_name=_optional_text(
                        item.get("Os")
                    ),
                    labels=_filtered_metadata(
                        item.get("Labels")
                    ),
                    observed_at=observed_at,
                )
            )

    statistics = collect_podman_statistics(
        observed_at=observed_at
    )

    return (
        tuple(containers),
        tuple(images),
        statistics,
        tuple(issues),
    )


def collect_podman_statistics(
    *,
    observed_at: datetime,
) -> tuple[
    LinuxContainerStatistics,
    ...
]:
    """Collect one non-streaming Podman metrics sample."""

    value = _run_json(
        (
            "podman",
            "stats",
            "--all",
            "--no-stream",
            "--format",
            "json",
        ),
        timeout=STATS_TIMEOUT_SECONDS,
    )

    if not isinstance(value, list):
        return ()

    output: list[
        LinuxContainerStatistics
    ] = []

    for item in value:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        container_id = _optional_text(
            item.get("id")
            or item.get("ID")
            or item.get("container_id")
        )

        if container_id is None:
            continue

        output.append(
            LinuxContainerStatistics(
                container_id=container_id,
                runtime=(
                    LinuxContainerRuntime.PODMAN
                ),
                memory_usage_bytes=(
                    parse_size_bytes(
                        item.get(
                            "mem_usage"
                        )
                        or item.get(
                            "MemUsage"
                        )
                    )
                ),
                memory_limit_bytes=(
                    parse_size_bytes(
                        item.get(
                            "mem_limit"
                        )
                        or item.get(
                            "MemLimit"
                        )
                    )
                ),
                process_count=_safe_int(
                    item.get("pids")
                    or item.get("PIDs")
                ),
                network_receive_bytes=(
                    parse_size_bytes(
                        item.get(
                            "net_input"
                        )
                        or item.get(
                            "NetInput"
                        )
                    )
                ),
                network_transmit_bytes=(
                    parse_size_bytes(
                        item.get(
                            "net_output"
                        )
                        or item.get(
                            "NetOutput"
                        )
                    )
                ),
                block_read_bytes=(
                    parse_size_bytes(
                        item.get(
                            "block_input"
                        )
                        or item.get(
                            "BlockInput"
                        )
                    )
                ),
                block_write_bytes=(
                    parse_size_bytes(
                        item.get(
                            "block_output"
                        )
                        or item.get(
                            "BlockOutput"
                        )
                    )
                ),
                observed_at=observed_at,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# CRI
# ---------------------------------------------------------------------------

def _cri_metadata(
    value: Mapping[str, Any],
) -> tuple[
    str | None,
    str | None,
    str | None,
]:
    """Read CRI metadata name, namespace, and UID."""

    metadata = _mapping(
        value.get("metadata")
    )

    return (
        _optional_text(
            metadata.get("name")
        ),
        _optional_text(
            metadata.get("namespace")
        ),
        _optional_text(
            metadata.get("uid")
        ),
    )


def collect_cri(
    *,
    observed_at: datetime,
) -> tuple[
    tuple[LinuxContainer, ...],
    tuple[LinuxContainerImage, ...],
    tuple[LinuxContainerStatistics, ...],
    tuple[LinuxCollectorIssue, ...],
]:
    """Collect CRI inventory through crictl."""

    if shutil.which("crictl") is None:
        return (
            (),
            (),
            (),
            (),
        )

    issues: list[
        LinuxCollectorIssue
    ] = []

    listing = _run_json(
        (
            "crictl",
            "ps",
            "--all",
            "--output",
            "json",
        )
    )

    containers: list[
        LinuxContainer
    ] = []

    if isinstance(listing, Mapping):
        raw_containers = _sequence(
            listing.get("containers")
        )

        for summary in raw_containers[
            :MAX_CONTAINERS
        ]:
            summary_mapping = _mapping(
                summary
            )

            container_id = _optional_text(
                summary_mapping.get("id")
            )

            if container_id is None:
                continue

            inspection = _run_json(
                (
                    "crictl",
                    "inspect",
                    "--output",
                    "json",
                    container_id,
                )
            )

            selected = (
                _mapping(inspection)
                if inspection is not None
                else summary_mapping
            )

            status = _mapping(
                selected.get("status")
            )

            info = _mapping(
                selected.get("info")
            )

            runtime_spec = _mapping(
                info.get("runtimeSpec")
            )

            process = _mapping(
                runtime_spec.get("process")
            )

            linux = _mapping(
                runtime_spec.get("linux")
            )

            resources = _mapping(
                linux.get("resources")
            )

            memory = _mapping(
                resources.get("memory")
            )

            cpu = _mapping(
                resources.get("cpu")
            )

            pids = _mapping(
                resources.get("pids")
            )

            name, namespace, uid = (
                _cri_metadata(
                    status
                    or summary_mapping
                )
            )

            image_mapping = _mapping(
                status.get("image")
                or summary_mapping.get(
                    "image"
                )
            )

            image_ref = _optional_text(
                status.get("imageRef")
                or summary_mapping.get(
                    "imageRef"
                )
            )

            labels = _filtered_metadata(
                status.get("labels")
                or summary_mapping.get(
                    "labels"
                )
            )

            annotations = (
                _filtered_metadata(
                    status.get(
                        "annotations"
                    )
                    or summary_mapping.get(
                        "annotations"
                    )
                )
            )

            containers.append(
                LinuxContainer(
                    container_id=container_id,
                    runtime=(
                        LinuxContainerRuntime.CRI
                    ),
                    name=name,
                    image=_optional_text(
                        image_mapping.get(
                            "image"
                        )
                    ),
                    image_id=image_ref,
                    state=_optional_text(
                        status.get("state")
                        or summary_mapping.get(
                            "state"
                        )
                    ),
                    status=_optional_text(
                        status.get("reason")
                    ),
                    pid=_safe_int(
                        info.get("pid")
                    ),
                    created_at=_parse_timestamp(
                        status.get(
                            "createdAt"
                        )
                        or summary_mapping.get(
                            "createdAt"
                        )
                    ),
                    started_at=_parse_timestamp(
                        status.get(
                            "startedAt"
                        )
                    ),
                    finished_at=_parse_timestamp(
                        status.get(
                            "finishedAt"
                        )
                    ),
                    exit_code=_safe_int(
                        status.get(
                            "exitCode"
                        )
                    ),
                    oom_killed=(
                        str(
                            status.get(
                                "reason",
                                ""
                            )
                        ).lower()
                        == "oomkilled"
                    ),
                    user=_optional_text(
                        process.get("user")
                    ),
                    working_directory=(
                        _optional_text(
                            process.get("cwd")
                        )
                    ),
                    entrypoint=_command_arguments(
                        process.get("args")
                    ),
                    environment_names=(
                        _environment_names(
                            process.get("env")
                        )
                    ),
                    labels=labels,
                    annotations=annotations,
                    privileged=_safe_bool(
                        _mapping(
                            process.get(
                                "capabilities"
                            )
                        ).get("privileged")
                    ),
                    read_only_rootfs=(
                        _safe_bool(
                            _mapping(
                                runtime_spec.get(
                                    "root"
                                )
                            ).get("readonly")
                        )
                    ),
                    no_new_privileges=(
                        _safe_bool(
                            process.get(
                                "noNewPrivileges"
                            )
                        )
                    ),
                    cgroup_path=_optional_text(
                        linux.get(
                            "cgroupsPath"
                        )
                    ),
                    cpu_shares=_safe_int(
                        cpu.get("shares")
                    ),
                    cpu_quota=_safe_int(
                        cpu.get("quota")
                    ),
                    cpu_period=_safe_int(
                        cpu.get("period")
                    ),
                    cpuset_cpus=_optional_text(
                        cpu.get("cpus")
                    ),
                    cpuset_mems=_optional_text(
                        cpu.get("mems")
                    ),
                    memory_limit_bytes=(
                        _safe_int(
                            memory.get("limit")
                        )
                    ),
                    memory_reservation_bytes=(
                        _safe_int(
                            memory.get(
                                "reservation"
                            )
                        )
                    ),
                    memory_swap_limit_bytes=(
                        _safe_int(
                            memory.get("swap")
                        )
                    ),
                    pids_limit=_safe_int(
                        pids.get("limit")
                    ),
                    capabilities_add=tuple(
                        str(item)
                        for item
                        in _sequence(
                            _mapping(
                                process.get(
                                    "capabilities"
                                )
                            ).get(
                                "bounding"
                            )
                        )
                    ),
                    rootfs_path=_optional_text(
                        _mapping(
                            runtime_spec.get(
                                "root"
                            )
                        ).get("path")
                    ),
                    log_path=_optional_text(
                        status.get("logPath")
                    ),
                    orchestrator_kind=(
                        "kubernetes.container"
                    ),
                    orchestrator_namespace=(
                        namespace
                    ),
                    orchestrator_name=name,
                    orchestrator_uid=uid,
                    observed_at=observed_at,
                )
            )

    image_listing = _run_json(
        (
            "crictl",
            "images",
            "--output",
            "json",
        )
    )

    images: list[
        LinuxContainerImage
    ] = []

    if isinstance(
        image_listing,
        Mapping,
    ):
        for item in _sequence(
            image_listing.get("images")
        )[
            :MAX_IMAGES
        ]:
            selected = _mapping(item)

            image_id = _optional_text(
                selected.get("id")
            )

            if image_id is None:
                continue

            images.append(
                LinuxContainerImage(
                    image_id=image_id,
                    runtime=(
                        LinuxContainerRuntime.CRI
                    ),
                    repository_tags=tuple(
                        str(value)
                        for value
                        in _sequence(
                            selected.get(
                                "repoTags"
                            )
                        )
                        if value
                    ),
                    repository_digests=tuple(
                        str(value)
                        for value
                        in _sequence(
                            selected.get(
                                "repoDigests"
                            )
                        )
                        if value
                    ),
                    size_bytes=_safe_int(
                        selected.get("size")
                    ),
                    observed_at=observed_at,
                )
            )

    return (
        tuple(containers),
        tuple(images),
        (),
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# containerd
# ---------------------------------------------------------------------------

def collect_containerd(
    *,
    observed_at: datetime,
) -> tuple[
    tuple[LinuxContainer, ...],
    tuple[LinuxContainerImage, ...],
    tuple[LinuxContainerStatistics, ...],
    tuple[LinuxCollectorIssue, ...],
]:
    """
    Collect containerd inventory through ctr.

    CRI should generally be preferred because it exposes richer Kubernetes
    metadata. ctr remains useful for non-CRI containerd namespaces.
    """

    if shutil.which("ctr") is None:
        return (
            (),
            (),
            (),
            (),
        )

    containers: list[
        LinuxContainer
    ] = []

    images: list[
        LinuxContainerImage
    ] = []

    issues: list[
        LinuxCollectorIssue
    ] = []

    code, namespace_output = (
        _run_command(
            (
                "ctr",
                "namespaces",
                "list",
                "--quiet",
            )
        )
    )

    namespaces = (
        tuple(
            line.strip()
            for line
            in namespace_output.splitlines()
            if line.strip()
        )
        if code == 0
        else (
            "default",
        )
    )

    for namespace in namespaces:
        code, output = _run_command(
            (
                "ctr",
                "--namespace",
                namespace,
                "containers",
                "list",
                "--quiet",
            )
        )

        if code == 0:
            for container_id in output.splitlines()[
                :MAX_CONTAINERS
            ]:
                container_id = (
                    container_id.strip()
                )

                if not container_id:
                    continue

                code, info_output = (
                    _run_command(
                        (
                            "ctr",
                            "--namespace",
                            namespace,
                            "containers",
                            "info",
                            container_id,
                        )
                    )
                )

                info: Mapping[str, Any] = {}

                if (
                    code == 0
                    and info_output.strip()
                ):
                    try:
                        parsed = json.loads(
                            info_output
                        )

                        if isinstance(
                            parsed,
                            Mapping,
                        ):
                            info = parsed
                    except json.JSONDecodeError:
                        pass

                spec = _mapping(
                    info.get("Spec")
                    or info.get("spec")
                )

                process = _mapping(
                    spec.get("process")
                )

                labels = _filtered_metadata(
                    info.get("Labels")
                    or info.get("labels")
                )

                image_name = _optional_text(
                    info.get("Image")
                    or info.get("image")
                )

                containers.append(
                    LinuxContainer(
                        container_id=(
                            container_id
                        ),
                        runtime=(
                            LinuxContainerRuntime.CONTAINERD
                        ),
                        name=container_id,
                        image=image_name,
                        image_id=image_name,
                        state="unknown",
                        user=_optional_text(
                            process.get("user")
                        ),
                        working_directory=(
                            _optional_text(
                                process.get("cwd")
                            )
                        ),
                        command=(
                            _command_arguments(
                                process.get("args")
                            )
                        ),
                        environment_names=(
                            _environment_names(
                                process.get("env")
                            )
                        ),
                        labels=labels,
                        orchestrator_namespace=(
                            namespace
                        ),
                        observed_at=observed_at,
                    )
                )

        code, image_output = (
            _run_command(
                (
                    "ctr",
                    "--namespace",
                    namespace,
                    "images",
                    "list",
                    "--quiet",
                )
            )
        )

        if code == 0:
            for image_name in image_output.splitlines()[
                :MAX_IMAGES
            ]:
                image_name = (
                    image_name.strip()
                )

                if not image_name:
                    continue

                images.append(
                    LinuxContainerImage(
                        image_id=image_name,
                        runtime=(
                            LinuxContainerRuntime.CONTAINERD
                        ),
                        repository_tags=(
                            image_name,
                        ),
                        labels={
                            "containerd.namespace": (
                                namespace
                            ),
                        },
                        observed_at=observed_at,
                    )
                )

    return (
        tuple(containers),
        tuple(images),
        (),
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def _container_identity(
    container: LinuxContainer,
) -> tuple[str, str]:
    """Return runtime-scoped container identity."""

    return (
        container.runtime.value,
        container.container_id,
    )


def _image_identity(
    image: LinuxContainerImage,
) -> tuple[str, str]:
    """Return runtime-scoped image identity."""

    return (
        image.runtime.value,
        image.image_id,
    )


def deduplicate_containers(
    containers: Sequence[
        LinuxContainer
    ],
) -> tuple[
    LinuxContainer,
    ...
]:
    """Deduplicate identical runtime-scoped containers."""

    selected = {
        _container_identity(
            container
        ): container
        for container
        in containers
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.runtime.value,
                item.name or "",
                item.container_id,
            ),
        )
    )


def deduplicate_images(
    images: Sequence[
        LinuxContainerImage
    ],
) -> tuple[
    LinuxContainerImage,
    ...
]:
    """Deduplicate identical runtime-scoped images."""

    selected = {
        _image_identity(image):
            image
        for image in images
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.runtime.value,
                item.image_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# State and metrics
# ---------------------------------------------------------------------------

def _container_state(
    container: LinuxContainer,
) -> LinuxState:
    """Map runtime container state."""

    state = (
        container.state
        or ""
    ).lower()

    health = (
        container.health
        or ""
    ).lower()

    if health == "unhealthy":
        return LinuxState.DEGRADED

    if (
        container.dead is True
        or state in {
            "dead",
            "failed",
            "unknown",
        }
        and container.exit_code
        not in {
            None,
            0,
        }
    ):
        return LinuxState.FAILED

    if (
        container.restarting is True
        or state == "restarting"
    ):
        return LinuxState.DEGRADED

    if (
        container.paused is True
        or state == "paused"
    ):
        return LinuxState.WAITING

    if state in {
        "running",
        "ready",
        "container_running",
    }:
        return LinuxState.RUNNING

    if state in {
        "created",
        "configured",
    }:
        return LinuxState.INACTIVE

    if state in {
        "exited",
        "stopped",
        "container_exited",
    }:
        return (
            LinuxState.STOPPED
            if container.exit_code
            in {
                None,
                0,
            }
            else LinuxState.FAILED
        )

    return LinuxState.UNKNOWN


def _container_metrics(
    host_id: str,
    container: LinuxContainer,
    stats: LinuxContainerStatistics | None,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build per-container metrics."""

    resource_id = container_resource_id(
        host_id,
        container,
    )

    values: list[
        tuple[
            str,
            int | float | None,
            str,
            LinuxMetricType,
        ]
    ] = [
        (
            "container.restarts",
            container.restart_count,
            "{restart}",
            LinuxMetricType.COUNTER,
        ),
        (
            "container.exit_code",
            container.exit_code,
            "1",
            LinuxMetricType.GAUGE,
        ),
        (
            "container.memory.limit",
            container.memory_limit_bytes,
            "By",
            LinuxMetricType.GAUGE,
        ),
        (
            "container.pids.limit",
            container.pids_limit,
            "{process}",
            LinuxMetricType.GAUGE,
        ),
    ]

    if stats is not None:
        values.extend(
            (
                (
                    "container.cpu.time",
                    (
                        stats.cpu_usage_nanoseconds
                        / 1_000_000_000
                        if stats.cpu_usage_nanoseconds
                        is not None
                        else None
                    ),
                    "s",
                    LinuxMetricType.COUNTER,
                ),
                (
                    "container.memory.usage",
                    stats.memory_usage_bytes,
                    "By",
                    LinuxMetricType.GAUGE,
                ),
                (
                    "container.memory.cache",
                    stats.memory_cache_bytes,
                    "By",
                    LinuxMetricType.GAUGE,
                ),
                (
                    "container.processes",
                    stats.process_count,
                    "{process}",
                    LinuxMetricType.GAUGE,
                ),
                (
                    "container.network.io.receive",
                    stats.network_receive_bytes,
                    "By",
                    LinuxMetricType.COUNTER,
                ),
                (
                    "container.network.io.transmit",
                    stats.network_transmit_bytes,
                    "By",
                    LinuxMetricType.COUNTER,
                ),
                (
                    "container.block.io.read",
                    stats.block_read_bytes,
                    "By",
                    LinuxMetricType.COUNTER,
                ),
                (
                    "container.block.io.write",
                    stats.block_write_bytes,
                    "By",
                    LinuxMetricType.COUNTER,
                ),
            )
        )

    output: list[
        LinuxMetric
    ] = []

    for (
        name,
        value,
        unit,
        metric_type,
    ) in values:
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
                    container.observed_at
                ),
                dimensions={
                    "container.id": (
                        container.container_id
                    ),
                    "container.runtime": (
                        container.runtime.value
                    ),
                    **(
                        {
                            "container.name": (
                                container.name
                            ),
                        }
                        if container.name
                        else {}
                    ),
                },
            )
        )

    if (
        stats is not None
        and stats.memory_usage_bytes
        is not None
        and stats.memory_limit_bytes
        not in {
            None,
            0,
        }
    ):
        output.append(
            LinuxMetric(
                resource_id=resource_id,
                name=(
                    "container.memory.utilization"
                ),
                value=(
                    stats.memory_usage_bytes
                    / stats.memory_limit_bytes
                    * 100.0
                ),
                unit="%",
                timestamp=(
                    container.observed_at
                ),
                dimensions={
                    "container.id": (
                        container.container_id
                    ),
                    "container.runtime": (
                        container.runtime.value
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_containers_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxContainersCollection:
    """Collect all locally visible container runtimes."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    process_resource_ids = (
        process_resource_ids
        or {}
    )

    containers: list[
        LinuxContainer
    ] = []

    images: list[
        LinuxContainerImage
    ] = []

    statistics: list[
        LinuxContainerStatistics
    ] = []

    issues: list[
        LinuxCollectorIssue
    ] = []

    collectors = (
        collect_docker,
        collect_podman,
        collect_cri,
        collect_containerd,
    )

    for collector in collectors:
        try:
            (
                runtime_containers,
                runtime_images,
                runtime_stats,
                runtime_issues,
            ) = collector(
                observed_at=observed_at
            )

        except Exception as exc:
            issues.append(
                LinuxCollectorIssue(
                    domain=LinuxDomain.CONTAINER,
                    code=(
                        collector.__name__
                        + "_failed"
                    ),
                    message=(
                        f"{collector.__name__} failed "
                        f"with {type(exc).__name__}."
                    ),
                    severity=(
                        LinuxCollectorIssueSeverity.WARNING
                    ),
                    observed_at=observed_at,
                )
            )
            continue

        containers.extend(
            runtime_containers
        )
        images.extend(runtime_images)
        statistics.extend(
            runtime_stats
        )
        issues.extend(runtime_issues)

    containers = list(
        deduplicate_containers(
            containers[
                :MAX_CONTAINERS
            ]
        )
    )

    images = list(
        deduplicate_images(
            images[
                :MAX_IMAGES
            ]
        )
    )

    stats_by_container = {
        (
            stats.runtime.value,
            stats.container_id,
        ): stats
        for stats in statistics
    }

    resources: list[
        LinuxResource
    ] = []

    relationships: list[
        LinuxRelationship
    ] = []

    metrics: list[
        LinuxMetric
    ] = []

    image_ids: dict[
        tuple[str, str],
        str,
    ] = {}

    for image in images:
        resource_id = image_resource_id(
            identity.host_id,
            image,
        )

        image_ids[
            (
                image.runtime.value,
                image.image_id,
            )
        ] = resource_id

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.CONTAINER_IMAGE
                ),
                name=(
                    image.repository_tags[0]
                    if image.repository_tags
                    else image.image_id
                ),
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "image_id": image.image_id,
                    "runtime": (
                        image.runtime.value
                    ),
                    "repository_tags": (
                        image.repository_tags
                    ),
                    "repository_digests": (
                        image.repository_digests
                    ),
                    "created_at": (
                        image.created_at
                    ),
                    "size_bytes": (
                        image.size_bytes
                    ),
                    "virtual_size_bytes": (
                        image.virtual_size_bytes
                    ),
                    "architecture": (
                        image.architecture
                    ),
                    "os": image.os_name,
                    "os_version": (
                        image.os_version
                    ),
                    "variant": image.variant,
                    "author": image.author,
                    "comment": image.comment,
                    "labels": dict(
                        image.labels
                    ),
                },
                labels={
                    "container.runtime": (
                        image.runtime.value
                    ),
                    "container.image.id": (
                        image.image_id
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

    network_ids: set[str] = set()
    mount_ids: set[str] = set()
    cgroup_ids: set[str] = set()

    for container in containers:
        resource_id = (
            container_resource_id(
                identity.host_id,
                container,
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.CONTAINER
                ),
                name=(
                    container.name
                    or container.container_id[
                        :12
                    ]
                ),
                state=_container_state(
                    container
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "container_id": (
                        container.container_id
                    ),
                    "runtime": (
                        container.runtime.value
                    ),
                    "image": container.image,
                    "image_id": (
                        container.image_id
                    ),
                    "state": container.state,
                    "status": container.status,
                    "health": container.health,
                    "pid": container.pid,
                    "parent_pid": (
                        container.parent_pid
                    ),
                    "created_at": (
                        container.created_at
                    ),
                    "started_at": (
                        container.started_at
                    ),
                    "finished_at": (
                        container.finished_at
                    ),
                    "exit_code": (
                        container.exit_code
                    ),
                    "restart_count": (
                        container.restart_count
                    ),
                    "oom_killed": (
                        container.oom_killed
                    ),
                    "dead": container.dead,
                    "paused": container.paused,
                    "restarting": (
                        container.restarting
                    ),
                    "hostname": (
                        container.hostname
                    ),
                    "domain_name": (
                        container.domain_name
                    ),
                    "user": container.user,
                    "working_directory": (
                        container.working_directory
                    ),
                    "entrypoint": (
                        container.entrypoint
                    ),
                    "command": (
                        container.command
                    ),
                    "environment_names": (
                        container.environment_names
                    ),
                    "labels": dict(
                        container.labels
                    ),
                    "annotations": dict(
                        container.annotations
                    ),
                    "privileged": (
                        container.privileged
                    ),
                    "read_only_rootfs": (
                        container.read_only_rootfs
                    ),
                    "no_new_privileges": (
                        container.no_new_privileges
                    ),
                    "network_mode": (
                        container.network_mode
                    ),
                    "ipc_mode": (
                        container.ipc_mode
                    ),
                    "pid_mode": (
                        container.pid_mode
                    ),
                    "uts_mode": (
                        container.uts_mode
                    ),
                    "userns_mode": (
                        container.userns_mode
                    ),
                    "cgroup_namespace_mode": (
                        container.cgroup_namespace_mode
                    ),
                    "cgroup_parent": (
                        container.cgroup_parent
                    ),
                    "cgroup_path": (
                        container.cgroup_path
                    ),
                    "cpu_shares": (
                        container.cpu_shares
                    ),
                    "cpu_quota": (
                        container.cpu_quota
                    ),
                    "cpu_period": (
                        container.cpu_period
                    ),
                    "cpuset_cpus": (
                        container.cpuset_cpus
                    ),
                    "cpuset_mems": (
                        container.cpuset_mems
                    ),
                    "memory_limit_bytes": (
                        container.memory_limit_bytes
                    ),
                    "memory_reservation_bytes": (
                        container.memory_reservation_bytes
                    ),
                    "memory_swap_limit_bytes": (
                        container.memory_swap_limit_bytes
                    ),
                    "memory_swappiness": (
                        container.memory_swappiness
                    ),
                    "oom_score_adjustment": (
                        container.oom_score_adjustment
                    ),
                    "pids_limit": (
                        container.pids_limit
                    ),
                    "capabilities_add": (
                        container.capabilities_add
                    ),
                    "capabilities_drop": (
                        container.capabilities_drop
                    ),
                    "security_options": (
                        container.security_options
                    ),
                    "devices": container.devices,
                    "ports": tuple(
                        {
                            "container_port": (
                                port.container_port
                            ),
                            "protocol": (
                                port.protocol
                            ),
                            "host_ip": (
                                port.host_ip
                            ),
                            "host_port": (
                                port.host_port
                            ),
                        }
                        for port
                        in container.ports
                    ),
                    "rootfs_driver": (
                        container.rootfs_driver
                    ),
                    "rootfs_path": (
                        container.rootfs_path
                    ),
                    "log_driver": (
                        container.log_driver
                    ),
                    "log_path": (
                        container.log_path
                    ),
                    "orchestrator_kind": (
                        container.orchestrator_kind
                    ),
                    "orchestrator_namespace": (
                        container.orchestrator_namespace
                    ),
                    "orchestrator_name": (
                        container.orchestrator_name
                    ),
                    "orchestrator_uid": (
                        container.orchestrator_uid
                    ),
                },
                labels={
                    "container.id": (
                        container.container_id
                    ),
                    "container.runtime": (
                        container.runtime.value
                    ),
                    **(
                        {
                            "container.name": (
                                container.name
                            ),
                        }
                        if container.name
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

        if container.pid is not None and container.pid > 0:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        process_resource_ids.get(
                            container.pid
                        )
                        or process_resource_id(
                            identity.host_id,
                            container.pid,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.RUNS
                    ),
                    observed_at=observed_at,
                    attributes={
                        "process.pid": (
                            container.pid
                        ),
                        "process.role": (
                            "container_init"
                        ),
                    },
                )
            )

        matching_image_id: str | None = None

        for candidate in (
            container.image_id,
            container.image,
        ):
            if candidate is None:
                continue

            matching_image_id = (
                image_ids.get(
                    (
                        container.runtime.value,
                        candidate,
                    )
                )
            )

            if matching_image_id is not None:
                break

        if matching_image_id is None and container.image_id:
            synthetic_image = (
                LinuxContainerImage(
                    image_id=(
                        container.image_id
                    ),
                    runtime=(
                        container.runtime
                    ),
                    repository_tags=(
                        (
                            container.image,
                        )
                        if container.image
                        else ()
                    ),
                    observed_at=observed_at,
                )
            )

            matching_image_id = (
                image_resource_id(
                    identity.host_id,
                    synthetic_image,
                )
            )

        if matching_image_id is not None:
            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        matching_image_id
                    ),
                    relationship=(
                        LinuxRelationshipType.USES
                    ),
                    observed_at=observed_at,
                    attributes={
                        "usage_type": (
                            "container_image"
                        ),
                    },
                )
            )

        cgroup_path = (
            container.cgroup_path
            or container.cgroup_parent
        )

        if cgroup_path:
            cgroup_id = cgroup_resource_id(
                identity.host_id,
                cgroup_path,
            )

            if cgroup_id not in cgroup_ids:
                cgroup_ids.add(cgroup_id)

                resources.append(
                    LinuxResource(
                        resource_id=cgroup_id,
                        kind=(
                            LinuxResourceKind.CGROUP
                        ),
                        name=cgroup_path,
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
                            "path": cgroup_path,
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

        for network in container.networks:
            network_id = network_resource_id(
                identity.host_id,
                container.runtime,
                network,
            )

            if network_id not in network_ids:
                network_ids.add(network_id)

                resources.append(
                    LinuxResource(
                        resource_id=network_id,
                        kind=(
                            LinuxResourceKind.INTERFACE
                        ),
                        name=network.name,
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
                            "interface_role": (
                                "container_network"
                            ),
                            "runtime": (
                                container.runtime.value
                            ),
                            "network_id": (
                                network.network_id
                            ),
                            "endpoint_id": (
                                network.endpoint_id
                            ),
                            "gateway": (
                                network.gateway
                            ),
                            "ipv6_gateway": (
                                network.ipv6_gateway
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
                        network_id
                    ),
                    relationship=(
                        LinuxRelationshipType.BOUND_TO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "network.name": (
                            network.name
                        ),
                        "ipv4_address": (
                            network.ipv4_address
                        ),
                        "ipv4_prefix_length": (
                            network.ipv4_prefix_length
                        ),
                        "ipv6_address": (
                            network.ipv6_address
                        ),
                        "ipv6_prefix_length": (
                            network.ipv6_prefix_length
                        ),
                        "mac_address": (
                            network.mac_address
                        ),
                        "aliases": (
                            network.aliases
                        ),
                    },
                )
            )

        for mount in container.mounts:
            mount_id = mount_resource_id(
                identity.host_id,
                container.runtime,
                mount,
            )

            if mount_id not in mount_ids:
                mount_ids.add(mount_id)

                resources.append(
                    LinuxResource(
                        resource_id=mount_id,
                        kind=(
                            LinuxResourceKind.MOUNT
                        ),
                        name=(
                            mount.destination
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
                            "source": (
                                mount.source
                            ),
                            "destination": (
                                mount.destination
                            ),
                            "mount_type": (
                                mount.mount_type
                            ),
                            "read_only": (
                                mount.read_only
                            ),
                            "propagation": (
                                mount.propagation
                            ),
                            "name": mount.name,
                            "driver": (
                                mount.driver
                            ),
                            "container_runtime": (
                                container.runtime.value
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
                        mount_id
                    ),
                    relationship=(
                        LinuxRelationshipType.USES
                    ),
                    observed_at=observed_at,
                    attributes={
                        "usage_type": (
                            "container_mount"
                        ),
                        "destination": (
                            mount.destination
                        ),
                    },
                )
            )

        selected_stats = (
            stats_by_container.get(
                (
                    container.runtime.value,
                    container.container_id,
                )
            )
        )

        if selected_stats is None:
            for key, candidate in (
                stats_by_container.items()
            ):
                if (
                    key[0]
                    == container.runtime.value
                    and (
                        key[1].startswith(
                            container.container_id
                        )
                        or container.container_id.startswith(
                            key[1]
                        )
                    )
                ):
                    selected_stats = candidate
                    break

        metrics.extend(
            _container_metrics(
                identity.host_id,
                container,
                selected_stats,
            )
        )

    runtime_counts = Counter(
        container.runtime.value
        for container
        in containers
    )

    state_counts = Counter(
        _container_state(
            container
        ).value
        for container
        in containers
    )

    running_count = sum(
        1
        for container
        in containers
        if _container_state(container)
        == LinuxState.RUNNING
    )

    failed_count = sum(
        1
        for container
        in containers
        if _container_state(container)
        in {
            LinuxState.FAILED,
            LinuxState.DEGRADED,
        }
    )

    privileged_count = sum(
        1
        for container
        in containers
        if container.privileged is True
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.containers.total"
                ),
                value=float(
                    len(containers)
                ),
                unit="{container}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.containers.running"
                ),
                value=float(
                    running_count
                ),
                unit="{container}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.containers.failed"
                ),
                value=float(
                    failed_count
                ),
                unit="{container}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.containers.privileged"
                ),
                value=float(
                    privileged_count
                ),
                unit="{container}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.container.images"
                ),
                value=float(len(images)),
                unit="{image}",
                timestamp=observed_at,
            ),
        )
    )

    for runtime, count in sorted(
        runtime_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.containers.by_runtime"
                ),
                value=float(count),
                unit="{container}",
                timestamp=observed_at,
                dimensions={
                    "container.runtime": (
                        runtime
                    ),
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
                    "system.containers.by_state"
                ),
                value=float(count),
                unit="{container}",
                timestamp=observed_at,
                dimensions={
                    "container.state": state,
                },
            )
        )

    if privileged_count:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CONTAINER,
                code=(
                    "privileged_containers_present"
                ),
                message=(
                    f"{privileged_count} privileged "
                    "container(s) were observed."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "container_count": (
                        privileged_count
                    ),
                },
            )
        )

    if failed_count:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.CONTAINER,
                code=(
                    "containers_degraded_or_failed"
                ),
                message=(
                    f"{failed_count} container(s) "
                    "were degraded or failed."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "container_count": (
                        failed_count
                    ),
                },
            )
        )

    return LinuxContainersCollection(
        identity=identity,
        containers=tuple(containers),
        images=tuple(images),
        statistics=tuple(statistics),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "container_count": len(
                containers
            ),
            "running_container_count": (
                running_count
            ),
            "failed_container_count": (
                failed_count
            ),
            "privileged_container_count": (
                privileged_count
            ),
            "image_count": len(images),
            "runtimes": tuple(
                sorted(runtime_counts)
            ),
            "docker_available": (
                shutil.which("docker")
                is not None
            ),
            "podman_available": (
                shutil.which("podman")
                is not None
            ),
            "crictl_available": (
                shutil.which("crictl")
                is not None
            ),
            "containerd_ctr_available": (
                shutil.which("ctr")
                is not None
            ),
        },
    )


def collect_containers_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    process_resource_ids: Mapping[
        int,
        str,
    ] | None = None,
) -> LinuxCollectionResult:
    """Collect containers through the shared domain contract."""

    collected = collect_containers_domain(
        identity=identity,
        process_resource_ids=(
            process_resource_ids
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.CONTAINER,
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
    "LinuxContainer",
    "LinuxContainerImage",
    "LinuxContainerMount",
    "LinuxContainerNetwork",
    "LinuxContainerPort",
    "LinuxContainerRuntime",
    "LinuxContainerStatistics",
    "LinuxContainersCollection",
    "cgroup_resource_id",
    "collect_containerd",
    "collect_containers_domain",
    "collect_containers_result",
    "collect_cri",
    "collect_docker",
    "collect_docker_statistics",
    "collect_podman",
    "collect_podman_statistics",
    "container_resource_id",
    "deduplicate_containers",
    "deduplicate_images",
    "docker_container_from_inspect",
    "docker_image_from_inspect",
    "image_resource_id",
    "mount_resource_id",
    "network_resource_id",
    "parse_size_bytes",
    "podman_container_from_inspect",
]
