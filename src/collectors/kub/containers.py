"""
Kubernetes container specification and runtime-status collector.

This collector consumes KubernetesPod objects from pods.py. It does not list
Pods again.

Coverage:

- regular containers
- init containers
- ephemeral containers
- images and image pull policy
- command and argument metadata
- environment variable names
- Secret and ConfigMap references without values
- container ports
- volume mounts and volume devices
- CPU, memory, ephemeral-storage, huge-page, and extended-resource policy
- startup, readiness, and liveness probes
- lifecycle postStart and preStop handlers
- container security contexts
- Linux capabilities
- seccomp, AppArmor, and SELinux options
- runtime container IDs
- image IDs
- readiness and started state
- restart counts
- current and previous termination state
- Linux runtime-container correlation keys
- Pod-to-container and image relationships
- container metrics and issues

Security boundary:

The collector never retains:

- environment variable values
- Secret values
- ConfigMap values
- projected token contents
- probe HTTP headers
- lifecycle command arguments
- private registry credentials
- arbitrary /proc or container filesystem data

Environment names and Secret/ConfigMap references are retained for topology.
Commands are retained for normal container startup because they are part of
the Pod specification, but lifecycle exec commands and probe commands are
represented only by handler type and command-argument count.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .nodes import (
    byte_quantity,
    cpu_quantity_cores,
    quantity_float,
)
from .pods import (
    KubernetesPod,
    KubernetesPodContainerStatus,
)
from .schema import (
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesRelationship,
    KubernetesRelationshipType,
    KubernetesResource,
    KubernetesResourceKind,
    KubernetesResourceScope,
    KubernetesState,
    container_resource_id,
    kubernetes_resource_id,
    pod_resource_id,
    utc_now,
)
from .workloads import (
    KubernetesTemplateContainer,
)


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_COMMAND_ARGUMENTS = 4096
MAX_COMMAND_VALUE_LENGTH = 16 * 1024
MAX_ENVIRONMENT_NAMES = 100_000
MAX_REFERENCES = 100_000
MAX_PORTS = 10_000
MAX_MOUNTS = 100_000
MAX_CAPABILITIES = 10_000


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerPort:
    """One container port declaration."""

    container_port: int
    protocol: str = "TCP"

    name: str | None = None
    host_port: int | None = None
    host_ip: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesVolumeMount:
    """One container volume mount."""

    name: str
    mount_path: str

    read_only: bool = False
    sub_path: str | None = None
    sub_path_expression: str | None = None

    mount_propagation: str | None = None
    recursive_read_only: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesVolumeDevice:
    """One raw block-device mapping."""

    name: str
    device_path: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerProbe:
    """Safe health-probe summary."""

    probe_type: str

    handler_type: str | None = None

    port: str | int | None = None
    scheme: str | None = None
    path: str | None = None
    host: str | None = None

    grpc_service: str | None = None

    command_argument_count: int | None = None
    http_header_names: tuple[str, ...] = ()

    initial_delay_seconds: int | None = None
    period_seconds: int | None = None
    timeout_seconds: int | None = None
    success_threshold: int | None = None
    failure_threshold: int | None = None

    termination_grace_period_seconds: int | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "http_header_names",
            tuple(
                self.http_header_names
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLifecycleHandler:
    """Safe lifecycle-handler summary."""

    lifecycle_event: str
    handler_type: str

    port: str | int | None = None
    scheme: str | None = None
    path: str | None = None
    host: str | None = None

    command_argument_count: int | None = None
    sleep_seconds: int | None = None

    http_header_names: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "http_header_names",
            tuple(
                self.http_header_names
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerSecurityContext:
    """Container-level security context."""

    privileged: bool | None = None
    allow_privilege_escalation: bool | None = None
    read_only_root_filesystem: bool | None = None

    run_as_user: int | None = None
    run_as_group: int | None = None
    run_as_non_root: bool | None = None

    proc_mount: str | None = None

    capabilities_add: tuple[str, ...] = ()
    capabilities_drop: tuple[str, ...] = ()

    seccomp_type: str | None = None
    seccomp_localhost_profile: str | None = None

    apparmor_type: str | None = None
    apparmor_localhost_profile: str | None = None

    selinux_user: str | None = None
    selinux_role: str | None = None
    selinux_type: str | None = None
    selinux_level: str | None = None

    windows_run_as_username: str | None = None
    windows_host_process: bool | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "capabilities_add",
            tuple(
                self.capabilities_add
            ),
        )

        object.__setattr__(
            self,
            "capabilities_drop",
            tuple(
                self.capabilities_drop
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerResources:
    """Container resource requests, limits, and resize metadata."""

    requests: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    limits: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    resize_policy: tuple[
        Mapping[str, str],
        ...
    ] = ()

    restart_policy: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "requests",
            MappingProxyType(
                dict(self.requests)
            ),
        )

        object.__setattr__(
            self,
            "limits",
            MappingProxyType(
                dict(self.limits)
            ),
        )

        object.__setattr__(
            self,
            "resize_policy",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.resize_policy
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainer:
    """One enriched Kubernetes container."""

    pod_name: str
    namespace: str
    pod_uid: str | None

    name: str
    container_kind: KubernetesResourceKind

    image: str | None = None
    image_pull_policy: str | None = None

    command: tuple[str, ...] = ()
    arguments: tuple[str, ...] = ()
    working_directory: str | None = None

    environment_names: tuple[str, ...] = ()
    secret_references: tuple[str, ...] = ()
    config_map_references: tuple[str, ...] = ()

    ports: tuple[
        KubernetesContainerPort,
        ...
    ] = ()

    mounts: tuple[
        KubernetesVolumeMount,
        ...
    ] = ()

    devices: tuple[
        KubernetesVolumeDevice,
        ...
    ] = ()

    resources: KubernetesContainerResources = field(
        default_factory=KubernetesContainerResources
    )

    security_context: KubernetesContainerSecurityContext = field(
        default_factory=KubernetesContainerSecurityContext
    )

    startup_probe: KubernetesContainerProbe | None = None
    readiness_probe: KubernetesContainerProbe | None = None
    liveness_probe: KubernetesContainerProbe | None = None

    lifecycle_handlers: tuple[
        KubernetesLifecycleHandler,
        ...
    ] = ()

    termination_message_path: str | None = None
    termination_message_policy: str | None = None

    stdin: bool = False
    stdin_once: bool = False
    tty: bool = False

    ready: bool | None = None
    started: bool | None = None
    restart_count: int | None = None

    runtime_container_id: str | None = None
    runtime_name: str | None = None
    runtime_id: str | None = None

    image_id: str | None = None

    state: KubernetesState = KubernetesState.UNKNOWN
    state_reason: str | None = None

    last_state: KubernetesState | None = None
    last_state_reason: str | None = None
    last_exit_code: int | None = None

    allocated_resources: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    runtime_user: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "command",
            "arguments",
            "environment_names",
            "secret_references",
            "config_map_references",
            "ports",
            "mounts",
            "devices",
            "lifecycle_handlers",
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
            "allocated_resources",
            MappingProxyType(
                dict(
                    self.allocated_resources
                )
            ),
        )

        object.__setattr__(
            self,
            "runtime_user",
            MappingProxyType(
                dict(
                    self.runtime_user
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainersCollection:
    """Detailed Kubernetes container-domain collection."""

    cluster: KubernetesClusterIdentity

    containers: tuple[
        KubernetesContainer,
        ...
    ] = ()

    resources: tuple[
        KubernetesResource,
        ...
    ] = ()

    relationships: tuple[
        KubernetesRelationship,
        ...
    ] = ()

    metrics: tuple[
        KubernetesMetric,
        ...
    ] = ()

    issues: tuple[
        KubernetesCollectorIssue,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "containers",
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

def _mapping(
    value: Any,
) -> Mapping[str, Any]:
    """Return a mapping or an empty mapping."""

    return (
        value
        if isinstance(
            value,
            Mapping,
        )
        else {}
    )


def _sequence(
    value: Any,
) -> tuple[Any, ...]:
    """Return a sequence as a tuple."""

    if isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return tuple(value)

    return ()


def _text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    selected = str(value).strip()

    return selected if selected else None


def _integer(
    value: Any,
) -> int | None:
    """Parse optional integer."""

    if value is None:
        return None

    if isinstance(
        value,
        bool,
    ):
        return int(value)

    try:
        return int(value)

    except (
        TypeError,
        ValueError,
    ):
        return None


def _boolean(
    value: Any,
) -> bool | None:
    """Return a strict optional boolean."""

    return (
        value
        if isinstance(
            value,
            bool,
        )
        else None
    )


def _string_mapping(
    value: Any,
) -> Mapping[str, str]:
    """Normalize a string mapping."""

    if not isinstance(
        value,
        Mapping,
    ):
        return MappingProxyType({})

    return MappingProxyType(
        {
            str(key): str(item)
            for key, item
            in value.items()
            if key is not None
            and item is not None
        }
    )


def _bounded_command(
    value: Any,
) -> tuple[str, ...]:
    """Retain bounded normal container startup arguments."""

    return tuple(
        str(item)[
            :MAX_COMMAND_VALUE_LENGTH
        ]
        for item
        in _sequence(value)[
            :MAX_COMMAND_ARGUMENTS
        ]
        if item is not None
    )


# ---------------------------------------------------------------------------
# Runtime identity
# ---------------------------------------------------------------------------

_RUNTIME_ID = re.compile(
    r"^(?P<runtime>[A-Za-z0-9._-]+)://(?P<id>.+)$"
)


def split_runtime_container_id(
    value: str | None,
) -> tuple[
    str | None,
    str | None,
]:
    """Split `containerd://abc` into runtime and identifier."""

    if not value:
        return (
            None,
            None,
        )

    match = _RUNTIME_ID.fullmatch(
        value.strip()
    )

    if match is None:
        return (
            None,
            value.strip(),
        )

    return (
        match.group("runtime"),
        match.group("id"),
    )


# ---------------------------------------------------------------------------
# Environment references
# ---------------------------------------------------------------------------

def _environment_references(
    value: Any,
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
]:
    """
    Return variable names and Secret/ConfigMap names.

    Literal values and referenced key names are deliberately omitted from
    the enriched resource.
    """

    names: set[str] = set()
    secrets: set[str] = set()
    config_maps: set[str] = set()

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _text(
            item.get("name")
        )

        if name:
            names.add(name)

        value_from = _mapping(
            item.get("valueFrom")
        )

        secret_name = _text(
            _mapping(
                value_from.get(
                    "secretKeyRef"
                )
            ).get("name")
        )

        if secret_name:
            secrets.add(secret_name)

        config_name = _text(
            _mapping(
                value_from.get(
                    "configMapKeyRef"
                )
            ).get("name")
        )

        if config_name:
            config_maps.add(
                config_name
            )

    return (
        tuple(
            sorted(names)
        )[
            :MAX_ENVIRONMENT_NAMES
        ],
        tuple(
            sorted(secrets)
        )[
            :MAX_REFERENCES
        ],
        tuple(
            sorted(config_maps)
        )[
            :MAX_REFERENCES
        ],
    )


def _environment_source_references(
    value: Any,
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
]:
    """Return envFrom Secret/ConfigMap names."""

    secrets: set[str] = set()
    config_maps: set[str] = set()

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        secret_name = _text(
            _mapping(
                item.get("secretRef")
            ).get("name")
        )

        if secret_name:
            secrets.add(secret_name)

        config_name = _text(
            _mapping(
                item.get(
                    "configMapRef"
                )
            ).get("name")
        )

        if config_name:
            config_maps.add(
                config_name
            )

    return (
        tuple(
            sorted(secrets)
        )[
            :MAX_REFERENCES
        ],
        tuple(
            sorted(config_maps)
        )[
            :MAX_REFERENCES
        ],
    )


# ---------------------------------------------------------------------------
# Ports and mounts
# ---------------------------------------------------------------------------

def parse_container_ports(
    value: Any,
) -> tuple[
    KubernetesContainerPort,
    ...
]:
    """Parse container port declarations."""

    output: list[
        KubernetesContainerPort
    ] = []

    for item in _sequence(value)[
        :MAX_PORTS
    ]:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        container_port = _integer(
            item.get(
                "containerPort"
            )
        )

        if (
            container_port is None
            or not (
                1
                <= container_port
                <= 65535
            )
        ):
            continue

        host_port = _integer(
            item.get("hostPort")
        )

        if (
            host_port is not None
            and not (
                1
                <= host_port
                <= 65535
            )
        ):
            host_port = None

        output.append(
            KubernetesContainerPort(
                name=_text(
                    item.get("name")
                ),
                container_port=(
                    container_port
                ),
                protocol=(
                    _text(
                        item.get(
                            "protocol"
                        )
                    )
                    or "TCP"
                ),
                host_port=host_port,
                host_ip=_text(
                    item.get("hostIP")
                ),
            )
        )

    return tuple(output)


def parse_volume_mounts(
    value: Any,
) -> tuple[
    KubernetesVolumeMount,
    ...
]:
    """Parse volume mounts."""

    output: list[
        KubernetesVolumeMount
    ] = []

    for item in _sequence(value)[
        :MAX_MOUNTS
    ]:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _text(
            item.get("name")
        )

        mount_path = _text(
            item.get("mountPath")
        )

        if (
            name is None
            or mount_path is None
        ):
            continue

        output.append(
            KubernetesVolumeMount(
                name=name,
                mount_path=mount_path,
                read_only=bool(
                    item.get(
                        "readOnly",
                        False,
                    )
                ),
                sub_path=_text(
                    item.get("subPath")
                ),
                sub_path_expression=_text(
                    item.get(
                        "subPathExpr"
                    )
                ),
                mount_propagation=_text(
                    item.get(
                        "mountPropagation"
                    )
                ),
                recursive_read_only=_text(
                    item.get(
                        "recursiveReadOnly"
                    )
                ),
            )
        )

    return tuple(output)


def parse_volume_devices(
    value: Any,
) -> tuple[
    KubernetesVolumeDevice,
    ...
]:
    """Parse raw volume devices."""

    output: list[
        KubernetesVolumeDevice
    ] = []

    for item in _sequence(value)[
        :MAX_MOUNTS
    ]:
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        name = _text(
            item.get("name")
        )

        device_path = _text(
            item.get("devicePath")
        )

        if (
            name is None
            or device_path is None
        ):
            continue

        output.append(
            KubernetesVolumeDevice(
                name=name,
                device_path=device_path,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Resource settings
# ---------------------------------------------------------------------------

def parse_container_resources(
    value: Any,
    *,
    resize_policy: Any = None,
    restart_policy: Any = None,
) -> KubernetesContainerResources:
    """Parse resource requests, limits, and resize policy."""

    selected = _mapping(value)

    resize: list[
        Mapping[str, str]
    ] = []

    for item in _sequence(
        resize_policy
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        resource_name = _text(
            item.get(
                "resourceName"
            )
        )

        policy = _text(
            item.get(
                "restartPolicy"
            )
        )

        if (
            resource_name is None
            or policy is None
        ):
            continue

        resize.append(
            MappingProxyType(
                {
                    "resource_name": (
                        resource_name
                    ),
                    "restart_policy": (
                        policy
                    ),
                }
            )
        )

    return KubernetesContainerResources(
        requests=_string_mapping(
            selected.get(
                "requests"
            )
        ),
        limits=_string_mapping(
            selected.get("limits")
        ),
        resize_policy=tuple(resize),
        restart_policy=_text(
            restart_policy
        ),
    )


# ---------------------------------------------------------------------------
# Security context
# ---------------------------------------------------------------------------

def parse_security_context(
    value: Any,
) -> KubernetesContainerSecurityContext:
    """Parse container security context."""

    selected = _mapping(value)

    capabilities = _mapping(
        selected.get(
            "capabilities"
        )
    )

    seccomp = _mapping(
        selected.get(
            "seccompProfile"
        )
    )

    apparmor = _mapping(
        selected.get(
            "appArmorProfile"
        )
    )

    selinux = _mapping(
        selected.get(
            "seLinuxOptions"
        )
    )

    windows = _mapping(
        selected.get(
            "windowsOptions"
        )
    )

    return KubernetesContainerSecurityContext(
        privileged=_boolean(
            selected.get(
                "privileged"
            )
        ),
        allow_privilege_escalation=(
            _boolean(
                selected.get(
                    "allowPrivilegeEscalation"
                )
            )
        ),
        read_only_root_filesystem=(
            _boolean(
                selected.get(
                    "readOnlyRootFilesystem"
                )
            )
        ),
        run_as_user=_integer(
            selected.get(
                "runAsUser"
            )
        ),
        run_as_group=_integer(
            selected.get(
                "runAsGroup"
            )
        ),
        run_as_non_root=_boolean(
            selected.get(
                "runAsNonRoot"
            )
        ),
        proc_mount=_text(
            selected.get(
                "procMount"
            )
        ),
        capabilities_add=tuple(
            str(item)
            for item
            in _sequence(
                capabilities.get("add")
            )[
                :MAX_CAPABILITIES
            ]
            if item is not None
        ),
        capabilities_drop=tuple(
            str(item)
            for item
            in _sequence(
                capabilities.get("drop")
            )[
                :MAX_CAPABILITIES
            ]
            if item is not None
        ),
        seccomp_type=_text(
            seccomp.get("type")
        ),
        seccomp_localhost_profile=_text(
            seccomp.get(
                "localhostProfile"
            )
        ),
        apparmor_type=_text(
            apparmor.get("type")
        ),
        apparmor_localhost_profile=_text(
            apparmor.get(
                "localhostProfile"
            )
        ),
        selinux_user=_text(
            selinux.get("user")
        ),
        selinux_role=_text(
            selinux.get("role")
        ),
        selinux_type=_text(
            selinux.get("type")
        ),
        selinux_level=_text(
            selinux.get("level")
        ),
        windows_run_as_username=_text(
            windows.get(
                "runAsUserName"
            )
        ),
        windows_host_process=_boolean(
            windows.get(
                "hostProcess"
            )
        ),
    )


# ---------------------------------------------------------------------------
# Probes and lifecycle
# ---------------------------------------------------------------------------

def _handler_summary(
    value: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Return a safe probe/lifecycle handler summary."""

    exec_action = _mapping(
        value.get("exec")
    )

    if exec_action:
        return MappingProxyType(
            {
                "handler_type": "exec",
                "command_argument_count": (
                    len(
                        _sequence(
                            exec_action.get(
                                "command"
                            )
                        )
                    )
                ),
            }
        )

    http_get = _mapping(
        value.get("httpGet")
    )

    if http_get:
        return MappingProxyType(
            {
                "handler_type": (
                    "http_get"
                ),
                "port": http_get.get(
                    "port"
                ),
                "scheme": _text(
                    http_get.get(
                        "scheme"
                    )
                ),
                "path": _text(
                    http_get.get("path")
                ),
                "host": _text(
                    http_get.get("host")
                ),
                "http_header_names": tuple(
                    selected
                    for selected
                    in (
                        _text(
                            item.get(
                                "name"
                            )
                        )
                        for item
                        in _sequence(
                            http_get.get(
                                "httpHeaders"
                            )
                        )
                        if isinstance(
                            item,
                            Mapping,
                        )
                    )
                    if selected
                ),
            }
        )

    tcp_socket = _mapping(
        value.get(
            "tcpSocket"
        )
    )

    if tcp_socket:
        return MappingProxyType(
            {
                "handler_type": (
                    "tcp_socket"
                ),
                "port": tcp_socket.get(
                    "port"
                ),
                "host": _text(
                    tcp_socket.get("host")
                ),
            }
        )

    grpc = _mapping(
        value.get("grpc")
    )

    if grpc:
        return MappingProxyType(
            {
                "handler_type": "grpc",
                "port": grpc.get(
                    "port"
                ),
                "grpc_service": _text(
                    grpc.get("service")
                ),
            }
        )

    sleep = _mapping(
        value.get("sleep")
    )

    if sleep:
        return MappingProxyType(
            {
                "handler_type": "sleep",
                "sleep_seconds": (
                    _integer(
                        sleep.get(
                            "seconds"
                        )
                    )
                ),
            }
        )

    return MappingProxyType(
        {
            "handler_type": None,
        }
    )


def parse_probe(
    value: Any,
    *,
    probe_type: str,
) -> KubernetesContainerProbe | None:
    """Parse one safe container probe."""

    selected = _mapping(value)

    if not selected:
        return None

    handler = _handler_summary(
        selected
    )

    return KubernetesContainerProbe(
        probe_type=probe_type,
        handler_type=handler.get(
            "handler_type"
        ),
        port=handler.get("port"),
        scheme=handler.get("scheme"),
        path=handler.get("path"),
        host=handler.get("host"),
        grpc_service=handler.get(
            "grpc_service"
        ),
        command_argument_count=(
            handler.get(
                "command_argument_count"
            )
        ),
        http_header_names=tuple(
            handler.get(
                "http_header_names",
                (),
            )
        ),
        initial_delay_seconds=(
            _integer(
                selected.get(
                    "initialDelaySeconds"
                )
            )
        ),
        period_seconds=_integer(
            selected.get(
                "periodSeconds"
            )
        ),
        timeout_seconds=_integer(
            selected.get(
                "timeoutSeconds"
            )
        ),
        success_threshold=_integer(
            selected.get(
                "successThreshold"
            )
        ),
        failure_threshold=_integer(
            selected.get(
                "failureThreshold"
            )
        ),
        termination_grace_period_seconds=(
            _integer(
                selected.get(
                    "terminationGracePeriodSeconds"
                )
            )
        ),
    )


def parse_lifecycle(
    value: Any,
) -> tuple[
    KubernetesLifecycleHandler,
    ...
]:
    """Parse safe postStart and preStop lifecycle summaries."""

    selected = _mapping(value)

    output: list[
        KubernetesLifecycleHandler
    ] = []

    for event_name, event_value in (
        (
            "post_start",
            selected.get(
                "postStart"
            ),
        ),
        (
            "pre_stop",
            selected.get(
                "preStop"
            ),
        ),
    ):
        handler_value = _mapping(
            event_value
        )

        if not handler_value:
            continue

        handler = _handler_summary(
            handler_value
        )

        handler_type = _text(
            handler.get(
                "handler_type"
            )
        )

        if handler_type is None:
            continue

        output.append(
            KubernetesLifecycleHandler(
                lifecycle_event=(
                    event_name
                ),
                handler_type=(
                    handler_type
                ),
                port=handler.get("port"),
                scheme=handler.get(
                    "scheme"
                ),
                path=handler.get("path"),
                host=handler.get("host"),
                command_argument_count=(
                    handler.get(
                        "command_argument_count"
                    )
                ),
                sleep_seconds=(
                    handler.get(
                        "sleep_seconds"
                    )
                ),
                http_header_names=tuple(
                    handler.get(
                        "http_header_names",
                        (),
                    )
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Spec lookup
# ---------------------------------------------------------------------------

def _container_specs(
    pod_object: Mapping[str, Any],
) -> Mapping[
    tuple[
        KubernetesResourceKind,
        str,
    ],
    Mapping[str, Any],
]:
    """Index all container specifications from a raw safe Pod object."""

    spec = _mapping(
        pod_object.get("spec")
    )

    output: dict[
        tuple[
            KubernetesResourceKind,
            str,
        ],
        Mapping[str, Any],
    ] = {}

    categories = (
        (
            KubernetesResourceKind.CONTAINER,
            spec.get("containers"),
        ),
        (
            KubernetesResourceKind.INIT_CONTAINER,
            spec.get(
                "initContainers"
            ),
        ),
        (
            KubernetesResourceKind.EPHEMERAL_CONTAINER,
            spec.get(
                "ephemeralContainers"
            ),
        ),
    )

    for kind, values in categories:
        for item in _sequence(values):
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            name = _text(
                item.get("name")
            )

            if name is None:
                continue

            output[
                (
                    kind,
                    name,
                )
            ] = MappingProxyType(
                dict(item)
            )

    return MappingProxyType(output)


def _status_index(
    pod: KubernetesPod,
) -> Mapping[
    tuple[
        KubernetesResourceKind,
        str,
    ],
    KubernetesPodContainerStatus,
]:
    """Index Pod container statuses."""

    output: dict[
        tuple[
            KubernetesResourceKind,
            str,
        ],
        KubernetesPodContainerStatus,
    ] = {}

    for status in (
        *pod.container_statuses,
        *pod.init_container_statuses,
        *pod.ephemeral_container_statuses,
    ):
        output[
            (
                status.container_kind,
                status.name,
            )
        ] = status

    return MappingProxyType(output)


def _template_specs(
    template_containers: Sequence[
        KubernetesTemplateContainer
    ],
) -> Mapping[str, KubernetesTemplateContainer]:
    """Index optional workload-template summaries by name."""

    return MappingProxyType(
        {
            container.name:
                container
            for container
            in template_containers
        }
    )


# ---------------------------------------------------------------------------
# Container assembly
# ---------------------------------------------------------------------------

def _container_state(
    status: KubernetesPodContainerStatus | None,
) -> tuple[
    KubernetesState,
    str | None,
    KubernetesState | None,
    str | None,
    int | None,
]:
    """Extract current and previous state."""

    current_state = (
        status.current_state.state
        if (
            status is not None
            and status.current_state
            is not None
        )
        else KubernetesState.UNKNOWN
    )

    current_reason = (
        status.current_state.reason
        if (
            status is not None
            and status.current_state
            is not None
        )
        else None
    )

    last_state = (
        status.last_state.state
        if (
            status is not None
            and status.last_state
            is not None
        )
        else None
    )

    last_reason = (
        status.last_state.reason
        if (
            status is not None
            and status.last_state
            is not None
        )
        else None
    )

    last_exit_code = (
        status.last_state.exit_code
        if (
            status is not None
            and status.last_state
            is not None
        )
        else None
    )

    return (
        current_state,
        current_reason,
        last_state,
        last_reason,
        last_exit_code,
    )


def container_from_spec(
    *,
    pod: KubernetesPod,
    container_kind: KubernetesResourceKind,
    spec: Mapping[str, Any],
    status: KubernetesPodContainerStatus | None = None,
    template: KubernetesTemplateContainer | None = None,
) -> KubernetesContainer | None:
    """Build one enriched container from specification and status."""

    name = _text(
        spec.get("name")
    )

    if name is None:
        return None

    env_names, env_secrets, env_configs = (
        _environment_references(
            spec.get("env")
        )
    )

    from_secrets, from_configs = (
        _environment_source_references(
            spec.get("envFrom")
        )
    )

    secret_references = set(
        env_secrets
    ) | set(
        from_secrets
    )

    config_references = set(
        env_configs
    ) | set(
        from_configs
    )

    if template is not None:
        secret_references.update(
            template.secret_references
        )

        config_references.update(
            template.config_map_references
        )

        env_names = tuple(
            sorted(
                set(env_names)
                | set(
                    template.environment_names
                )
            )
        )

    runtime_container_id = (
        status.container_id
        if status is not None
        else None
    )

    runtime_name, runtime_id = (
        split_runtime_container_id(
            runtime_container_id
        )
    )

    (
        state,
        state_reason,
        last_state,
        last_state_reason,
        last_exit_code,
    ) = _container_state(status)

    resource_spec = _mapping(
        spec.get("resources")
    )

    # Status can expose resources assigned after in-place Pod resizing.
    status_resources = (
        status.resources
        if status is not None
        else {}
    )

    effective_resources = (
        status_resources
        if status_resources
        else resource_spec
    )

    return KubernetesContainer(
        pod_name=pod.name,
        namespace=pod.namespace,
        pod_uid=pod.uid,
        name=name,
        container_kind=(
            container_kind
        ),
        image=(
            _text(
                spec.get("image")
            )
            or (
                status.image
                if status
                is not None
                else None
            )
            or (
                template.image
                if template
                is not None
                else None
            )
        ),
        image_pull_policy=(
            _text(
                spec.get(
                    "imagePullPolicy"
                )
            )
            or (
                template.image_pull_policy
                if template
                is not None
                else None
            )
        ),
        command=_bounded_command(
            spec.get("command")
        ),
        arguments=_bounded_command(
            spec.get("args")
        ),
        working_directory=_text(
            spec.get(
                "workingDir"
            )
        ),
        environment_names=(
            env_names
        ),
        secret_references=tuple(
            sorted(
                secret_references
            )
        ),
        config_map_references=tuple(
            sorted(
                config_references
            )
        ),
        ports=parse_container_ports(
            spec.get("ports")
        ),
        mounts=parse_volume_mounts(
            spec.get(
                "volumeMounts"
            )
        ),
        devices=parse_volume_devices(
            spec.get(
                "volumeDevices"
            )
        ),
        resources=(
            parse_container_resources(
                effective_resources,
                resize_policy=(
                    spec.get(
                        "resizePolicy"
                    )
                ),
                restart_policy=(
                    spec.get(
                        "restartPolicy"
                    )
                ),
            )
        ),
        security_context=(
            parse_security_context(
                spec.get(
                    "securityContext"
                )
            )
        ),
        startup_probe=parse_probe(
            spec.get(
                "startupProbe"
            ),
            probe_type="startup",
        ),
        readiness_probe=parse_probe(
            spec.get(
                "readinessProbe"
            ),
            probe_type="readiness",
        ),
        liveness_probe=parse_probe(
            spec.get(
                "livenessProbe"
            ),
            probe_type="liveness",
        ),
        lifecycle_handlers=(
            parse_lifecycle(
                spec.get("lifecycle")
            )
        ),
        termination_message_path=_text(
            spec.get(
                "terminationMessagePath"
            )
        ),
        termination_message_policy=_text(
            spec.get(
                "terminationMessagePolicy"
            )
        ),
        stdin=bool(
            spec.get("stdin", False)
        ),
        stdin_once=bool(
            spec.get(
                "stdinOnce",
                False,
            )
        ),
        tty=bool(
            spec.get("tty", False)
        ),
        ready=(
            status.ready
            if status is not None
            else None
        ),
        started=(
            status.started
            if status is not None
            else None
        ),
        restart_count=(
            status.restart_count
            if status is not None
            else None
        ),
        runtime_container_id=(
            runtime_container_id
        ),
        runtime_name=runtime_name,
        runtime_id=runtime_id,
        image_id=(
            status.image_id
            if status is not None
            else None
        ),
        state=state,
        state_reason=state_reason,
        last_state=last_state,
        last_state_reason=(
            last_state_reason
        ),
        last_exit_code=(
            last_exit_code
        ),
        allocated_resources=(
            status.allocated_resources
            if status is not None
            else {}
        ),
        runtime_user=(
            status.user_linux
            if status is not None
            else {}
        ),
        observed_at=(
            status.observed_at
            if status is not None
            else pod.observed_at
        ),
    )


def containers_from_pod(
    *,
    pod: KubernetesPod,
    pod_object: Mapping[str, Any],
    template_containers: Sequence[
        KubernetesTemplateContainer
    ] = (),
    template_init_containers: Sequence[
        KubernetesTemplateContainer
    ] = (),
) -> tuple[
    KubernetesContainer,
    ...
]:
    """Build all enriched containers for one Pod."""

    specs = _container_specs(
        pod_object
    )

    statuses = _status_index(
        pod
    )

    template_regular = (
        _template_specs(
            template_containers
        )
    )

    template_init = (
        _template_specs(
            template_init_containers
        )
    )

    identities = set(
        specs
    ) | set(
        statuses
    )

    output: list[
        KubernetesContainer
    ] = []

    for kind, name in sorted(
        identities,
        key=lambda item: (
            item[0].value,
            item[1],
        ),
    ):
        spec = specs.get(
            (
                kind,
                name,
            ),
            MappingProxyType(
                {
                    "name": name,
                }
            ),
        )

        template = (
            template_regular.get(name)
            if kind
            == KubernetesResourceKind.CONTAINER
            else template_init.get(name)
            if kind
            == KubernetesResourceKind.INIT_CONTAINER
            else None
        )

        selected = container_from_spec(
            pod=pod,
            container_kind=kind,
            spec=spec,
            status=statuses.get(
                (
                    kind,
                    name,
                )
            ),
            template=template,
        )

        if selected is not None:
            output.append(selected)

    return tuple(output)


# ---------------------------------------------------------------------------
# Resource identity and transformation
# ---------------------------------------------------------------------------

def kubernetes_container_resource_id(
    cluster: KubernetesClusterIdentity,
    container: KubernetesContainer,
) -> str:
    """Build canonical Pod-scoped container resource ID."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        container.namespace,
        container.pod_name,
        uid=container.pod_uid,
    )

    return container_resource_id(
        cluster_id=(
            cluster.cluster_id
        ),
        pod_resource_id_value=(
            pod_id
        ),
        container_name=(
            container.name
        ),
        container_kind=(
            container.container_kind
        ),
    )


def image_resource_id(
    cluster_id: str,
    image: str,
) -> str:
    """Build a stable Kubernetes image-reference resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="internal/v1",
        kind="ContainerImage",
        name=image,
    )


def _probe_attributes(
    probe: KubernetesContainerProbe | None,
) -> Mapping[str, Any] | None:
    """Convert one probe to resource attributes."""

    if probe is None:
        return None

    return MappingProxyType(
        {
            "probe_type": (
                probe.probe_type
            ),
            "handler_type": (
                probe.handler_type
            ),
            "port": probe.port,
            "scheme": probe.scheme,
            "path": probe.path,
            "host": probe.host,
            "grpc_service": (
                probe.grpc_service
            ),
            "command_argument_count": (
                probe.command_argument_count
            ),
            "http_header_names": (
                probe.http_header_names
            ),
            "initial_delay_seconds": (
                probe.initial_delay_seconds
            ),
            "period_seconds": (
                probe.period_seconds
            ),
            "timeout_seconds": (
                probe.timeout_seconds
            ),
            "success_threshold": (
                probe.success_threshold
            ),
            "failure_threshold": (
                probe.failure_threshold
            ),
            "termination_grace_period_seconds": (
                probe.termination_grace_period_seconds
            ),
        }
    )


def container_resource(
    cluster: KubernetesClusterIdentity,
    container: KubernetesContainer,
) -> KubernetesResource:
    """Build enriched Kubernetes container resource."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        container.namespace,
        container.pod_name,
        uid=container.pod_uid,
    )

    security = (
        container.security_context
    )

    return KubernetesResource(
        resource_id=(
            kubernetes_container_resource_id(
                cluster,
                container,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            container.container_kind
        ),
        name=container.name,
        namespace=(
            container.namespace
        ),
        api_version="v1",
        kubernetes_kind={
            KubernetesResourceKind.CONTAINER:
                "Container",
            KubernetesResourceKind.INIT_CONTAINER:
                "InitContainer",
            KubernetesResourceKind.EPHEMERAL_CONTAINER:
                "EphemeralContainer",
        }.get(
            container.container_kind,
            "Container",
        ),
        state=container.state,
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=pod_id,
        labels={
            "kubernetes.namespace.name": (
                container.namespace
            ),
            "kubernetes.pod.name": (
                container.pod_name
            ),
            "kubernetes.container.name": (
                container.name
            ),
            "kubernetes.container.kind": (
                container.container_kind.value
            ),
        },
        attributes={
            "image": container.image,
            "image_id": (
                container.image_id
            ),
            "image_pull_policy": (
                container.image_pull_policy
            ),
            "command": (
                container.command
            ),
            "arguments": (
                container.arguments
            ),
            "working_directory": (
                container.working_directory
            ),
            "environment_names": (
                container.environment_names
            ),
            "secret_references": (
                container.secret_references
            ),
            "config_map_references": (
                container.config_map_references
            ),
            "ports": tuple(
                {
                    "name": port.name,
                    "container_port": (
                        port.container_port
                    ),
                    "protocol": (
                        port.protocol
                    ),
                    "host_port": (
                        port.host_port
                    ),
                    "host_ip": (
                        port.host_ip
                    ),
                }
                for port
                in container.ports
            ),
            "volume_mounts": tuple(
                {
                    "name": mount.name,
                    "mount_path": (
                        mount.mount_path
                    ),
                    "read_only": (
                        mount.read_only
                    ),
                    "sub_path": (
                        mount.sub_path
                    ),
                    "sub_path_expression": (
                        mount.sub_path_expression
                    ),
                    "mount_propagation": (
                        mount.mount_propagation
                    ),
                    "recursive_read_only": (
                        mount.recursive_read_only
                    ),
                }
                for mount
                in container.mounts
            ),
            "volume_devices": tuple(
                {
                    "name": device.name,
                    "device_path": (
                        device.device_path
                    ),
                }
                for device
                in container.devices
            ),
            "resource_requests": dict(
                container.resources.requests
            ),
            "resource_limits": dict(
                container.resources.limits
            ),
            "resize_policy": tuple(
                dict(item)
                for item
                in container.resources.resize_policy
            ),
            "container_restart_policy": (
                container.resources.restart_policy
            ),
            "security_context": {
                "privileged": (
                    security.privileged
                ),
                "allow_privilege_escalation": (
                    security.allow_privilege_escalation
                ),
                "read_only_root_filesystem": (
                    security.read_only_root_filesystem
                ),
                "run_as_user": (
                    security.run_as_user
                ),
                "run_as_group": (
                    security.run_as_group
                ),
                "run_as_non_root": (
                    security.run_as_non_root
                ),
                "proc_mount": (
                    security.proc_mount
                ),
                "capabilities_add": (
                    security.capabilities_add
                ),
                "capabilities_drop": (
                    security.capabilities_drop
                ),
                "seccomp_type": (
                    security.seccomp_type
                ),
                "seccomp_localhost_profile": (
                    security.seccomp_localhost_profile
                ),
                "apparmor_type": (
                    security.apparmor_type
                ),
                "apparmor_localhost_profile": (
                    security.apparmor_localhost_profile
                ),
                "selinux_user": (
                    security.selinux_user
                ),
                "selinux_role": (
                    security.selinux_role
                ),
                "selinux_type": (
                    security.selinux_type
                ),
                "selinux_level": (
                    security.selinux_level
                ),
                "windows_run_as_username": (
                    security.windows_run_as_username
                ),
                "windows_host_process": (
                    security.windows_host_process
                ),
            },
            "startup_probe": (
                dict(
                    _probe_attributes(
                        container.startup_probe
                    )
                )
                if container.startup_probe
                is not None
                else None
            ),
            "readiness_probe": (
                dict(
                    _probe_attributes(
                        container.readiness_probe
                    )
                )
                if container.readiness_probe
                is not None
                else None
            ),
            "liveness_probe": (
                dict(
                    _probe_attributes(
                        container.liveness_probe
                    )
                )
                if container.liveness_probe
                is not None
                else None
            ),
            "lifecycle_handlers": tuple(
                {
                    "event": (
                        handler.lifecycle_event
                    ),
                    "handler_type": (
                        handler.handler_type
                    ),
                    "port": handler.port,
                    "scheme": (
                        handler.scheme
                    ),
                    "path": handler.path,
                    "host": handler.host,
                    "command_argument_count": (
                        handler.command_argument_count
                    ),
                    "sleep_seconds": (
                        handler.sleep_seconds
                    ),
                    "http_header_names": (
                        handler.http_header_names
                    ),
                }
                for handler
                in container.lifecycle_handlers
            ),
            "termination_message_path": (
                container.termination_message_path
            ),
            "termination_message_policy": (
                container.termination_message_policy
            ),
            "stdin": container.stdin,
            "stdin_once": (
                container.stdin_once
            ),
            "tty": container.tty,
            "ready": container.ready,
            "started": container.started,
            "restart_count": (
                container.restart_count
            ),
            "runtime_container_id": (
                container.runtime_container_id
            ),
            "runtime_name": (
                container.runtime_name
            ),
            "runtime_id": (
                container.runtime_id
            ),
            "state_reason": (
                container.state_reason
            ),
            "last_state": (
                container.last_state.value
                if container.last_state
                is not None
                else None
            ),
            "last_state_reason": (
                container.last_state_reason
            ),
            "last_exit_code": (
                container.last_exit_code
            ),
            "allocated_resources": dict(
                container.allocated_resources
            ),
            "runtime_user": dict(
                container.runtime_user
            ),
            "linux_runtime_correlation": {
                "runtime": (
                    container.runtime_name
                ),
                "runtime_id": (
                    container.runtime_id
                ),
                "runtime_container_id": (
                    container.runtime_container_id
                ),
                "pod_uid": (
                    container.pod_uid
                ),
                "pod_name": (
                    container.pod_name
                ),
                "namespace": (
                    container.namespace
                ),
                "container_name": (
                    container.name
                ),
            },
        },
        observed_at=(
            container.observed_at
        ),
    )


def image_resource(
    cluster: KubernetesClusterIdentity,
    image: str,
) -> KubernetesResource:
    """Build a lightweight image-reference resource."""

    return KubernetesResource(
        resource_id=image_resource_id(
            cluster.cluster_id,
            image,
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.CONTAINER_IMAGE
        ),
        name=image,
        api_version="internal/v1",
        kubernetes_kind="ContainerImage",
        state=KubernetesState.ACTIVE,
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        attributes={
            "image_reference": image,
        },
        labels={
            "container.image.name": image,
        },
        observed_at=utc_now(),
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def container_relationships(
    cluster: KubernetesClusterIdentity,
    container: KubernetesContainer,
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build Pod, image, and reference relationships."""

    container_id = (
        kubernetes_container_resource_id(
            cluster,
            container,
        )
    )

    pod_id = pod_resource_id(
        cluster.cluster_id,
        container.namespace,
        container.pod_name,
        uid=container.pod_uid,
    )

    output: list[
        KubernetesRelationship
    ] = [
        KubernetesRelationship(
            source_resource_id=pod_id,
            target_resource_id=(
                container_id
            ),
            relationship=(
                KubernetesRelationshipType.CONTAINS
            ),
            cluster_id=(
                cluster.cluster_id
            ),
            observed_at=(
                container.observed_at
            ),
            attributes={
                "container_kind": (
                    container.container_kind.value
                ),
            },
        )
    ]

    if container.image:
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    container_id
                ),
                target_resource_id=(
                    image_resource_id(
                        cluster.cluster_id,
                        container.image,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.USES_IMAGE
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    container.observed_at
                ),
            )
        )

    for secret_name in (
        container.secret_references
    ):
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    container_id
                ),
                target_resource_id=(
                    kubernetes_resource_id(
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        api_version="v1",
                        kind="Secret",
                        namespace=(
                            container.namespace
                        ),
                        name=secret_name,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.USES_SECRET
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    container.observed_at
                ),
            )
        )

    for config_name in (
        container.config_map_references
    ):
        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    container_id
                ),
                target_resource_id=(
                    kubernetes_resource_id(
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        api_version="v1",
                        kind="ConfigMap",
                        namespace=(
                            container.namespace
                        ),
                        name=config_name,
                    )
                ),
                relationship=(
                    KubernetesRelationshipType.USES_CONFIG_MAP
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    container.observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

_BYTE_RESOURCES = frozenset(
    {
        "memory",
        "ephemeral-storage",
        "storage",
    }
)


def _metric_fragment(
    value: str,
) -> str:
    """Normalize a resource name for a metric path."""

    return re.sub(
        r"[^a-zA-Z0-9_]+",
        "_",
        value,
    ).strip("_").lower()


def _resource_metric_value(
    name: str,
    value: str,
) -> tuple[
    float | None,
    str,
]:
    """Parse a container resource quantity and unit."""

    if name == "cpu":
        return (
            cpu_quantity_cores(
                value
            ),
            "{cpu}",
        )

    if (
        name in _BYTE_RESOURCES
        or name.startswith(
            "hugepages-"
        )
    ):
        selected = byte_quantity(
            value
        )

        return (
            float(selected)
            if selected is not None
            else None,
            "By",
        )

    return (
        quantity_float(value),
        "{resource}",
    )


def container_metrics(
    cluster: KubernetesClusterIdentity,
    container: KubernetesContainer,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build container health and resource-policy metrics."""

    resource_id = (
        kubernetes_container_resource_id(
            cluster,
            container,
        )
    )

    dimensions = {
        "kubernetes.namespace.name": (
            container.namespace
        ),
        "kubernetes.pod.name": (
            container.pod_name
        ),
        "kubernetes.container.name": (
            container.name
        ),
        "kubernetes.container.kind": (
            container.container_kind.value
        ),
    }

    output: list[
        KubernetesMetric
    ] = [
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.container.ready"
            ),
            value=(
                1.0
                if container.ready
                else 0.0
            ),
            unit="1",
            timestamp=(
                container.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.container.restarts"
            ),
            value=float(
                container.restart_count
                or 0
            ),
            unit="{restart}",
            timestamp=(
                container.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.container.ports"
            ),
            value=float(
                len(container.ports)
            ),
            unit="{port}",
            timestamp=(
                container.observed_at
            ),
            dimensions=dimensions,
        ),
        KubernetesMetric(
            resource_id=resource_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.container.volume_mounts"
            ),
            value=float(
                len(container.mounts)
            ),
            unit="{mount}",
            timestamp=(
                container.observed_at
            ),
            dimensions=dimensions,
        ),
    ]

    for resource_name in sorted(
        set(
            container.resources.requests
        )
        | set(
            container.resources.limits
        )
    ):
        fragment = _metric_fragment(
            resource_name
        )

        request_text = (
            container.resources.requests.get(
                resource_name
            )
        )

        limit_text = (
            container.resources.limits.get(
                resource_name
            )
        )

        request_value: float | None = None
        limit_value: float | None = None
        unit = "{resource}"

        if request_text is not None:
            (
                request_value,
                unit,
            ) = _resource_metric_value(
                resource_name,
                request_text,
            )

        if limit_text is not None:
            (
                limit_value,
                limit_unit,
            ) = _resource_metric_value(
                resource_name,
                limit_text,
            )

            if request_text is None:
                unit = limit_unit

        if request_value is not None:
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.container."
                        + fragment
                        + ".request"
                    ),
                    value=request_value,
                    unit=unit,
                    timestamp=(
                        container.observed_at
                    ),
                    dimensions=dimensions,
                    attributes={
                        "resource_name": (
                            resource_name
                        ),
                        "quantity": (
                            request_text
                        ),
                    },
                )
            )

        if limit_value is not None:
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.container."
                        + fragment
                        + ".limit"
                    ),
                    value=limit_value,
                    unit=unit,
                    timestamp=(
                        container.observed_at
                    ),
                    dimensions=dimensions,
                    attributes={
                        "resource_name": (
                            resource_name
                        ),
                        "quantity": (
                            limit_text
                        ),
                    },
                )
            )

        if (
            request_value is not None
            and request_value > 0
            and limit_value is not None
        ):
            output.append(
                KubernetesMetric(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    name=(
                        "kubernetes.container."
                        + fragment
                        + ".limit_request_ratio"
                    ),
                    value=(
                        limit_value
                        / request_value
                    ),
                    unit="1",
                    timestamp=(
                        container.observed_at
                    ),
                    dimensions=dimensions,
                    attributes={
                        "resource_name": (
                            resource_name
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_containers_domain(
    *,
    cluster: KubernetesClusterIdentity,
    pods: Sequence[
        KubernetesPod
    ],
    pod_objects: Sequence[
        Mapping[str, Any]
    ],
) -> KubernetesContainersCollection:
    """
    Enrich Kubernetes containers from previously collected Pods.

    `pod_objects` must be the sanitized Pod API objects returned by
    KubernetesAPIClient. Pod identity is joined by UID first and then by
    namespace/name.
    """

    observed_at = utc_now()

    objects_by_uid: dict[
        str,
        Mapping[str, Any]
    ] = {}

    objects_by_name: dict[
        tuple[str, str],
        Mapping[str, Any]
    ] = {}

    for value in pod_objects:
        metadata = _mapping(
            value.get("metadata")
        )

        uid = _text(
            metadata.get("uid")
        )

        namespace = _text(
            metadata.get(
                "namespace"
            )
        )

        name = _text(
            metadata.get("name")
        )

        if uid:
            objects_by_uid[uid] = value

        if namespace and name:
            objects_by_name[
                (
                    namespace,
                    name,
                )
            ] = value

    containers: list[
        KubernetesContainer
    ] = []

    issues: list[
        KubernetesCollectorIssue
    ] = []

    unmatched_pods: list[
        tuple[str, str]
    ] = []

    for pod in pods:
        pod_object = (
            objects_by_uid.get(
                pod.uid or ""
            )
            or objects_by_name.get(
                (
                    pod.namespace,
                    pod.name,
                )
            )
        )

        if pod_object is None:
            unmatched_pods.append(
                (
                    pod.namespace,
                    pod.name,
                )
            )
            continue

        containers.extend(
            containers_from_pod(
                pod=pod,
                pod_object=pod_object,
            )
        )

    if unmatched_pods:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONTAINER
                ),
                code=(
                    "pod_spec_not_available"
                ),
                message=(
                    f"Container specification data "
                    f"was unavailable for "
                    f"{len(unmatched_pods)} Pod(s)."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "count": (
                        len(unmatched_pods)
                    ),
                    "pods": tuple(
                        {
                            "namespace": namespace,
                            "name": name,
                        }
                        for namespace, name
                        in unmatched_pods[
                            :1000
                        ]
                    ),
                },
            )
        )

    resources: list[
        KubernetesResource
    ] = []

    relationships: list[
        KubernetesRelationship
    ] = []

    metrics: list[
        KubernetesMetric
    ] = []

    images: dict[
        str,
        KubernetesResource
    ] = {}

    for container in containers:
        resources.append(
            container_resource(
                cluster,
                container,
            )
        )

        if (
            container.image
            and container.image
            not in images
        ):
            images[
                container.image
            ] = image_resource(
                cluster,
                container.image,
            )

        relationships.extend(
            container_relationships(
                cluster,
                container,
            )
        )

        metrics.extend(
            container_metrics(
                cluster,
                container,
            )
        )

    resources.extend(
        images.values()
    )

    kind_counts = Counter(
        container.container_kind.value
        for container
        in containers
    )

    state_counts = Counter(
        container.state.value
        for container
        in containers
    )

    runtime_counts = Counter(
        container.runtime_name
        or "unknown"
        for container
        in containers
    )

    image_counts = Counter(
        container.image
        or "unknown"
        for container
        in containers
    )

    privileged = tuple(
        container
        for container
        in containers
        if (
            container.security_context.privileged
            is True
        )
    )

    root_capability = tuple(
        container
        for container
        in containers
        if (
            "ALL"
            in {
                capability.upper()
                for capability
                in container.security_context.capabilities_add
            }
        )
    )

    missing_limits = tuple(
        container
        for container
        in containers
        if not container.resources.limits
    )

    missing_requests = tuple(
        container
        for container
        in containers
        if not container.resources.requests
    )

    crash_looping = tuple(
        container
        for container
        in containers
        if container.state
        == KubernetesState.CRASH_LOOP
    )

    unhealthy = tuple(
        container
        for container
        in containers
        if container.state
        in {
            KubernetesState.FAILED,
            KubernetesState.ERROR,
            KubernetesState.CRASH_LOOP,
        }
    )

    runtime_correlated = sum(
        1
        for container
        in containers
        if container.runtime_id
    )

    if privileged:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONTAINER
                ),
                code=(
                    "privileged_containers"
                ),
                message=(
                    f"{len(privileged)} Kubernetes "
                    "container(s) request privileged mode."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(privileged),
                    "containers": tuple(
                        {
                            "namespace": (
                                item.namespace
                            ),
                            "pod": item.pod_name,
                            "container": item.name,
                        }
                        for item in privileged[
                            :1000
                        ]
                    ),
                },
            )
        )

    if root_capability:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONTAINER
                ),
                code=(
                    "containers_add_all_capabilities"
                ),
                message=(
                    f"{len(root_capability)} container(s) "
                    "add the ALL Linux capability set."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "count": (
                        len(root_capability)
                    ),
                },
            )
        )

    if crash_looping:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.CONTAINER
                ),
                code=(
                    "containers_crash_looping"
                ),
                message=(
                    f"{len(crash_looping)} container(s) "
                    "are in CrashLoopBackOff."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "count": (
                        len(crash_looping)
                    ),
                },
            )
        )

    return KubernetesContainersCollection(
        cluster=cluster,
        containers=tuple(
            containers
        ),
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "container_count": (
                len(containers)
            ),
            "image_count": len(images),
            "runtime_correlated_count": (
                runtime_correlated
            ),
            "privileged_container_count": (
                len(privileged)
            ),
            "all_capabilities_count": (
                len(root_capability)
            ),
            "missing_limits_count": (
                len(missing_limits)
            ),
            "missing_requests_count": (
                len(missing_requests)
            ),
            "crash_loop_count": (
                len(crash_looping)
            ),
            "unhealthy_container_count": (
                len(unhealthy)
            ),
            "unmatched_pod_count": (
                len(unmatched_pods)
            ),
            "kind_counts": dict(
                sorted(
                    kind_counts.items()
                )
            ),
            "state_counts": dict(
                sorted(
                    state_counts.items()
                )
            ),
            "runtime_counts": dict(
                sorted(
                    runtime_counts.items()
                )
            ),
            "image_counts": dict(
                sorted(
                    image_counts.items()
                )
            ),
        },
    )


def collect_containers_result(
    *,
    cluster: KubernetesClusterIdentity,
    pods: Sequence[
        KubernetesPod
    ],
    pod_objects: Sequence[
        Mapping[str, Any]
    ],
) -> KubernetesCollectionResult:
    """Collect containers through the common domain contract."""

    collected = collect_containers_domain(
        cluster=cluster,
        pods=pods,
        pod_objects=pod_objects,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.CONTAINER,
        cluster=cluster,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
        metrics=collected.metrics,
        issues=collected.issues,
        attributes=(
            collected.attributes
        ),
        observed_at=utc_now(),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KubernetesContainer",
    "KubernetesContainerPort",
    "KubernetesContainerProbe",
    "KubernetesContainerResources",
    "KubernetesContainerSecurityContext",
    "KubernetesContainersCollection",
    "KubernetesLifecycleHandler",
    "KubernetesVolumeDevice",
    "KubernetesVolumeMount",
    "collect_containers_domain",
    "collect_containers_result",
    "container_from_spec",
    "container_metrics",
    "container_relationships",
    "container_resource",
    "containers_from_pod",
    "image_resource",
    "image_resource_id",
    "kubernetes_container_resource_id",
    "parse_container_ports",
    "parse_container_resources",
    "parse_lifecycle",
    "parse_probe",
    "parse_security_context",
    "parse_volume_devices",
    "parse_volume_mounts",
    "split_runtime_container_id",
]
