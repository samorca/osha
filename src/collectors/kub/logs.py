"""
Bounded Kubernetes Pod/container log collector.

Coverage:

- current Pod/container logs
- optional previous terminated-container logs
- regular containers
- optional init containers
- optional ephemeral containers
- namespace include/exclude filtering
- Pod include/exclude filtering
- tail line limits
- sinceSeconds filtering
- timestamps
- per-container byte limits
- per-line length limits
- total collection byte limits
- current and previous log-stream provenance
- RBAC-aware failures
- truncation metadata
- collection metrics

Important security boundary:

Container logs are application-controlled data and may contain credentials,
tokens, personal data, request bodies, database content, or other sensitive
information.

For that reason:

- collection is disabled by default
- no Pod exec is ever performed
- no container filesystem is read
- no Kubernetes Secret or ConfigMap value is fetched
- each stream is bounded by line and byte limits
- the entire collection is bounded by a global byte limit
- previous-container logs are optional
- system Namespaces are excluded by default
- caller-supplied redaction patterns can remove known sensitive values

This collector requires the Kubernetes API Pod `log` subresource. It does not
use kubelet, cAdvisor, SSH, CRI sockets, or Node proxy endpoints.
"""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any

from .client import (
    KubernetesAPIClient,
)
from .pods import (
    KubernetesPod,
)
from .schema import (
    KubernetesClusterIdentity,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesResourceKind,
    container_resource_id,
    cluster_resource_id,
    parse_kubernetes_timestamp,
    pod_resource_id,
    utc_now,
)


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

DEFAULT_TAIL_LINES = 500

DEFAULT_SINCE_SECONDS = 3600

DEFAULT_MAX_BYTES_PER_STREAM = (
    1024 * 1024
)

DEFAULT_MAX_TOTAL_BYTES = (
    100 * 1024 * 1024
)

DEFAULT_MAX_LINE_LENGTH = (
    64 * 1024
)

DEFAULT_MAX_STREAMS = 10_000

DEFAULT_REQUEST_TIMEOUT_SECONDS = 30.0


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLogConfig:
    """Bounded Pod-log collection policy."""

    enabled: bool = False

    include_namespaces: tuple[str, ...] = ()
    exclude_namespaces: tuple[str, ...] = ()

    include_pods: tuple[str, ...] = ()
    exclude_pods: tuple[str, ...] = ()

    include_system_namespaces: bool = False

    include_regular_containers: bool = True
    include_init_containers: bool = False
    include_ephemeral_containers: bool = False

    include_previous: bool = True

    tail_lines: int = (
        DEFAULT_TAIL_LINES
    )

    since_seconds: int | None = (
        DEFAULT_SINCE_SECONDS
    )

    timestamps: bool = True

    max_bytes_per_stream: int = (
        DEFAULT_MAX_BYTES_PER_STREAM
    )

    max_total_bytes: int = (
        DEFAULT_MAX_TOTAL_BYTES
    )

    max_line_length: int = (
        DEFAULT_MAX_LINE_LENGTH
    )

    max_streams: int = (
        DEFAULT_MAX_STREAMS
    )

    request_timeout_seconds: float = (
        DEFAULT_REQUEST_TIMEOUT_SECONDS
    )

    redact_patterns: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in (
            "include_namespaces",
            "exclude_namespaces",
            "include_pods",
            "exclude_pods",
            "redact_patterns",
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

        if self.tail_lines <= 0:
            raise ValueError(
                "tail_lines must be positive"
            )

        if (
            self.since_seconds
            is not None
            and self.since_seconds <= 0
        ):
            raise ValueError(
                "since_seconds must be positive"
            )

        if (
            self.max_bytes_per_stream
            <= 0
        ):
            raise ValueError(
                "max_bytes_per_stream must be positive"
            )

        if self.max_total_bytes <= 0:
            raise ValueError(
                "max_total_bytes must be positive"
            )

        if self.max_line_length <= 0:
            raise ValueError(
                "max_line_length must be positive"
            )

        if self.max_streams <= 0:
            raise ValueError(
                "max_streams must be positive"
            )

        if (
            self.request_timeout_seconds
            <= 0
        ):
            raise ValueError(
                "request_timeout_seconds must be positive"
            )

        # Validate patterns during configuration construction.
        for pattern in (
            self.redact_patterns
        ):
            re.compile(pattern)


# ---------------------------------------------------------------------------
# Log models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLogLine:
    """One bounded container-log line."""

    line_number: int

    message: str

    timestamp: datetime | None = None

    truncated: bool = False


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesContainerLog:
    """One current or previous container-log stream."""

    log_id: str

    cluster_id: str

    namespace: str
    pod_name: str
    pod_uid: str | None

    container_name: str
    container_kind: KubernetesResourceKind

    previous: bool = False

    lines: tuple[
        KubernetesLogLine,
        ...
    ] = ()

    byte_count: int = 0
    original_byte_count: int | None = None

    line_count: int = 0

    truncated: bool = False

    requested_tail_lines: int | None = None
    requested_since_seconds: int | None = None

    collected_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda:
            MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "lines",
            tuple(self.lines),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(self.attributes)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLogsCollection:
    """Detailed bounded log collection."""

    cluster: KubernetesClusterIdentity

    logs: tuple[
        KubernetesContainerLog,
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
        default_factory=lambda:
            MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "logs",
            tuple(self.logs),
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
            MappingProxyType(
                dict(self.attributes)
            ),
        )


# ---------------------------------------------------------------------------
# Container references
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLogTarget:
    """One Pod/container log request target."""

    namespace: str

    pod_name: str
    pod_uid: str | None

    container_name: str

    container_kind: KubernetesResourceKind

    restart_count: int = 0


# ---------------------------------------------------------------------------
# Filtering
# ---------------------------------------------------------------------------

_SYSTEM_NAMESPACES = frozenset(
    {
        "kube-system",
        "kube-public",
        "kube-node-lease",
    }
)


def pod_logs_enabled(
    pod: KubernetesPod,
    config: KubernetesLogConfig,
) -> bool:
    """Return whether logs should be collected for a Pod."""

    if not config.enabled:
        return False

    if (
        not config.include_system_namespaces
        and pod.namespace
        in _SYSTEM_NAMESPACES
    ):
        return False

    if (
        config.include_namespaces
        and pod.namespace
        not in config.include_namespaces
    ):
        return False

    if (
        pod.namespace
        in config.exclude_namespaces
    ):
        return False

    qualified_name = (
        pod.namespace
        + "/"
        + pod.name
    )

    if (
        config.include_pods
        and pod.name
        not in config.include_pods
        and qualified_name
        not in config.include_pods
    ):
        return False

    if (
        pod.name in config.exclude_pods
        or qualified_name
        in config.exclude_pods
    ):
        return False

    return True


def log_targets(
    pods: Sequence[
        KubernetesPod
    ],
    *,
    config: KubernetesLogConfig,
) -> tuple[
    KubernetesLogTarget,
    ...
]:
    """Build bounded log targets from previously collected Pods."""

    output: list[
        KubernetesLogTarget
    ] = []

    for pod in pods:
        if not pod_logs_enabled(
            pod,
            config,
        ):
            continue

        categories = (
            (
                KubernetesResourceKind.CONTAINER,
                pod.container_statuses,
                config.include_regular_containers,
            ),
            (
                KubernetesResourceKind.INIT_CONTAINER,
                pod.init_container_statuses,
                config.include_init_containers,
            ),
            (
                KubernetesResourceKind.EPHEMERAL_CONTAINER,
                pod.ephemeral_container_statuses,
                config.include_ephemeral_containers,
            ),
        )

        for (
            kind,
            statuses,
            enabled,
        ) in categories:
            if not enabled:
                continue

            for status in statuses:
                output.append(
                    KubernetesLogTarget(
                        namespace=(
                            pod.namespace
                        ),
                        pod_name=pod.name,
                        pod_uid=pod.uid,
                        container_name=(
                            status.name
                        ),
                        container_kind=kind,
                        restart_count=(
                            status.restart_count
                        ),
                    )
                )

                if (
                    len(output)
                    >= config.max_streams
                ):
                    return tuple(output)

    return tuple(output)


# ---------------------------------------------------------------------------
# Redaction and parsing
# ---------------------------------------------------------------------------

def _redact(
    value: str,
    patterns: Sequence[str],
) -> str:
    """Apply caller-supplied redaction patterns."""

    selected = value

    for pattern in patterns:
        selected = re.sub(
            pattern,
            "[REDACTED]",
            selected,
        )

    return selected


def _parse_timestamped_line(
    value: str,
) -> tuple[
    datetime | None,
    str,
]:
    """
    Parse Kubernetes timestamps=true log format.

    Format:

        2026-03-20T14:00:05.123456789Z message
    """

    timestamp_text, separator, message = (
        value.partition(" ")
    )

    if not separator:
        return (
            None,
            value,
        )

    timestamp = (
        parse_kubernetes_timestamp(
            timestamp_text
        )
    )

    if timestamp is None:
        return (
            None,
            value,
        )

    return (
        timestamp,
        message,
    )


def parse_log_text(
    value: str | bytes,
    *,
    timestamps: bool,
    max_bytes: int,
    max_line_length: int,
    redact_patterns: Sequence[str] = (),
) -> tuple[
    tuple[
        KubernetesLogLine,
        ...
    ],
    int,
    int,
    bool,
]:
    """
    Parse and bound a Pod log response.

    Returns:

        lines,
        retained byte count,
        original byte count,
        stream truncated
    """

    if isinstance(
        value,
        bytes,
    ):
        original_bytes = value
    else:
        original_bytes = str(
            value
        ).encode(
            "utf-8",
            errors="replace",
        )

    original_byte_count = len(
        original_bytes
    )

    truncated = (
        original_byte_count
        > max_bytes
    )

    retained = original_bytes[
        :max_bytes
    ]

    # Do not emit a potentially partial UTF-8 code point.
    text = retained.decode(
        "utf-8",
        errors="ignore",
    )

    lines: list[
        KubernetesLogLine
    ] = []

    for index, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line_timestamp = None
        message = raw_line

        if timestamps:
            (
                line_timestamp,
                message,
            ) = _parse_timestamped_line(
                raw_line
            )

        message = _redact(
            message,
            redact_patterns,
        )

        encoded = message.encode(
            "utf-8",
            errors="replace",
        )

        line_truncated = (
            len(encoded)
            > max_line_length
        )

        if line_truncated:
            encoded = encoded[
                :max_line_length
            ]

            message = encoded.decode(
                "utf-8",
                errors="ignore",
            )

        lines.append(
            KubernetesLogLine(
                line_number=index,
                message=message,
                timestamp=(
                    line_timestamp
                ),
                truncated=(
                    line_truncated
                ),
            )
        )

    retained_byte_count = len(
        text.encode(
            "utf-8",
            errors="replace",
        )
    )

    return (
        tuple(lines),
        retained_byte_count,
        original_byte_count,
        truncated,
    )


# ---------------------------------------------------------------------------
# IDs
# ---------------------------------------------------------------------------

def log_id(
    cluster: KubernetesClusterIdentity,
    target: KubernetesLogTarget,
    *,
    previous: bool,
    collected_at: datetime,
) -> str:
    """Build stable log-stream collection identity."""

    value = "|".join(
        (
            cluster.cluster_id,
            target.namespace,
            target.pod_uid
            or target.pod_name,
            target.container_kind.value,
            target.container_name,
            (
                "previous"
                if previous
                else "current"
            ),
            collected_at.isoformat(),
        )
    )

    digest = hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:24]

    return (
        cluster.cluster_id
        + "/log/"
        + digest
    )


def target_resource_id(
    cluster: KubernetesClusterIdentity,
    target: KubernetesLogTarget,
) -> str:
    """Build container resource ID for the log target."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        target.namespace,
        target.pod_name,
        uid=target.pod_uid,
    )

    return container_resource_id(
        cluster_id=(
            cluster.cluster_id
        ),
        pod_resource_id_value=(
            pod_id
        ),
        container_name=(
            target.container_name
        ),
        container_kind=(
            target.container_kind
        ),
    )


# ---------------------------------------------------------------------------
# Client adapter
# ---------------------------------------------------------------------------

def _read_pod_log(
    client: KubernetesAPIClient,
    *,
    target: KubernetesLogTarget,
    previous: bool,
    config: KubernetesLogConfig,
) -> str | bytes:
    """
    Read one Pod log stream.

    KubernetesAPIClient should expose:

        read_pod_log(
            namespace=...,
            pod=...,
            container=...,
            previous=...,
            tail_lines=...,
            since_seconds=...,
            timestamps=...,
            timeout_seconds=...,
            limit_bytes=...,
        )

    The byte limit should preferably be enforced by the client while reading
    the HTTP body. parse_log_text applies the limit again defensively.
    """

    reader = getattr(
        client,
        "read_pod_log",
        None,
    )

    if reader is None:
        raise RuntimeError(
            "KubernetesAPIClient.read_pod_log "
            "is required by logs.py"
        )

    return reader(
        namespace=target.namespace,
        pod=target.pod_name,
        container=target.container_name,
        previous=previous,
        tail_lines=config.tail_lines,
        since_seconds=(
            config.since_seconds
        ),
        timestamps=(
            config.timestamps
        ),
        timeout_seconds=(
            config.request_timeout_seconds
        ),
        limit_bytes=(
            config.max_bytes_per_stream
        ),
    )


# ---------------------------------------------------------------------------
# Single-stream collection
# ---------------------------------------------------------------------------

def collect_log_stream(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    target: KubernetesLogTarget,
    previous: bool,
    config: KubernetesLogConfig,
) -> KubernetesContainerLog:
    """Collect one bounded log stream."""

    collected_at = utc_now()

    raw = _read_pod_log(
        client,
        target=target,
        previous=previous,
        config=config,
    )

    (
        lines,
        byte_count,
        original_byte_count,
        truncated,
    ) = parse_log_text(
        raw,
        timestamps=config.timestamps,
        max_bytes=(
            config.max_bytes_per_stream
        ),
        max_line_length=(
            config.max_line_length
        ),
        redact_patterns=(
            config.redact_patterns
        ),
    )

    return KubernetesContainerLog(
        log_id=log_id(
            cluster,
            target,
            previous=previous,
            collected_at=(
                collected_at
            ),
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        namespace=target.namespace,
        pod_name=target.pod_name,
        pod_uid=target.pod_uid,
        container_name=(
            target.container_name
        ),
        container_kind=(
            target.container_kind
        ),
        previous=previous,
        lines=lines,
        byte_count=byte_count,
        original_byte_count=(
            original_byte_count
        ),
        line_count=len(lines),
        truncated=truncated,
        requested_tail_lines=(
            config.tail_lines
        ),
        requested_since_seconds=(
            config.since_seconds
        ),
        collected_at=(
            collected_at
        ),
        attributes={
            "container_resource_id": (
                target_resource_id(
                    cluster,
                    target,
                )
            ),
            "restart_count": (
                target.restart_count
            ),
            "timestamps_requested": (
                config.timestamps
            ),
            "redaction_pattern_count": (
                len(
                    config.redact_patterns
                )
            ),
        },
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def log_metrics(
    cluster: KubernetesClusterIdentity,
    logs: Sequence[
        KubernetesContainerLog
    ],
    *,
    attempted_streams: int,
    failed_streams: int,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build bounded log-collection metrics."""

    observed_at = utc_now()

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    byte_count = sum(
        item.byte_count
        for item in logs
    )

    line_count = sum(
        item.line_count
        for item in logs
    )

    truncated_streams = sum(
        1
        for item in logs
        if item.truncated
    )

    previous_streams = sum(
        1
        for item in logs
        if item.previous
    )

    return (
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.streams"
            ),
            value=float(
                len(logs)
            ),
            unit="{stream}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.streams.attempted"
            ),
            value=float(
                attempted_streams
            ),
            unit="{stream}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.streams.failed"
            ),
            value=float(
                failed_streams
            ),
            unit="{stream}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.streams.truncated"
            ),
            value=float(
                truncated_streams
            ),
            unit="{stream}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.streams.previous"
            ),
            value=float(
                previous_streams
            ),
            unit="{stream}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.lines"
            ),
            value=float(
                line_count
            ),
            unit="{line}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.logs.bytes"
            ),
            value=float(
                byte_count
            ),
            unit="By",
            timestamp=observed_at,
        ),
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_logs_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    pods: Sequence[
        KubernetesPod
    ],
    config: KubernetesLogConfig | None = None,
) -> KubernetesLogsCollection:
    """Collect bounded current/previous Pod logs."""

    config = (
        config
        or KubernetesLogConfig()
    )

    observed_at = utc_now()

    if not config.enabled:
        return KubernetesLogsCollection(
            cluster=cluster,
            attributes={
                "enabled": False,
                "collection_complete": (
                    True
                ),
                "log_count": 0,
                "stream_count": 0,
                "byte_count": 0,
                "line_count": 0,
            },
        )

    targets = log_targets(
        pods,
        config=config,
    )

    logs: list[
        KubernetesContainerLog
    ] = []

    issues: list[
        KubernetesCollectorIssue
    ] = []

    attempted_streams = 0
    failed_streams = 0

    total_bytes = 0

    global_limit_reached = False

    failure_type_counts = Counter()

    for target in targets:
        if (
            total_bytes
            >= config.max_total_bytes
        ):
            global_limit_reached = True
            break

        streams = [
            False,
        ]

        if (
            config.include_previous
            and target.restart_count > 0
        ):
            streams.append(True)

        for previous in streams:
            if (
                attempted_streams
                >= config.max_streams
            ):
                global_limit_reached = True
                break

            if (
                total_bytes
                >= config.max_total_bytes
            ):
                global_limit_reached = True
                break

            attempted_streams += 1

            try:
                selected = (
                    collect_log_stream(
                        client=client,
                        cluster=cluster,
                        target=target,
                        previous=previous,
                        config=config,
                    )
                )

            except Exception as error:
                failed_streams += 1

                failure_type = (
                    type(error).__name__
                )

                failure_type_counts[
                    failure_type
                ] += 1

                # Do not retain arbitrary exception payloads here because HTTP
                # errors can include response details. Keep bounded type-level
                # diagnostic context only.
                issues.append(
                    KubernetesCollectorIssue(
                        domain=(
                            KubernetesDomain.LOG
                        ),
                        code=(
                            "pod_log_collection_failed"
                        ),
                        message=(
                            "Failed to collect "
                            + (
                                "previous"
                                if previous
                                else "current"
                            )
                            + " log stream for "
                            f"{target.namespace}/"
                            f"{target.pod_name}/"
                            f"{target.container_name}."
                        ),
                        severity=(
                            KubernetesIssueSeverity.INFO
                        ),
                        observed_at=(
                            observed_at
                        ),
                        retryable=True,
                        attributes={
                            "namespace": (
                                target.namespace
                            ),
                            "pod": (
                                target.pod_name
                            ),
                            "container": (
                                target.container_name
                            ),
                            "container_kind": (
                                target.container_kind.value
                            ),
                            "previous": (
                                previous
                            ),
                            "error_type": (
                                failure_type
                            ),
                        },
                    )
                )

                continue

            remaining = (
                config.max_total_bytes
                - total_bytes
            )

            if (
                selected.byte_count
                > remaining
            ):
                # Rebuild from the already parsed content so the global limit
                # remains absolute.
                serialized = "\n".join(
                    (
                        (
                            line.timestamp.isoformat()
                            + " "
                        )
                        if line.timestamp
                        is not None
                        else ""
                    )
                    + line.message
                    for line in selected.lines
                )

                (
                    bounded_lines,
                    byte_count,
                    original_byte_count,
                    _truncated,
                ) = parse_log_text(
                    serialized,
                    timestamps=(
                        config.timestamps
                    ),
                    max_bytes=remaining,
                    max_line_length=(
                        config.max_line_length
                    ),
                    redact_patterns=(),
                )

                selected = (
                    KubernetesContainerLog(
                        log_id=(
                            selected.log_id
                        ),
                        cluster_id=(
                            selected.cluster_id
                        ),
                        namespace=(
                            selected.namespace
                        ),
                        pod_name=(
                            selected.pod_name
                        ),
                        pod_uid=(
                            selected.pod_uid
                        ),
                        container_name=(
                            selected.container_name
                        ),
                        container_kind=(
                            selected.container_kind
                        ),
                        previous=(
                            selected.previous
                        ),
                        lines=(
                            bounded_lines
                        ),
                        byte_count=(
                            byte_count
                        ),
                        original_byte_count=(
                            selected.original_byte_count
                            or original_byte_count
                        ),
                        line_count=len(
                            bounded_lines
                        ),
                        truncated=True,
                        requested_tail_lines=(
                            selected.requested_tail_lines
                        ),
                        requested_since_seconds=(
                            selected.requested_since_seconds
                        ),
                        collected_at=(
                            selected.collected_at
                        ),
                        attributes={
                            **dict(
                                selected.attributes
                            ),
                            "global_byte_limit_applied": (
                                True
                            ),
                        },
                    )
                )

                global_limit_reached = True

            logs.append(selected)

            total_bytes += (
                selected.byte_count
            )

            if global_limit_reached:
                break

        if global_limit_reached:
            break

    if global_limit_reached:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.LOG
                ),
                code=(
                    "log_collection_limit_reached"
                ),
                message=(
                    "Kubernetes log collection stopped after "
                    "reaching a configured stream or byte limit."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=(
                    observed_at
                ),
                attributes={
                    "max_streams": (
                        config.max_streams
                    ),
                    "max_total_bytes": (
                        config.max_total_bytes
                    ),
                    "attempted_streams": (
                        attempted_streams
                    ),
                    "retained_bytes": (
                        total_bytes
                    ),
                },
            )
        )

    truncated_streams = sum(
        1
        for item in logs
        if item.truncated
    )

    previous_streams = sum(
        1
        for item in logs
        if item.previous
    )

    line_count = sum(
        item.line_count
        for item in logs
    )

    namespace_counts = Counter(
        item.namespace
        for item in logs
    )

    container_kind_counts = (
        Counter(
            item.container_kind.value
            for item in logs
        )
    )

    metrics = log_metrics(
        cluster,
        logs,
        attempted_streams=(
            attempted_streams
        ),
        failed_streams=(
            failed_streams
        ),
    )

    return KubernetesLogsCollection(
        cluster=cluster,
        logs=tuple(logs),
        metrics=metrics,
        issues=tuple(issues),
        attributes={
            "enabled": True,
            "target_count": (
                len(targets)
            ),
            "attempted_stream_count": (
                attempted_streams
            ),
            "stream_count": (
                len(logs)
            ),
            "current_stream_count": (
                len(logs)
                - previous_streams
            ),
            "previous_stream_count": (
                previous_streams
            ),
            "failed_stream_count": (
                failed_streams
            ),
            "truncated_stream_count": (
                truncated_streams
            ),
            "byte_count": (
                total_bytes
            ),
            "line_count": (
                line_count
            ),
            "global_limit_reached": (
                global_limit_reached
            ),
            "namespace_counts": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
            "container_kind_counts": dict(
                sorted(
                    container_kind_counts.items()
                )
            ),
            "failure_type_counts": dict(
                sorted(
                    failure_type_counts.items()
                )
            ),
            "tail_lines": (
                config.tail_lines
            ),
            "since_seconds": (
                config.since_seconds
            ),
            "max_bytes_per_stream": (
                config.max_bytes_per_stream
            ),
            "max_total_bytes": (
                config.max_total_bytes
            ),
            "max_line_length": (
                config.max_line_length
            ),
            "redaction_pattern_count": (
                len(
                    config.redact_patterns
                )
            ),
            "collection_complete": (
                not global_limit_reached
                and failed_streams == 0
            ),
        },
    )


# ---------------------------------------------------------------------------
# Common result
# ---------------------------------------------------------------------------

def collect_logs_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    pods: Sequence[
        KubernetesPod
    ],
    config: KubernetesLogConfig | None = None,
):
    """
    Collect logs plus the common metrics/issues contract.

    KubernetesCollectionResult intentionally does not carry raw application
    logs. Raw log records remain only on KubernetesLogsCollection.

    This prevents callers that request the common inventory contract from
    accidentally serializing potentially sensitive application logs.
    """

    from .schema import (
        KubernetesCollectionResult,
    )

    collected = collect_logs_domain(
        client=client,
        cluster=cluster,
        pods=pods,
        config=config,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.LOG,
        cluster=cluster,
        metrics=collected.metrics,
        issues=collected.issues,
        attributes={
            **dict(
                collected.attributes
            ),
            "raw_logs_excluded_from_common_result": (
                True
            ),
        },
        observed_at=utc_now(),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DEFAULT_MAX_BYTES_PER_STREAM",
    "DEFAULT_MAX_LINE_LENGTH",
    "DEFAULT_MAX_STREAMS",
    "DEFAULT_MAX_TOTAL_BYTES",
    "DEFAULT_REQUEST_TIMEOUT_SECONDS",
    "DEFAULT_SINCE_SECONDS",
    "DEFAULT_TAIL_LINES",
    "KubernetesContainerLog",
    "KubernetesLogConfig",
    "KubernetesLogLine",
    "KubernetesLogsCollection",
    "KubernetesLogTarget",
    "collect_log_stream",
    "collect_logs_domain",
    "collect_logs_result",
    "log_id",
    "log_metrics",
    "log_targets",
    "parse_log_text",
    "pod_logs_enabled",
    "target_resource_id",
]
