"""
Kubernetes workload controller collector.

Coverage:

- Deployments
- StatefulSets
- DaemonSets
- ReplicaSets
- ReplicationControllers
- Jobs
- CronJobs
- rollout, availability, completion, suspension, and failure state
- desired, current, ready, available, updated, and unavailable replicas
- label selectors
- Pod-template labels, annotations, containers, and scheduling metadata
- update strategies
- Job completion and failure policy
- CronJob schedules, concurrency policy, and last execution state
- owner references
- cluster, Namespace, and owner topology
- workload metrics
- RBAC-aware partial collection

Security boundary:

Pod-template environment values are not collected. Secret and ConfigMap
values are never collected. The collector retains only safe references such
as Secret/ConfigMap names and referenced key names.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .client import (
    KubernetesAPIClient,
    KubernetesDiscoveryResult,
    KubernetesListResult,
    object_metadata,
)
from .schema import (
    KubernetesAPIObservation,
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesCondition,
    KubernetesDomain,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesObjectReference,
    KubernetesRelationship,
    KubernetesRelationshipType,
    KubernetesResource,
    KubernetesResourceKind,
    KubernetesResourceScope,
    KubernetesState,
    cluster_resource_id,
    kubernetes_resource_id,
    namespace_resource_id,
    parse_kubernetes_timestamp,
    workload_state,
    utc_now,
)


# ---------------------------------------------------------------------------
# Supported workload APIs
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesWorkloadAPI:
    """One built-in workload API to collect."""

    group: str
    resource: str
    expected_kind: str
    normalized_kind: KubernetesResourceKind


WORKLOAD_APIS = (
    KubernetesWorkloadAPI(
        group="apps",
        resource="deployments",
        expected_kind="Deployment",
        normalized_kind=(
            KubernetesResourceKind.DEPLOYMENT
        ),
    ),
    KubernetesWorkloadAPI(
        group="apps",
        resource="statefulsets",
        expected_kind="StatefulSet",
        normalized_kind=(
            KubernetesResourceKind.STATEFULSET
        ),
    ),
    KubernetesWorkloadAPI(
        group="apps",
        resource="daemonsets",
        expected_kind="DaemonSet",
        normalized_kind=(
            KubernetesResourceKind.DAEMONSET
        ),
    ),
    KubernetesWorkloadAPI(
        group="apps",
        resource="replicasets",
        expected_kind="ReplicaSet",
        normalized_kind=(
            KubernetesResourceKind.REPLICASET
        ),
    ),
    KubernetesWorkloadAPI(
        group="",
        resource="replicationcontrollers",
        expected_kind=(
            "ReplicationController"
        ),
        normalized_kind=(
            KubernetesResourceKind.REPLICATION_CONTROLLER
        ),
    ),
    KubernetesWorkloadAPI(
        group="batch",
        resource="jobs",
        expected_kind="Job",
        normalized_kind=(
            KubernetesResourceKind.JOB
        ),
    ),
    KubernetesWorkloadAPI(
        group="batch",
        resource="cronjobs",
        expected_kind="CronJob",
        normalized_kind=(
            KubernetesResourceKind.CRONJOB
        ),
    ),
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesLabelSelector:
    """Normalized Kubernetes LabelSelector."""

    match_labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    match_expressions: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "match_labels",
            MappingProxyType(
                dict(self.match_labels)
            ),
        )

        object.__setattr__(
            self,
            "match_expressions",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.match_expressions
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesTemplateContainer:
    """Safe Pod-template container summary."""

    name: str
    image: str | None = None

    image_pull_policy: str | None = None

    command: tuple[str, ...] = ()
    arguments: tuple[str, ...] = ()

    environment_names: tuple[str, ...] = ()

    secret_references: tuple[str, ...] = ()
    config_map_references: tuple[str, ...] = ()

    requests: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    limits: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    privileged: bool | None = None
    allow_privilege_escalation: bool | None = None
    read_only_root_filesystem: bool | None = None

    run_as_user: int | None = None
    run_as_group: int | None = None
    run_as_non_root: bool | None = None

    capabilities_add: tuple[str, ...] = ()
    capabilities_drop: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in (
            "command",
            "arguments",
            "environment_names",
            "secret_references",
            "config_map_references",
            "capabilities_add",
            "capabilities_drop",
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


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesPodTemplate:
    """Safe normalized Pod template."""

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    service_account_name: str | None = None

    scheduler_name: str | None = None
    priority_class_name: str | None = None
    runtime_class_name: str | None = None

    node_name: str | None = None
    node_selector: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    host_network: bool = False
    host_pid: bool = False
    host_ipc: bool = False

    restart_policy: str | None = None
    dns_policy: str | None = None

    termination_grace_period_seconds: int | None = None

    containers: tuple[
        KubernetesTemplateContainer,
        ...
    ] = ()

    init_containers: tuple[
        KubernetesTemplateContainer,
        ...
    ] = ()

    volume_names: tuple[str, ...] = ()
    secret_references: tuple[str, ...] = ()
    config_map_references: tuple[str, ...] = ()
    pvc_references: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "labels",
            MappingProxyType(
                dict(self.labels)
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            MappingProxyType(
                dict(
                    self.annotations
                )
            ),
        )

        object.__setattr__(
            self,
            "node_selector",
            MappingProxyType(
                dict(
                    self.node_selector
                )
            ),
        )

        for name in (
            "containers",
            "init_containers",
            "volume_names",
            "secret_references",
            "config_map_references",
            "pvc_references",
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


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesWorkload:
    """One normalized workload controller."""

    api_version: str
    kubernetes_kind: str
    kind: KubernetesResourceKind

    name: str
    namespace: str
    uid: str | None

    state: KubernetesState

    selector: KubernetesLabelSelector | None = None
    template: KubernetesPodTemplate | None = None

    desired: int | None = None
    current: int | None = None
    ready: int | None = None
    available: int | None = None
    updated: int | None = None
    unavailable: int | None = None

    active: int | None = None
    succeeded: int | None = None
    failed: int | None = None

    observed_generation: int | None = None
    generation: int | None = None

    suspended: bool = False

    schedule: str | None = None
    time_zone: str | None = None
    concurrency_policy: str | None = None

    last_schedule_time: Any | None = None
    last_successful_time: Any | None = None

    strategy: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    conditions: tuple[
        KubernetesCondition,
        ...
    ] = ()

    owner_references: tuple[
        KubernetesObjectReference,
        ...
    ] = ()

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    creation_timestamp: Any | None = None
    deletion_timestamp: Any | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "strategy",
            MappingProxyType(
                dict(self.strategy)
            ),
        )

        object.__setattr__(
            self,
            "conditions",
            tuple(
                self.conditions
            ),
        )

        object.__setattr__(
            self,
            "owner_references",
            tuple(
                self.owner_references
            ),
        )

        object.__setattr__(
            self,
            "labels",
            MappingProxyType(
                dict(self.labels)
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            MappingProxyType(
                dict(
                    self.annotations
                )
            ),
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
class KubernetesWorkloadsCollection:
    """Detailed workloads-domain result."""

    cluster: KubernetesClusterIdentity

    workloads: tuple[
        KubernetesWorkload,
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

    api_observations: tuple[
        KubernetesAPIObservation,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "workloads",
            "resources",
            "relationships",
            "metrics",
            "issues",
            "api_observations",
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
                dict(self.attributes)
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
    """Return a list/tuple as a tuple."""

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

    return (
        selected
        if selected
        else None
    )


def _integer(
    value: Any,
) -> int | None:
    """Parse optional integer."""

    if isinstance(
        value,
        bool,
    ):
        return int(value)

    try:
        return (
            int(value)
            if value is not None
            else None
        )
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
    """Normalize string mapping."""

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


# ---------------------------------------------------------------------------
# Selectors
# ---------------------------------------------------------------------------

def parse_label_selector(
    value: Any,
) -> KubernetesLabelSelector | None:
    """Parse Kubernetes LabelSelector."""

    if not isinstance(
        value,
        Mapping,
    ):
        return None

    expressions: list[
        Mapping[str, Any]
    ] = []

    for item in _sequence(
        value.get(
            "matchExpressions"
        )
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        key = _text(
            item.get("key")
        )

        operator = _text(
            item.get("operator")
        )

        if (
            key is None
            or operator is None
        ):
            continue

        expressions.append(
            MappingProxyType(
                {
                    "key": key,
                    "operator": operator,
                    "values": tuple(
                        str(selected)
                        for selected
                        in _sequence(
                            item.get(
                                "values"
                            )
                        )
                        if selected is not None
                    ),
                }
            )
        )

    match_labels = (
        _string_mapping(
            value.get(
                "matchLabels"
            )
        )
    )

    if (
        not match_labels
        and not expressions
    ):
        return None

    return KubernetesLabelSelector(
        match_labels=match_labels,
        match_expressions=tuple(
            expressions
        ),
    )


# ---------------------------------------------------------------------------
# Conditions
# ---------------------------------------------------------------------------

def parse_workload_conditions(
    value: Any,
) -> tuple[
    KubernetesCondition,
    ...
]:
    """Parse workload status conditions."""

    output: list[
        KubernetesCondition
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        condition_type = _text(
            item.get("type")
        )

        status = _text(
            item.get("status")
        )

        if (
            condition_type is None
            or status is None
        ):
            continue

        output.append(
            KubernetesCondition(
                condition_type=(
                    condition_type
                ),
                status=status,
                reason=_text(
                    item.get("reason")
                ),
                message=_text(
                    item.get("message")
                ),
                observed_generation=(
                    _integer(
                        item.get(
                            "observedGeneration"
                        )
                    )
                ),
                last_transition_time=(
                    parse_kubernetes_timestamp(
                        item.get(
                            "lastTransitionTime"
                        )
                    )
                ),
                last_probe_time=(
                    parse_kubernetes_timestamp(
                        item.get(
                            "lastProbeTime"
                        )
                    )
                ),
            )
        )

    return tuple(output)


def _condition_true(
    conditions: Sequence[
        KubernetesCondition
    ],
    condition_type: str,
) -> bool:
    """Return whether a named condition is True."""

    return any(
        condition.condition_type
        == condition_type
        and condition.status.lower()
        == "true"
        for condition
        in conditions
    )


def _condition_false(
    conditions: Sequence[
        KubernetesCondition
    ],
    condition_type: str,
) -> bool:
    """Return whether a named condition is False."""

    return any(
        condition.condition_type
        == condition_type
        and condition.status.lower()
        == "false"
        for condition
        in conditions
    )


# ---------------------------------------------------------------------------
# Pod-template parsing
# ---------------------------------------------------------------------------

def _safe_command(
    value: Any,
) -> tuple[str, ...]:
    """Retain bounded command arguments."""

    return tuple(
        str(item)[:16_384]
        for item
        in _sequence(value)
        if item is not None
    )


def _environment_references(
    value: Any,
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
]:
    """
    Return environment names and Secret/ConfigMap references.

    Environment variable values are deliberately omitted.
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

        secret_key_ref = _mapping(
            value_from.get(
                "secretKeyRef"
            )
        )

        secret_name = _text(
            secret_key_ref.get("name")
        )

        if secret_name:
            secrets.add(secret_name)

        config_map_key_ref = _mapping(
            value_from.get(
                "configMapKeyRef"
            )
        )

        config_map_name = _text(
            config_map_key_ref.get(
                "name"
            )
        )

        if config_map_name:
            config_maps.add(
                config_map_name
            )

    return (
        tuple(sorted(names)),
        tuple(sorted(secrets)),
        tuple(
            sorted(config_maps)
        ),
    )


def _environment_source_references(
    value: Any,
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
]:
    """Parse envFrom Secret/ConfigMap names."""

    secrets: set[str] = set()
    config_maps: set[str] = set()

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        secret_ref = _mapping(
            item.get("secretRef")
        )

        secret_name = _text(
            secret_ref.get("name")
        )

        if secret_name:
            secrets.add(secret_name)

        config_ref = _mapping(
            item.get(
                "configMapRef"
            )
        )

        config_name = _text(
            config_ref.get("name")
        )

        if config_name:
            config_maps.add(
                config_name
            )

    return (
        tuple(sorted(secrets)),
        tuple(
            sorted(config_maps)
        ),
    )


def parse_template_container(
    value: Mapping[str, Any],
) -> KubernetesTemplateContainer | None:
    """Parse one safe Pod-template container."""

    name = _text(
        value.get("name")
    )

    if name is None:
        return None

    security_context = _mapping(
        value.get(
            "securityContext"
        )
    )

    capabilities = _mapping(
        security_context.get(
            "capabilities"
        )
    )

    env_names, env_secrets, env_configs = (
        _environment_references(
            value.get("env")
        )
    )

    from_secrets, from_configs = (
        _environment_source_references(
            value.get("envFrom")
        )
    )

    resources = _mapping(
        value.get("resources")
    )

    return KubernetesTemplateContainer(
        name=name,
        image=_text(
            value.get("image")
        ),
        image_pull_policy=_text(
            value.get(
                "imagePullPolicy"
            )
        ),
        command=_safe_command(
            value.get("command")
        ),
        arguments=_safe_command(
            value.get("args")
        ),
        environment_names=(
            env_names
        ),
        secret_references=tuple(
            sorted(
                set(env_secrets)
                | set(from_secrets)
            )
        ),
        config_map_references=tuple(
            sorted(
                set(env_configs)
                | set(from_configs)
            )
        ),
        requests=_string_mapping(
            resources.get(
                "requests"
            )
        ),
        limits=_string_mapping(
            resources.get(
                "limits"
            )
        ),
        privileged=_boolean(
            security_context.get(
                "privileged"
            )
        ),
        allow_privilege_escalation=(
            _boolean(
                security_context.get(
                    "allowPrivilegeEscalation"
                )
            )
        ),
        read_only_root_filesystem=(
            _boolean(
                security_context.get(
                    "readOnlyRootFilesystem"
                )
            )
        ),
        run_as_user=_integer(
            security_context.get(
                "runAsUser"
            )
        ),
        run_as_group=_integer(
            security_context.get(
                "runAsGroup"
            )
        ),
        run_as_non_root=_boolean(
            security_context.get(
                "runAsNonRoot"
            )
        ),
        capabilities_add=tuple(
            str(item)
            for item
            in _sequence(
                capabilities.get("add")
            )
            if item is not None
        ),
        capabilities_drop=tuple(
            str(item)
            for item
            in _sequence(
                capabilities.get("drop")
            )
            if item is not None
        ),
    )


def _volume_references(
    value: Any,
) -> tuple[
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
    tuple[str, ...],
]:
    """Parse volume names and safe external references."""

    volume_names: set[str] = set()
    secrets: set[str] = set()
    config_maps: set[str] = set()
    claims: set[str] = set()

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
            volume_names.add(name)

        secret = _mapping(
            item.get("secret")
        )

        secret_name = _text(
            secret.get(
                "secretName"
            )
        )

        if secret_name:
            secrets.add(secret_name)

        config_map = _mapping(
            item.get("configMap")
        )

        config_name = _text(
            config_map.get("name")
        )

        if config_name:
            config_maps.add(
                config_name
            )

        claim = _mapping(
            item.get(
                "persistentVolumeClaim"
            )
        )

        claim_name = _text(
            claim.get(
                "claimName"
            )
        )

        if claim_name:
            claims.add(claim_name)

        projected = _mapping(
            item.get("projected")
        )

        for source in _sequence(
            projected.get("sources")
        ):
            if not isinstance(
                source,
                Mapping,
            ):
                continue

            projected_secret = _mapping(
                source.get("secret")
            )

            projected_secret_name = (
                _text(
                    projected_secret.get(
                        "name"
                    )
                )
            )

            if projected_secret_name:
                secrets.add(
                    projected_secret_name
                )

            projected_config = _mapping(
                source.get(
                    "configMap"
                )
            )

            projected_config_name = (
                _text(
                    projected_config.get(
                        "name"
                    )
                )
            )

            if projected_config_name:
                config_maps.add(
                    projected_config_name
                )

    return (
        tuple(sorted(volume_names)),
        tuple(sorted(secrets)),
        tuple(
            sorted(config_maps)
        ),
        tuple(sorted(claims)),
    )


def parse_pod_template(
    value: Any,
) -> KubernetesPodTemplate | None:
    """Parse a workload Pod template safely."""

    if not isinstance(
        value,
        Mapping,
    ):
        return None

    metadata = _mapping(
        value.get("metadata")
    )

    spec = _mapping(
        value.get("spec")
    )

    containers: list[
        KubernetesTemplateContainer
    ] = []

    for item in _sequence(
        spec.get("containers")
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        selected = (
            parse_template_container(
                item
            )
        )

        if selected is not None:
            containers.append(
                selected
            )

    init_containers: list[
        KubernetesTemplateContainer
    ] = []

    for item in _sequence(
        spec.get(
            "initContainers"
        )
    ):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        selected = (
            parse_template_container(
                item
            )
        )

        if selected is not None:
            init_containers.append(
                selected
            )

    (
        volume_names,
        volume_secrets,
        volume_configs,
        volume_claims,
    ) = _volume_references(
        spec.get("volumes")
    )

    container_secrets = {
        reference
        for container
        in (
            *containers,
            *init_containers,
        )
        for reference
        in container.secret_references
    }

    container_configs = {
        reference
        for container
        in (
            *containers,
            *init_containers,
        )
        for reference
        in container.config_map_references
    }

    return KubernetesPodTemplate(
        labels=_string_mapping(
            metadata.get("labels")
        ),
        annotations=_string_mapping(
            metadata.get(
                "annotations"
            )
        ),
        service_account_name=_text(
            spec.get(
                "serviceAccountName"
            )
            or spec.get(
                "serviceAccount"
            )
        ),
        scheduler_name=_text(
            spec.get(
                "schedulerName"
            )
        ),
        priority_class_name=_text(
            spec.get(
                "priorityClassName"
            )
        ),
        runtime_class_name=_text(
            spec.get(
                "runtimeClassName"
            )
        ),
        node_name=_text(
            spec.get("nodeName")
        ),
        node_selector=_string_mapping(
            spec.get(
                "nodeSelector"
            )
        ),
        host_network=bool(
            spec.get(
                "hostNetwork",
                False,
            )
        ),
        host_pid=bool(
            spec.get(
                "hostPID",
                False,
            )
        ),
        host_ipc=bool(
            spec.get(
                "hostIPC",
                False,
            )
        ),
        restart_policy=_text(
            spec.get(
                "restartPolicy"
            )
        ),
        dns_policy=_text(
            spec.get("dnsPolicy")
        ),
        termination_grace_period_seconds=(
            _integer(
                spec.get(
                    "terminationGracePeriodSeconds"
                )
            )
        ),
        containers=tuple(containers),
        init_containers=tuple(
            init_containers
        ),
        volume_names=volume_names,
        secret_references=tuple(
            sorted(
                set(volume_secrets)
                | container_secrets
            )
        ),
        config_map_references=tuple(
            sorted(
                set(volume_configs)
                | container_configs
            )
        ),
        pvc_references=(
            volume_claims
        ),
    )


# ---------------------------------------------------------------------------
# Workload state
# ---------------------------------------------------------------------------

def _failed_condition(
    conditions: Sequence[
        KubernetesCondition
    ],
) -> bool:
    """Return whether failure conditions indicate a failed controller."""

    failure_types = {
        "Failed",
        "ReplicaFailure",
    }

    return any(
        (
            condition.condition_type
            in failure_types
            and condition.status.lower()
            == "true"
        )
        for condition
        in conditions
    )


def _workload_state(
    *,
    kind: KubernetesResourceKind,
    deleting: bool,
    suspended: bool,
    desired: int | None,
    ready: int | None,
    available: int | None,
    updated: int | None,
    active: int | None,
    succeeded: int | None,
    failed: int | None,
    conditions: Sequence[
        KubernetesCondition
    ],
) -> KubernetesState:
    """Normalize controller-specific operational state."""

    if deleting:
        return KubernetesState.DELETING

    if suspended:
        return KubernetesState.SUSPENDED

    if _failed_condition(
        conditions
    ):
        return KubernetesState.FAILED

    if kind == KubernetesResourceKind.JOB:
        if _condition_true(
            conditions,
            "Complete",
        ):
            return KubernetesState.COMPLETED

        if _condition_true(
            conditions,
            "Failed",
        ):
            return KubernetesState.FAILED

        if (
            failed is not None
            and failed > 0
            and not active
        ):
            return KubernetesState.FAILED

        if (
            succeeded is not None
            and desired is not None
            and succeeded >= desired
        ):
            return KubernetesState.COMPLETED

        if active:
            return KubernetesState.RUNNING

        return KubernetesState.PENDING

    if kind == KubernetesResourceKind.CRONJOB:
        if active:
            return KubernetesState.RUNNING

        return KubernetesState.ACTIVE

    return workload_state(
        desired=desired,
        ready=ready,
        available=available,
        updated=updated,
        deleting=deleting,
        suspended=suspended,
        failed=False,
    )


# ---------------------------------------------------------------------------
# Workload parsing
# ---------------------------------------------------------------------------

def _strategy(
    spec: Mapping[str, Any],
    *,
    kind: KubernetesResourceKind,
) -> Mapping[str, Any]:
    """Extract safe update strategy metadata."""

    if kind == KubernetesResourceKind.DEPLOYMENT:
        selected = _mapping(
            spec.get("strategy")
        )

    elif kind in {
        KubernetesResourceKind.STATEFULSET,
        KubernetesResourceKind.DAEMONSET,
    }:
        selected = _mapping(
            spec.get(
                "updateStrategy"
            )
        )

    else:
        selected = {}

    if not selected:
        return MappingProxyType({})

    output: dict[
        str,
        Any
    ] = {
        "type": _text(
            selected.get("type")
        ),
    }

    rolling = _mapping(
        selected.get(
            "rollingUpdate"
        )
    )

    if rolling:
        output[
            "rolling_update"
        ] = {
            "max_surge": _text(
                rolling.get(
                    "maxSurge"
                )
            ),
            "max_unavailable": (
                _text(
                    rolling.get(
                        "maxUnavailable"
                    )
                )
            ),
            "partition": _integer(
                rolling.get(
                    "partition"
                )
            ),
        }

    return MappingProxyType(
        output
    )


def _job_template_spec(
    spec: Mapping[str, Any],
) -> Mapping[str, Any]:
    """Return CronJob jobTemplate.spec when present."""

    job_template = _mapping(
        spec.get("jobTemplate")
    )

    return _mapping(
        job_template.get("spec")
    )


def workload_from_object(
    value: Mapping[str, Any],
    *,
    normalized_kind: KubernetesResourceKind,
    observed_at: Any | None = None,
) -> KubernetesWorkload | None:
    """Convert one workload API object."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if (
        metadata is None
        or metadata.namespace is None
    ):
        return None

    api_version = (
        _text(
            value.get(
                "apiVersion"
            )
        )
        or "v1"
    )

    kubernetes_kind = (
        _text(
            value.get("kind")
        )
        or normalized_kind.value
    )

    spec = _mapping(
        value.get("spec")
    )

    status = _mapping(
        value.get("status")
    )

    template_spec_source = spec

    if (
        normalized_kind
        == KubernetesResourceKind.CRONJOB
    ):
        template_spec_source = (
            _job_template_spec(
                spec
            )
        )

    selector = parse_label_selector(
        spec.get("selector")
        or template_spec_source.get(
            "selector"
        )
    )

    template = parse_pod_template(
        template_spec_source.get(
            "template"
        )
    )

    conditions = (
        parse_workload_conditions(
            status.get("conditions")
        )
    )

    suspended = bool(
        spec.get(
            "suspend",
            False,
        )
    )

    desired: int | None = None
    current: int | None = None
    ready: int | None = None
    available: int | None = None
    updated: int | None = None
    unavailable: int | None = None

    active = _integer(
        status.get("active")
    )

    succeeded = _integer(
        status.get("succeeded")
    )

    failed = _integer(
        status.get("failed")
    )

    if normalized_kind in {
        KubernetesResourceKind.DEPLOYMENT,
        KubernetesResourceKind.STATEFULSET,
        KubernetesResourceKind.REPLICASET,
        KubernetesResourceKind.REPLICATION_CONTROLLER,
    }:
        desired = _integer(
            spec.get("replicas")
        )

        if desired is None:
            desired = 1

        current = _integer(
            status.get("replicas")
            or status.get(
                "currentReplicas"
            )
        )

        ready = _integer(
            status.get(
                "readyReplicas"
            )
        )

        available = _integer(
            status.get(
                "availableReplicas"
            )
        )

        updated = _integer(
            status.get(
                "updatedReplicas"
            )
        )

        unavailable = _integer(
            status.get(
                "unavailableReplicas"
            )
        )

    elif (
        normalized_kind
        == KubernetesResourceKind.DAEMONSET
    ):
        desired = _integer(
            status.get(
                "desiredNumberScheduled"
            )
        )

        current = _integer(
            status.get(
                "currentNumberScheduled"
            )
        )

        ready = _integer(
            status.get(
                "numberReady"
            )
        )

        available = _integer(
            status.get(
                "numberAvailable"
            )
        )

        updated = _integer(
            status.get(
                "updatedNumberScheduled"
            )
        )

        unavailable = _integer(
            status.get(
                "numberUnavailable"
            )
        )

    elif normalized_kind == KubernetesResourceKind.JOB:
        desired = _integer(
            spec.get("completions")
        )

        if desired is None:
            desired = 1

        current = active
        ready = _integer(
            status.get("ready")
        )

    elif normalized_kind == KubernetesResourceKind.CRONJOB:
        active_references = _sequence(
            status.get("active")
        )

        active = len(
            active_references
        )

    state = _workload_state(
        kind=normalized_kind,
        deleting=(
            metadata.deletion_timestamp
            is not None
        ),
        suspended=suspended,
        desired=desired,
        ready=ready,
        available=available,
        updated=updated,
        active=active,
        succeeded=succeeded,
        failed=failed,
        conditions=conditions,
    )

    attributes: dict[
        str,
        Any
    ] = {}

    if normalized_kind == KubernetesResourceKind.JOB:
        attributes.update(
            {
                "parallelism": _integer(
                    spec.get(
                        "parallelism"
                    )
                ),
                "completions": _integer(
                    spec.get(
                        "completions"
                    )
                ),
                "backoff_limit": _integer(
                    spec.get(
                        "backoffLimit"
                    )
                ),
                "active_deadline_seconds": _integer(
                    spec.get(
                        "activeDeadlineSeconds"
                    )
                ),
                "ttl_seconds_after_finished": _integer(
                    spec.get(
                        "ttlSecondsAfterFinished"
                    )
                ),
                "completion_mode": _text(
                    spec.get(
                        "completionMode"
                    )
                ),
                "manual_selector": _boolean(
                    spec.get(
                        "manualSelector"
                    )
                ),
                "start_time": (
                    parse_kubernetes_timestamp(
                        status.get(
                            "startTime"
                        )
                    )
                ),
                "completion_time": (
                    parse_kubernetes_timestamp(
                        status.get(
                            "completionTime"
                        )
                    )
                ),
                "completed_indexes": _text(
                    status.get(
                        "completedIndexes"
                    )
                ),
                "failed_indexes": _text(
                    status.get(
                        "failedIndexes"
                    )
                ),
            }
        )

    elif normalized_kind == KubernetesResourceKind.CRONJOB:
        attributes.update(
            {
                "successful_jobs_history_limit": _integer(
                    spec.get(
                        "successfulJobsHistoryLimit"
                    )
                ),
                "failed_jobs_history_limit": _integer(
                    spec.get(
                        "failedJobsHistoryLimit"
                    )
                ),
                "starting_deadline_seconds": _integer(
                    spec.get(
                        "startingDeadlineSeconds"
                    )
                ),
                "active_jobs": tuple(
                    {
                        "api_version": _text(
                            item.get(
                                "apiVersion"
                            )
                        ),
                        "kind": _text(
                            item.get("kind")
                        ),
                        "name": _text(
                            item.get("name")
                        ),
                        "uid": _text(
                            item.get("uid")
                        ),
                    }
                    for item
                    in _sequence(
                        status.get(
                            "active"
                        )
                    )
                    if isinstance(
                        item,
                        Mapping,
                    )
                ),
            }
        )

    elif normalized_kind == KubernetesResourceKind.STATEFULSET:
        attributes.update(
            {
                "service_name": _text(
                    spec.get(
                        "serviceName"
                    )
                ),
                "pod_management_policy": _text(
                    spec.get(
                        "podManagementPolicy"
                    )
                ),
                "min_ready_seconds": _integer(
                    spec.get(
                        "minReadySeconds"
                    )
                ),
                "persistent_volume_claim_template_names": tuple(
                    name
                    for item
                    in _sequence(
                        spec.get(
                            "volumeClaimTemplates"
                        )
                    )
                    if isinstance(
                        item,
                        Mapping,
                    )
                    and (
                        name := _text(
                            _mapping(
                                item.get(
                                    "metadata"
                                )
                            ).get(
                                "name"
                            )
                        )
                    )
                ),
            }
        )

    elif normalized_kind == KubernetesResourceKind.DEPLOYMENT:
        attributes.update(
            {
                "min_ready_seconds": _integer(
                    spec.get(
                        "minReadySeconds"
                    )
                ),
                "progress_deadline_seconds": _integer(
                    spec.get(
                        "progressDeadlineSeconds"
                    )
                ),
                "revision_history_limit": _integer(
                    spec.get(
                        "revisionHistoryLimit"
                    )
                ),
            }
        )

    elif normalized_kind == KubernetesResourceKind.DAEMONSET:
        attributes.update(
            {
                "min_ready_seconds": _integer(
                    spec.get(
                        "minReadySeconds"
                    )
                ),
                "revision_history_limit": _integer(
                    spec.get(
                        "revisionHistoryLimit"
                    )
                ),
                "number_misscheduled": _integer(
                    status.get(
                        "numberMisscheduled"
                    )
                ),
            }
        )

    return KubernetesWorkload(
        api_version=api_version,
        kubernetes_kind=(
            kubernetes_kind
        ),
        kind=normalized_kind,
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        state=state,
        selector=selector,
        template=template,
        desired=desired,
        current=current,
        ready=ready,
        available=available,
        updated=updated,
        unavailable=unavailable,
        active=active,
        succeeded=succeeded,
        failed=failed,
        observed_generation=(
            _integer(
                status.get(
                    "observedGeneration"
                )
            )
        ),
        generation=(
            metadata.generation
        ),
        suspended=suspended,
        schedule=_text(
            spec.get("schedule")
        ),
        time_zone=_text(
            spec.get("timeZone")
        ),
        concurrency_policy=_text(
            spec.get(
                "concurrencyPolicy"
            )
        ),
        last_schedule_time=(
            parse_kubernetes_timestamp(
                status.get(
                    "lastScheduleTime"
                )
            )
        ),
        last_successful_time=(
            parse_kubernetes_timestamp(
                status.get(
                    "lastSuccessfulTime"
                )
            )
        ),
        strategy=_strategy(
            spec,
            kind=normalized_kind,
        ),
        conditions=conditions,
        owner_references=(
            metadata.owner_references
        ),
        labels=metadata.labels,
        annotations=metadata.annotations,
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        attributes=attributes,
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def workload_resource_id(
    cluster_id: str,
    workload: KubernetesWorkload,
) -> str:
    """Build canonical workload resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            workload.api_version
        ),
        kind=(
            workload.kubernetes_kind
        ),
        namespace=(
            workload.namespace
        ),
        name=workload.name,
        uid=workload.uid,
    )


def _selector_attributes(
    selector: KubernetesLabelSelector | None,
) -> Mapping[str, Any] | None:
    """Convert selector to resource attributes."""

    if selector is None:
        return None

    return MappingProxyType(
        {
            "match_labels": dict(
                selector.match_labels
            ),
            "match_expressions": tuple(
                dict(item)
                for item
                in selector.match_expressions
            ),
        }
    )


def _container_attributes(
    container: KubernetesTemplateContainer,
) -> Mapping[str, Any]:
    """Convert safe template container to resource attributes."""

    return MappingProxyType(
        {
            "name": container.name,
            "image": container.image,
            "image_pull_policy": (
                container.image_pull_policy
            ),
            "command": (
                container.command
            ),
            "arguments": (
                container.arguments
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
            "requests": dict(
                container.requests
            ),
            "limits": dict(
                container.limits
            ),
            "privileged": (
                container.privileged
            ),
            "allow_privilege_escalation": (
                container.allow_privilege_escalation
            ),
            "read_only_root_filesystem": (
                container.read_only_root_filesystem
            ),
            "run_as_user": (
                container.run_as_user
            ),
            "run_as_group": (
                container.run_as_group
            ),
            "run_as_non_root": (
                container.run_as_non_root
            ),
            "capabilities_add": (
                container.capabilities_add
            ),
            "capabilities_drop": (
                container.capabilities_drop
            ),
        }
    )


def _template_attributes(
    template: KubernetesPodTemplate | None,
) -> Mapping[str, Any] | None:
    """Convert Pod template to safe attributes."""

    if template is None:
        return None

    return MappingProxyType(
        {
            "labels": dict(
                template.labels
            ),
            "annotations": dict(
                template.annotations
            ),
            "service_account_name": (
                template.service_account_name
            ),
            "scheduler_name": (
                template.scheduler_name
            ),
            "priority_class_name": (
                template.priority_class_name
            ),
            "runtime_class_name": (
                template.runtime_class_name
            ),
            "node_name": (
                template.node_name
            ),
            "node_selector": dict(
                template.node_selector
            ),
            "host_network": (
                template.host_network
            ),
            "host_pid": template.host_pid,
            "host_ipc": template.host_ipc,
            "restart_policy": (
                template.restart_policy
            ),
            "dns_policy": (
                template.dns_policy
            ),
            "termination_grace_period_seconds": (
                template.termination_grace_period_seconds
            ),
            "containers": tuple(
                dict(
                    _container_attributes(
                        container
                    )
                )
                for container
                in template.containers
            ),
            "init_containers": tuple(
                dict(
                    _container_attributes(
                        container
                    )
                )
                for container
                in template.init_containers
            ),
            "volume_names": (
                template.volume_names
            ),
            "secret_references": (
                template.secret_references
            ),
            "config_map_references": (
                template.config_map_references
            ),
            "pvc_references": (
                template.pvc_references
            ),
        }
    )


def workload_resource(
    cluster: KubernetesClusterIdentity,
    workload: KubernetesWorkload,
) -> KubernetesResource:
    """Build normalized workload resource."""

    return KubernetesResource(
        resource_id=(
            workload_resource_id(
                cluster.cluster_id,
                workload,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=workload.kind,
        name=workload.name,
        namespace=workload.namespace,
        uid=workload.uid,
        api_version=(
            workload.api_version
        ),
        kubernetes_kind=(
            workload.kubernetes_kind
        ),
        state=workload.state,
        generation=(
            workload.generation
        ),
        observed_generation=(
            workload.observed_generation
        ),
        creation_timestamp=(
            workload.creation_timestamp
        ),
        deletion_timestamp=(
            workload.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                workload.namespace,
            )
        ),
        conditions=(
            workload.conditions
        ),
        owner_references=(
            workload.owner_references
        ),
        labels=workload.labels,
        annotations=(
            workload.annotations
        ),
        attributes={
            "desired": workload.desired,
            "current": workload.current,
            "ready": workload.ready,
            "available": (
                workload.available
            ),
            "updated": workload.updated,
            "unavailable": (
                workload.unavailable
            ),
            "active": workload.active,
            "succeeded": (
                workload.succeeded
            ),
            "failed": workload.failed,
            "suspended": (
                workload.suspended
            ),
            "schedule": (
                workload.schedule
            ),
            "time_zone": (
                workload.time_zone
            ),
            "concurrency_policy": (
                workload.concurrency_policy
            ),
            "last_schedule_time": (
                workload.last_schedule_time
            ),
            "last_successful_time": (
                workload.last_successful_time
            ),
            "strategy": dict(
                workload.strategy
            ),
            "selector": (
                dict(
                    _selector_attributes(
                        workload.selector
                    )
                )
                if workload.selector
                is not None
                else None
            ),
            "template": (
                dict(
                    _template_attributes(
                        workload.template
                    )
                )
                if workload.template
                is not None
                else None
            ),
            **dict(
                workload.attributes
            ),
        },
        observed_at=(
            workload.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Owner relationships
# ---------------------------------------------------------------------------

def owner_resource_id(
    cluster_id: str,
    namespace: str,
    owner: KubernetesObjectReference,
) -> str:
    """Build canonical/fallback owner resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            owner.api_version
        ),
        kind=owner.kind,
        namespace=namespace,
        name=owner.name,
        uid=owner.uid,
    )


def workload_relationships(
    cluster: KubernetesClusterIdentity,
    workload: KubernetesWorkload,
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build Namespace and owner relationships."""

    observed_at = (
        workload.observed_at
    )

    resource_id = (
        workload_resource_id(
            cluster.cluster_id,
            workload,
        )
    )

    output: list[
        KubernetesRelationship
    ] = [
        KubernetesRelationship(
            source_resource_id=(
                namespace_resource_id(
                    cluster.cluster_id,
                    workload.namespace,
                )
            ),
            target_resource_id=(
                resource_id
            ),
            relationship=(
                KubernetesRelationshipType.CONTAINS
            ),
            cluster_id=(
                cluster.cluster_id
            ),
            observed_at=(
                observed_at
            ),
        )
    ]

    for owner in (
        workload.owner_references
    ):
        owner_id = owner_resource_id(
            cluster.cluster_id,
            workload.namespace,
            owner,
        )

        output.extend(
            (
                KubernetesRelationship(
                    source_resource_id=(
                        owner_id
                    ),
                    target_resource_id=(
                        resource_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.OWNS
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        observed_at
                    ),
                    attributes={
                        "controller": (
                            owner.controller
                        ),
                        "block_owner_deletion": (
                            owner.block_owner_deletion
                        ),
                    },
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        owner_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.OWNED_BY
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        observed_at
                    ),
                    attributes={
                        "controller": (
                            owner.controller
                        ),
                    },
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def workload_metrics(
    cluster: KubernetesClusterIdentity,
    workload: KubernetesWorkload,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build workload replica and status metrics."""

    resource_id = (
        workload_resource_id(
            cluster.cluster_id,
            workload,
        )
    )

    dimensions = {
        "kubernetes.namespace.name": (
            workload.namespace
        ),
        "kubernetes.workload.name": (
            workload.name
        ),
        "kubernetes.workload.kind": (
            workload.kubernetes_kind
        ),
    }

    values = (
        (
            "desired",
            workload.desired,
            "{replica}",
        ),
        (
            "current",
            workload.current,
            "{replica}",
        ),
        (
            "ready",
            workload.ready,
            "{replica}",
        ),
        (
            "available",
            workload.available,
            "{replica}",
        ),
        (
            "updated",
            workload.updated,
            "{replica}",
        ),
        (
            "unavailable",
            workload.unavailable,
            "{replica}",
        ),
        (
            "active",
            workload.active,
            "{job}",
        ),
        (
            "succeeded",
            workload.succeeded,
            "{pod}",
        ),
        (
            "failed",
            workload.failed,
            "{pod}",
        ),
    )

    output: list[
        KubernetesMetric
    ] = []

    for suffix, value, unit in values:
        if value is None:
            continue

        output.append(
            KubernetesMetric(
                resource_id=(
                    resource_id
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workload."
                    + suffix
                ),
                value=float(value),
                unit=unit,
                timestamp=(
                    workload.observed_at
                ),
                dimensions=dimensions,
            )
        )

    if (
        workload.desired is not None
        and workload.desired > 0
        and workload.ready is not None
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
                    "kubernetes.workload.ready_ratio"
                ),
                value=(
                    workload.ready
                    / workload.desired
                    * 100.0
                ),
                unit="%",
                timestamp=(
                    workload.observed_at
                ),
                dimensions=dimensions,
            )
        )

    output.extend(
        (
            KubernetesMetric(
                resource_id=(
                    resource_id
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workload.suspended"
                ),
                value=(
                    1.0
                    if workload.suspended
                    else 0.0
                ),
                unit="1",
                timestamp=(
                    workload.observed_at
                ),
                dimensions=dimensions,
            ),
            KubernetesMetric(
                resource_id=(
                    resource_id
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workload.healthy"
                ),
                value=(
                    1.0
                    if workload.state
                    in {
                        KubernetesState.ACTIVE,
                        KubernetesState.AVAILABLE,
                        KubernetesState.COMPLETED,
                    }
                    else 0.0
                ),
                unit="1",
                timestamp=(
                    workload.observed_at
                ),
                dimensions=dimensions,
            ),
        )
    )

    return tuple(output)


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

def _collect_workload_api(
    *,
    client: KubernetesAPIClient,
    discovery: KubernetesDiscoveryResult,
    api: KubernetesWorkloadAPI,
) -> KubernetesListResult | None:
    """Collect one optional workload API."""

    gvr = discovery.preferred(
        group=api.group,
        resource=api.resource,
    )

    if gvr is None:
        return None

    return client.list_resources(
        gvr,
        domain=(
            KubernetesDomain.WORKLOAD
        ),
    )


def collect_workloads_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesWorkloadsCollection:
    """Collect built-in Kubernetes workload controllers."""

    observed_at = utc_now()

    workloads: list[
        KubernetesWorkload
    ] = []

    issues: list[
        KubernetesCollectorIssue
    ] = []

    observations: list[
        KubernetesAPIObservation
    ] = []

    collection_complete = True

    resource_versions: dict[
        str,
        str | None
    ] = {}

    discovered_api_count = 0

    for api in WORKLOAD_APIS:
        result = _collect_workload_api(
            client=client,
            discovery=discovery,
            api=api,
        )

        if result is None:
            issues.append(
                KubernetesCollectorIssue(
                    domain=(
                        KubernetesDomain.WORKLOAD
                    ),
                    code=(
                        api.resource
                        + "_api_not_discovered"
                    ),
                    message=(
                        f"The Kubernetes "
                        f"{api.expected_kind} API "
                        "was not present in API "
                        "discovery."
                    ),
                    severity=(
                        KubernetesIssueSeverity.INFO
                    ),
                    observed_at=(
                        observed_at
                    ),
                    api_group=api.group,
                    api_resource=(
                        api.resource
                    ),
                )
            )
            continue

        discovered_api_count += 1

        collection_complete = (
            collection_complete
            and result.complete
        )

        issues.extend(
            result.issues
        )

        observations.extend(
            result.observations
        )

        resource_versions[
            (
                api.group
                + "/"
                + api.resource
            )
        ] = (
            result.metadata.resource_version
        )

        for item in result.items:
            workload = (
                workload_from_object(
                    item,
                    normalized_kind=(
                        api.normalized_kind
                    ),
                    observed_at=(
                        observed_at
                    ),
                )
            )

            if workload is not None:
                workloads.append(
                    workload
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

    for workload in workloads:
        resources.append(
            workload_resource(
                cluster,
                workload,
            )
        )

        relationships.extend(
            workload_relationships(
                cluster,
                workload,
            )
        )

        metrics.extend(
            workload_metrics(
                cluster,
                workload,
            )
        )

    kind_counts = Counter(
        workload.kubernetes_kind
        for workload
        in workloads
    )

    state_counts = Counter(
        workload.state.value
        for workload
        in workloads
    )

    namespace_counts = Counter(
        workload.namespace
        for workload
        in workloads
    )

    unhealthy = tuple(
        workload
        for workload
        in workloads
        if workload.state
        in {
            KubernetesState.DEGRADED,
            KubernetesState.UNAVAILABLE,
            KubernetesState.FAILED,
            KubernetesState.ERROR,
        }
    )

    suspended = tuple(
        workload
        for workload
        in workloads
        if workload.suspended
    )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    metrics.extend(
        (
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workloads"
                ),
                value=float(
                    len(workloads)
                ),
                unit="{workload}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workloads.unhealthy"
                ),
                value=float(
                    len(unhealthy)
                ),
                unit="{workload}",
                timestamp=observed_at,
            ),
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workloads.suspended"
                ),
                value=float(
                    len(suspended)
                ),
                unit="{workload}",
                timestamp=observed_at,
            ),
        )
    )

    for kind, count in sorted(
        kind_counts.items()
    ):
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workloads.by_kind"
                ),
                value=float(count),
                unit="{workload}",
                timestamp=observed_at,
                dimensions={
                    "kubernetes.workload.kind": (
                        kind
                    ),
                },
            )
        )

    for state, count in sorted(
        state_counts.items()
    ):
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.workloads.by_state"
                ),
                value=float(count),
                unit="{workload}",
                timestamp=observed_at,
                dimensions={
                    "kubernetes.workload.state": (
                        state
                    ),
                },
            )
        )

    if unhealthy:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.WORKLOAD
                ),
                code=(
                    "workloads_unhealthy"
                ),
                message=(
                    f"{len(unhealthy)} Kubernetes "
                    "workload(s) are unavailable "
                    "or failed."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(unhealthy),
                    "workloads": tuple(
                        {
                            "namespace": (
                                workload.namespace
                            ),
                            "kind": (
                                workload.kubernetes_kind
                            ),
                            "name": (
                                workload.name
                            ),
                            "state": (
                                workload.state.value
                            ),
                        }
                        for workload
                        in unhealthy[:1000]
                    ),
                },
            )
        )

    generation_lag = tuple(
        workload
        for workload
        in workloads
        if (
            workload.generation
            is not None
            and workload.observed_generation
            is not None
            and workload.observed_generation
            < workload.generation
        )
    )

    if generation_lag:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.WORKLOAD
                ),
                code=(
                    "workload_generation_not_observed"
                ),
                message=(
                    f"{len(generation_lag)} workload "
                    "controller(s) have not observed "
                    "their latest generation."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "count": (
                        len(generation_lag)
                    ),
                    "workloads": tuple(
                        {
                            "namespace": (
                                workload.namespace
                            ),
                            "kind": (
                                workload.kubernetes_kind
                            ),
                            "name": (
                                workload.name
                            ),
                            "generation": (
                                workload.generation
                            ),
                            "observed_generation": (
                                workload.observed_generation
                            ),
                        }
                        for workload
                        in generation_lag[:1000]
                    ),
                },
            )
        )

    return KubernetesWorkloadsCollection(
        cluster=cluster,
        workloads=tuple(
            workloads
        ),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "workload_count": (
                len(workloads)
            ),
            "unhealthy_workload_count": (
                len(unhealthy)
            ),
            "suspended_workload_count": (
                len(suspended)
            ),
            "generation_lag_count": (
                len(generation_lag)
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
            "namespace_counts": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
            "discovered_api_count": (
                discovered_api_count
            ),
            "expected_api_count": (
                len(WORKLOAD_APIS)
            ),
            "collection_complete": (
                collection_complete
            ),
            "resource_versions": (
                resource_versions
            ),
        },
    )


def collect_workloads_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect workloads through the common result contract."""

    collected = (
        collect_workloads_domain(
            client=client,
            cluster=cluster,
            discovery=discovery,
        )
    )

    return KubernetesCollectionResult(
        domain=(
            KubernetesDomain.WORKLOAD
        ),
        cluster=cluster,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
        metrics=collected.metrics,
        issues=collected.issues,
        api_observations=(
            collected.api_observations
        ),
        attributes=(
            collected.attributes
        ),
        observed_at=utc_now(),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KubernetesLabelSelector",
    "KubernetesPodTemplate",
    "KubernetesTemplateContainer",
    "KubernetesWorkload",
    "KubernetesWorkloadAPI",
    "KubernetesWorkloadsCollection",
    "WORKLOAD_APIS",
    "collect_workloads_domain",
    "collect_workloads_result",
    "owner_resource_id",
    "parse_label_selector",
    "parse_pod_template",
    "parse_template_container",
    "parse_workload_conditions",
    "workload_from_object",
    "workload_metrics",
    "workload_relationships",
    "workload_resource",
    "workload_resource_id",
]
