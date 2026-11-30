"""
Kubernetes security posture consolidation.

This module performs no Kubernetes API requests. It evaluates evidence already
collected by:

- namespaces.py
- pods.py
- containers.py
- services.py
- networking.py
- storage.py
- rbac.py

Coverage:

- Pod Security Admission namespace posture
- host network, PID, and IPC namespace sharing
- hostPath volumes
- privileged and Windows HostProcess containers
- privilege escalation
- root execution and runAsNonRoot posture
- Linux capabilities
- seccomp, AppArmor, and SELinux posture
- read-only root filesystems
- missing CPU and memory requests/limits
- ServiceAccount token automount
- risky RBAC roles and effective binding paths
- externally exposed Services and Ingresses
- NetworkPolicy coverage
- unsafe storage posture
- normalized security observations and metrics

Important semantic boundary:

A risky configuration is reported as evidence, not proof of compromise.
RBAC observations distinguish powerful role definitions from effective grant
paths created by RoleBindings and ClusterRoleBindings.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from .containers import (
    KubernetesContainer,
)
from .namespaces import (
    KubernetesNamespace,
)
from .networking import (
    KubernetesIngress,
    KubernetesNetworkPolicy,
)
from .pods import (
    KubernetesPod,
)
from .rbac import (
    KubernetesRBACBinding,
    KubernetesRBACRole,
    role_risk_flags,
)
from .schema import (
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesDomain,
    KubernetesMetric,
    KubernetesSecurityObservation,
    KubernetesSecuritySeverity,
    cluster_resource_id,
    kubernetes_resource_id,
    namespace_resource_id,
    pod_resource_id,
    utc_now,
)
from .services import (
    KubernetesService,
    service_resource_id,
)
from .storage import (
    KubernetesPersistentVolume,
    KubernetesStorageClass,
    persistent_volume_resource_id,
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesSecurityConfig:
    """Security evaluation behavior."""

    system_namespaces: frozenset[str] = frozenset(
        {
            "kube-system",
            "kube-public",
            "kube-node-lease",
        }
    )

    trusted_host_path_prefixes: tuple[str, ...] = ()

    report_missing_cpu_request: bool = True
    report_missing_memory_request: bool = True
    report_missing_cpu_limit: bool = True
    report_missing_memory_limit: bool = True

    report_read_only_root_filesystem: bool = False

    max_evidence_items: int = 1000

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "system_namespaces",
            frozenset(
                self.system_namespaces
            ),
        )

        object.__setattr__(
            self,
            "trusted_host_path_prefixes",
            tuple(
                prefix.rstrip("/")
                for prefix
                in self.trusted_host_path_prefixes
                if prefix
            ),
        )

        if self.max_evidence_items <= 0:
            raise ValueError(
                "max_evidence_items must be positive"
            )


# ---------------------------------------------------------------------------
# Result model
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesSecurityCollection:
    """Consolidated Kubernetes security posture."""

    cluster: KubernetesClusterIdentity

    security: tuple[
        KubernetesSecurityObservation,
        ...
    ] = ()

    metrics: tuple[
        KubernetesMetric,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "security",
            tuple(self.security),
        )

        object.__setattr__(
            self,
            "metrics",
            tuple(self.metrics),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(self.attributes)
            ),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _observation_id(
    cluster_id: str,
    control: str,
    resource_id: str | None,
) -> str:
    """Build deterministic observation identity."""

    value = "|".join(
        (
            cluster_id,
            control,
            resource_id or "",
        )
    )

    digest = hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:24]

    return (
        cluster_id
        + "/security/"
        + control
        + "/"
        + digest
    )


def _observation(
    cluster: KubernetesClusterIdentity,
    *,
    control: str,
    name: str,
    description: str,
    severity: KubernetesSecuritySeverity,
    resource_id: str | None = None,
    compliant: bool | None = False,
    category: str,
    remediation: str | None = None,
    attributes: Mapping[str, Any] | None = None,
) -> KubernetesSecurityObservation:
    """Build one normalized observation."""

    return KubernetesSecurityObservation(
        observation_id=_observation_id(
            cluster.cluster_id,
            control,
            resource_id,
        ),
        cluster_id=cluster.cluster_id,
        resource_id=resource_id,
        name=name,
        description=description,
        severity=severity,
        compliant=compliant,
        control=control,
        category=category,
        remediation=remediation,
        observed_at=utc_now(),
        attributes=dict(
            attributes or {}
        ),
    )


def _container_resource_id(
    cluster: KubernetesClusterIdentity,
    container: KubernetesContainer,
) -> str:
    """Build Pod-scoped container resource ID."""

    pod_id = pod_resource_id(
        cluster.cluster_id,
        container.namespace,
        container.pod_name,
        uid=container.pod_uid,
    )

    from .schema import container_resource_id

    return container_resource_id(
        cluster_id=cluster.cluster_id,
        pod_resource_id_value=pod_id,
        container_name=container.name,
        container_kind=container.container_kind,
    )


def _binding_id(
    cluster: KubernetesClusterIdentity,
    binding: KubernetesRBACBinding,
) -> str:
    """Build binding resource ID."""

    return kubernetes_resource_id(
        cluster_id=cluster.cluster_id,
        api_version="rbac.authorization.k8s.io/v1",
        kind=binding.kubernetes_kind,
        namespace=binding.namespace,
        name=binding.name,
        uid=binding.uid,
    )


def _host_path_allowed(
    path: str,
    config: KubernetesSecurityConfig,
) -> bool:
    """Return whether hostPath is explicitly allow-listed."""

    normalized = path.rstrip("/")

    return any(
        normalized == prefix
        or normalized.startswith(
            prefix + "/"
        )
        for prefix
        in config.trusted_host_path_prefixes
    )


def _namespace_is_system(
    namespace: str,
    config: KubernetesSecurityConfig,
) -> bool:
    return namespace in config.system_namespaces


# ---------------------------------------------------------------------------
# Namespace posture
# ---------------------------------------------------------------------------

def evaluate_namespaces(
    cluster: KubernetesClusterIdentity,
    namespaces: Sequence[
        KubernetesNamespace
    ],
    *,
    config: KubernetesSecurityConfig,
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Evaluate Pod Security Admission namespace posture."""

    output: list[
        KubernetesSecurityObservation
    ] = []

    for namespace in namespaces:
        if _namespace_is_system(
            namespace.name,
            config,
        ):
            continue

        resource_id = namespace_resource_id(
            cluster.cluster_id,
            namespace.name,
            uid=namespace.uid,
        )

        enforce = (
            namespace.pod_security.enforce
        )

        if enforce is None:
            output.append(
                _observation(
                    cluster,
                    control="psa_enforce_missing",
                    name=(
                        "Pod Security enforcement is not configured"
                    ),
                    description=(
                        f"Namespace {namespace.name!r} has no "
                        "pod-security.kubernetes.io/enforce label."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.MEDIUM
                    ),
                    resource_id=resource_id,
                    category="pod_security",
                    remediation=(
                        "Set the Namespace enforcement level to "
                        "baseline or restricted and pin an "
                        "appropriate Kubernetes version."
                    ),
                    attributes={
                        "namespace": namespace.name,
                    },
                )
            )

        elif enforce == "privileged":
            output.append(
                _observation(
                    cluster,
                    control="psa_enforce_privileged",
                    name=(
                        "Namespace permits privileged Pod security"
                    ),
                    description=(
                        f"Namespace {namespace.name!r} enforces "
                        "the privileged Pod Security level."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.HIGH
                    ),
                    resource_id=resource_id,
                    category="pod_security",
                    remediation=(
                        "Use baseline or restricted enforcement "
                        "unless privileged workloads are explicitly "
                        "required and isolated."
                    ),
                    attributes={
                        "namespace": namespace.name,
                        "enforce": enforce,
                        "version": (
                            namespace.pod_security.enforce_version
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Pod posture
# ---------------------------------------------------------------------------

def evaluate_pods(
    cluster: KubernetesClusterIdentity,
    pods: Sequence[KubernetesPod],
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Evaluate Pod-level host and volume posture."""

    output: list[
        KubernetesSecurityObservation
    ] = []

    for pod in pods:
        resource_id = pod_resource_id(
            cluster.cluster_id,
            pod.namespace,
            pod.name,
            uid=pod.uid,
        )

        host_modes = tuple(
            name
            for name, enabled in (
                (
                    "hostNetwork",
                    pod.host_network,
                ),
                (
                    "hostPID",
                    pod.host_pid,
                ),
                (
                    "hostIPC",
                    pod.host_ipc,
                ),
            )
            if enabled
        )

        if host_modes:
            severity = (
                KubernetesSecuritySeverity.HIGH
                if (
                    pod.host_pid
                    or pod.host_ipc
                )
                else KubernetesSecuritySeverity.MEDIUM
            )

            output.append(
                _observation(
                    cluster,
                    control="pod_host_namespaces",
                    name=(
                        "Pod shares host namespaces"
                    ),
                    description=(
                        f"Pod {pod.namespace}/{pod.name} enables "
                        + ", ".join(host_modes)
                        + "."
                    ),
                    severity=severity,
                    resource_id=resource_id,
                    category="pod_security",
                    remediation=(
                        "Disable host namespace sharing unless the "
                        "workload has a documented node-level purpose."
                    ),
                    attributes={
                        "namespace": pod.namespace,
                        "pod": pod.name,
                        "host_modes": host_modes,
                    },
                )
            )

        host_paths = tuple(
            volume.host_path
            for volume in pod.volumes
            if volume.host_path
        )

        if host_paths:
            output.append(
                _observation(
                    cluster,
                    control="pod_host_path",
                    name="Pod mounts host paths",
                    description=(
                        f"Pod {pod.namespace}/{pod.name} mounts "
                        f"{len(host_paths)} hostPath volume(s)."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.HIGH
                    ),
                    resource_id=resource_id,
                    category="storage_security",
                    remediation=(
                        "Replace hostPath with PVC, ConfigMap, Secret, "
                        "projected, or emptyDir storage where possible."
                    ),
                    attributes={
                        "namespace": pod.namespace,
                        "pod": pod.name,
                        "host_paths": host_paths,
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Container posture
# ---------------------------------------------------------------------------

def evaluate_containers(
    cluster: KubernetesClusterIdentity,
    containers: Sequence[
        KubernetesContainer
    ],
    *,
    config: KubernetesSecurityConfig,
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Evaluate container security contexts and resource policy."""

    output: list[
        KubernetesSecurityObservation
    ] = []

    for container in containers:
        resource_id = _container_resource_id(
            cluster,
            container,
        )

        context = (
            container.security_context
        )

        base = {
            "namespace": container.namespace,
            "pod": container.pod_name,
            "container": container.name,
        }

        if context.privileged is True:
            output.append(
                _observation(
                    cluster,
                    control="container_privileged",
                    name=(
                        "Container runs in privileged mode"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} "
                        "requests privileged execution."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.CRITICAL
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Set securityContext.privileged to false and "
                        "grant only the individual capabilities required."
                    ),
                    attributes=base,
                )
            )

        if (
            context.windows_host_process
            is True
        ):
            output.append(
                _observation(
                    cluster,
                    control="windows_host_process",
                    name=(
                        "Container uses Windows HostProcess"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} "
                        "requests Windows HostProcess execution."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.CRITICAL
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Use HostProcess only for tightly controlled "
                        "Windows node-management workloads."
                    ),
                    attributes=base,
                )
            )

        if (
            context.allow_privilege_escalation
            is not False
        ):
            output.append(
                _observation(
                    cluster,
                    control="allow_privilege_escalation",
                    name=(
                        "Privilege escalation is not disabled"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} does "
                        "not explicitly disable privilege escalation."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.MEDIUM
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Set allowPrivilegeEscalation: false."
                    ),
                    attributes={
                        **base,
                        "configured_value": (
                            context.allow_privilege_escalation
                        ),
                    },
                )
            )

        if (
            context.run_as_non_root
            is not True
            or context.run_as_user == 0
        ):
            output.append(
                _observation(
                    cluster,
                    control="container_root_execution",
                    name=(
                        "Non-root execution is not assured"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} does "
                        "not guarantee non-root execution."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.MEDIUM
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Set runAsNonRoot: true and use a non-zero "
                        "runAsUser where the image supports it."
                    ),
                    attributes={
                        **base,
                        "run_as_non_root": (
                            context.run_as_non_root
                        ),
                        "run_as_user": (
                            context.run_as_user
                        ),
                    },
                )
            )

        dangerous_capabilities = tuple(
            capability
            for capability
            in context.capabilities_add
            if capability.upper()
            in {
                "ALL",
                "SYS_ADMIN",
                "SYS_MODULE",
                "SYS_PTRACE",
                "NET_ADMIN",
                "DAC_READ_SEARCH",
                "DAC_OVERRIDE",
                "BPF",
                "PERFMON",
            }
        )

        if dangerous_capabilities:
            output.append(
                _observation(
                    cluster,
                    control="dangerous_capabilities",
                    name=(
                        "Container adds powerful Linux capabilities"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} adds "
                        "privilege-relevant Linux capabilities."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.HIGH
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Drop ALL capabilities and add back only the "
                        "minimum required capability set."
                    ),
                    attributes={
                        **base,
                        "capabilities": (
                            dangerous_capabilities
                        ),
                    },
                )
            )

        if context.seccomp_type not in {
            "RuntimeDefault",
            "Localhost",
        }:
            output.append(
                _observation(
                    cluster,
                    control="seccomp_missing",
                    name=(
                        "Container lacks an explicit seccomp profile"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} does "
                        "not declare RuntimeDefault or Localhost seccomp."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.LOW
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Set seccompProfile.type to RuntimeDefault "
                        "or a reviewed Localhost profile."
                    ),
                    attributes={
                        **base,
                        "seccomp_type": (
                            context.seccomp_type
                        ),
                    },
                )
            )

        if (
            context.read_only_root_filesystem
            is not True
            and config.report_read_only_root_filesystem
        ):
            output.append(
                _observation(
                    cluster,
                    control="writable_root_filesystem",
                    name=(
                        "Container root filesystem is writable"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} does "
                        "not declare a read-only root filesystem."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.LOW
                    ),
                    resource_id=resource_id,
                    category="container_security",
                    remediation=(
                        "Set readOnlyRootFilesystem: true and mount "
                        "writable paths explicitly."
                    ),
                    attributes=base,
                )
            )

        requests = (
            container.resources.requests
        )

        limits = container.resources.limits

        missing: list[str] = []

        if (
            config.report_missing_cpu_request
            and "cpu" not in requests
        ):
            missing.append("cpu request")

        if (
            config.report_missing_memory_request
            and "memory" not in requests
        ):
            missing.append(
                "memory request"
            )

        if (
            config.report_missing_cpu_limit
            and "cpu" not in limits
        ):
            missing.append("cpu limit")

        if (
            config.report_missing_memory_limit
            and "memory" not in limits
        ):
            missing.append(
                "memory limit"
            )

        if missing:
            output.append(
                _observation(
                    cluster,
                    control="container_resources_missing",
                    name=(
                        "Container resource policy is incomplete"
                    ),
                    description=(
                        f"Container {container.namespace}/"
                        f"{container.pod_name}/{container.name} lacks "
                        + ", ".join(missing)
                        + "."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.LOW
                    ),
                    resource_id=resource_id,
                    category="resource_governance",
                    remediation=(
                        "Configure tested CPU and memory requests and "
                        "limits appropriate for the workload."
                    ),
                    attributes={
                        **base,
                        "missing": tuple(missing),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# RBAC posture
# ---------------------------------------------------------------------------

def evaluate_rbac(
    cluster: KubernetesClusterIdentity,
    *,
    roles: Sequence[
        KubernetesRBACRole
    ],
    cluster_roles: Sequence[
        KubernetesRBACRole
    ],
    role_bindings: Sequence[
        KubernetesRBACBinding
    ],
    cluster_role_bindings: Sequence[
        KubernetesRBACBinding
    ],
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Evaluate powerful roles and effective binding paths."""

    output: list[
        KubernetesSecurityObservation
    ] = []

    role_index: dict[
        tuple[str, str | None, str],
        KubernetesRBACRole,
    ] = {}

    for role in roles:
        role_index[
            (
                "Role",
                role.namespace,
                role.name,
            )
        ] = role

    for role in cluster_roles:
        role_index[
            (
                "ClusterRole",
                None,
                role.name,
            )
        ] = role

    for binding in (
        *role_bindings,
        *cluster_role_bindings,
    ):
        role_key = (
            binding.role_ref.kind,
            (
                None
                if binding.role_ref.kind
                == "ClusterRole"
                else binding.namespace
            ),
            binding.role_ref.name,
        )

        role = role_index.get(
            role_key
        )

        if role is None:
            continue

        flags = set(
            role_risk_flags(role)
        )

        if not flags:
            continue

        cluster_wide = (
            binding.kubernetes_kind
            == "ClusterRoleBinding"
        )

        severe_flags = flags & {
            "all_api_permissions",
            "bind",
            "escalate",
            "impersonate",
            "create_serviceaccount_token",
            "read_secrets",
            "interactive_pod_access",
            "modify_workloads",
        }

        if not severe_flags:
            continue

        severity = (
            KubernetesSecuritySeverity.CRITICAL
            if (
                cluster_wide
                and (
                    "all_api_permissions"
                    in flags
                    or "escalate" in flags
                    or "bind" in flags
                )
            )
            else KubernetesSecuritySeverity.HIGH
        )

        output.append(
            _observation(
                cluster,
                control="powerful_rbac_binding",
                name=(
                    "RBAC binding grants powerful permissions"
                ),
                description=(
                    f"{binding.kubernetes_kind} {binding.name!r} "
                    f"grants {role.kubernetes_kind} {role.name!r} "
                    f"to {len(binding.subjects)} subject(s)."
                ),
                severity=severity,
                resource_id=_binding_id(
                    cluster,
                    binding,
                ),
                category="authorization",
                remediation=(
                    "Remove unused grants, split broad roles, avoid "
                    "wildcards, and bind powerful ClusterRoles only "
                    "to narrowly controlled identities."
                ),
                attributes={
                    "binding_kind": (
                        binding.kubernetes_kind
                    ),
                    "binding_namespace": (
                        binding.namespace
                    ),
                    "binding_name": (
                        binding.name
                    ),
                    "role_kind": (
                        role.kubernetes_kind
                    ),
                    "role_name": role.name,
                    "cluster_wide": (
                        cluster_wide
                    ),
                    "flags": tuple(
                        sorted(severe_flags)
                    ),
                    "subjects": tuple(
                        {
                            "kind": subject.kind,
                            "name": subject.name,
                            "namespace": (
                                subject.namespace
                            ),
                        }
                        for subject
                        in binding.subjects
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Exposure and policy posture
# ---------------------------------------------------------------------------

def evaluate_networking(
    cluster: KubernetesClusterIdentity,
    *,
    services: Sequence[
        KubernetesService
    ],
    ingresses: Sequence[
        KubernetesIngress
    ],
    policies: Sequence[
        KubernetesNetworkPolicy
    ],
    pods: Sequence[
        KubernetesPod
    ],
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Evaluate external exposure and NetworkPolicy coverage."""

    output: list[
        KubernetesSecurityObservation
    ] = []

    for service in services:
        externally_exposed = (
            service.service_type
            in {
                "LoadBalancer",
                "NodePort",
                "ExternalName",
            }
            or bool(
                service.external_ips
            )
        )

        if not externally_exposed:
            continue

        output.append(
            _observation(
                cluster,
                control="service_external_exposure",
                name=(
                    "Service is externally reachable"
                ),
                description=(
                    f"Service {service.namespace}/{service.name} "
                    f"uses type {service.service_type!r} or declares "
                    "external addresses."
                ),
                severity=(
                    KubernetesSecuritySeverity.MEDIUM
                ),
                resource_id=(
                    service_resource_id(
                        cluster.cluster_id,
                        service.namespace,
                        service.name,
                        uid=service.uid,
                    )
                ),
                category="network_exposure",
                compliant=None,
                remediation=(
                    "Confirm the exposure is required and enforce "
                    "authentication, TLS, firewall policy, and least "
                    "privilege at the application and network layers."
                ),
                attributes={
                    "namespace": (
                        service.namespace
                    ),
                    "service": service.name,
                    "type": (
                        service.service_type
                    ),
                    "external_ips": (
                        service.external_ips
                    ),
                },
            )
        )

    for ingress in ingresses:
        tls_hosts = {
            host
            for item in ingress.tls
            for host in item.hosts
        }

        cleartext_hosts = tuple(
            sorted(
                {
                    rule.host
                    for rule in ingress.rules
                    if rule.host
                    and rule.host
                    not in tls_hosts
                }
            )
        )

        if cleartext_hosts:
            output.append(
                _observation(
                    cluster,
                    control="ingress_tls_missing",
                    name=(
                        "Ingress hosts lack TLS configuration"
                    ),
                    description=(
                        f"Ingress {ingress.namespace}/{ingress.name} "
                        "contains hosts not covered by its TLS entries."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.MEDIUM
                    ),
                    resource_id=(
                        kubernetes_resource_id(
                            cluster_id=(
                                cluster.cluster_id
                            ),
                            api_version=(
                                "networking.k8s.io/v1"
                            ),
                            kind="Ingress",
                            namespace=(
                                ingress.namespace
                            ),
                            name=ingress.name,
                            uid=ingress.uid,
                        )
                    ),
                    category="network_exposure",
                    remediation=(
                        "Configure TLS for every external host and "
                        "redirect cleartext HTTP to HTTPS."
                    ),
                    attributes={
                        "hosts": cleartext_hosts,
                    },
                )
            )

    policies_by_namespace: defaultdict[
        str,
        list[
            KubernetesNetworkPolicy
        ],
    ] = defaultdict(list)

    for policy in policies:
        policies_by_namespace[
            policy.namespace
        ].append(policy)

    pod_namespaces = {
        pod.namespace
        for pod in pods
    }

    for namespace in sorted(
        pod_namespaces
    ):
        if namespace in {
            "kube-system",
            "kube-public",
            "kube-node-lease",
        }:
            continue

        if policies_by_namespace.get(
            namespace
        ):
            continue

        output.append(
            _observation(
                cluster,
                control="namespace_no_network_policy",
                name=(
                    "Namespace has no observed NetworkPolicy"
                ),
                description=(
                    f"Namespace {namespace!r} contains Pods but no "
                    "NetworkPolicy was observed."
                ),
                severity=(
                    KubernetesSecuritySeverity.MEDIUM
                ),
                resource_id=(
                    namespace_resource_id(
                        cluster.cluster_id,
                        namespace,
                    )
                ),
                category="network_segmentation",
                remediation=(
                    "Add default-deny ingress and egress policies, "
                    "then explicitly allow required traffic."
                ),
                attributes={
                    "namespace": namespace,
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Storage posture
# ---------------------------------------------------------------------------

def evaluate_storage(
    cluster: KubernetesClusterIdentity,
    *,
    volumes: Sequence[
        KubernetesPersistentVolume
    ],
    storage_classes: Sequence[
        KubernetesStorageClass
    ],
) -> tuple[
    KubernetesSecurityObservation,
    ...
]:
    """Evaluate storage reclaim and host-local posture."""

    output: list[
        KubernetesSecurityObservation
    ] = []

    for volume in volumes:
        if volume.source_type in {
            "hostPath",
            "local",
        }:
            output.append(
                _observation(
                    cluster,
                    control="persistent_volume_host_storage",
                    name=(
                        "PersistentVolume uses host-local storage"
                    ),
                    description=(
                        f"PersistentVolume {volume.name!r} uses "
                        f"{volume.source_type!r} storage."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.MEDIUM
                    ),
                    resource_id=(
                        persistent_volume_resource_id(
                            cluster.cluster_id,
                            volume.name,
                            uid=volume.uid,
                        )
                    ),
                    category="storage_security",
                    remediation=(
                        "Verify node-local storage is required and "
                        "restrict workload placement and filesystem "
                        "permissions accordingly."
                    ),
                    attributes={
                        "source_type": (
                            volume.source_type
                        ),
                    },
                )
            )

    for storage_class in (
        storage_classes
    ):
        if (
            storage_class.reclaim_policy
            == "Retain"
        ):
            output.append(
                _observation(
                    cluster,
                    control="storage_class_retain",
                    name=(
                        "StorageClass retains released volumes"
                    ),
                    description=(
                        f"StorageClass {storage_class.name!r} uses "
                        "the Retain reclaim policy."
                    ),
                    severity=(
                        KubernetesSecuritySeverity.LOW
                    ),
                    resource_id=(
                        kubernetes_resource_id(
                            cluster_id=(
                                cluster.cluster_id
                            ),
                            api_version=(
                                "storage.k8s.io/v1"
                            ),
                            kind=(
                                "StorageClass"
                            ),
                            name=(
                                storage_class.name
                            ),
                            uid=(
                                storage_class.uid
                            ),
                        )
                    ),
                    category="data_lifecycle",
                    compliant=None,
                    remediation=(
                        "Ensure retained volumes have an explicit "
                        "secure deletion and ownership-transfer process."
                    ),
                    attributes={
                        "storage_class": (
                            storage_class.name
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_security_domain(
    *,
    cluster: KubernetesClusterIdentity,
    namespaces: Sequence[
        KubernetesNamespace
    ] = (),
    pods: Sequence[
        KubernetesPod
    ] = (),
    containers: Sequence[
        KubernetesContainer
    ] = (),
    services: Sequence[
        KubernetesService
    ] = (),
    ingresses: Sequence[
        KubernetesIngress
    ] = (),
    network_policies: Sequence[
        KubernetesNetworkPolicy
    ] = (),
    roles: Sequence[
        KubernetesRBACRole
    ] = (),
    cluster_roles: Sequence[
        KubernetesRBACRole
    ] = (),
    role_bindings: Sequence[
        KubernetesRBACBinding
    ] = (),
    cluster_role_bindings: Sequence[
        KubernetesRBACBinding
    ] = (),
    persistent_volumes: Sequence[
        KubernetesPersistentVolume
    ] = (),
    storage_classes: Sequence[
        KubernetesStorageClass
    ] = (),
    config: KubernetesSecurityConfig | None = None,
) -> KubernetesSecurityCollection:
    """Consolidate Kubernetes security posture."""

    config = (
        config
        or KubernetesSecurityConfig()
    )

    observations = (
        *evaluate_namespaces(
            cluster,
            namespaces,
            config=config,
        ),
        *evaluate_pods(
            cluster,
            pods,
        ),
        *evaluate_containers(
            cluster,
            containers,
            config=config,
        ),
        *evaluate_rbac(
            cluster,
            roles=roles,
            cluster_roles=cluster_roles,
            role_bindings=role_bindings,
            cluster_role_bindings=(
                cluster_role_bindings
            ),
        ),
        *evaluate_networking(
            cluster,
            services=services,
            ingresses=ingresses,
            policies=network_policies,
            pods=pods,
        ),
        *evaluate_storage(
            cluster,
            volumes=(
                persistent_volumes
            ),
            storage_classes=(
                storage_classes
            ),
        ),
    )

    # Deterministic deduplication.
    selected = {
        observation.observation_id:
            observation
        for observation
        in observations
    }

    final_observations = tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.severity.value,
                item.control or "",
                item.resource_id or "",
            ),
        )
    )

    severity_counts = Counter(
        item.severity.value
        for item
        in final_observations
    )

    category_counts = Counter(
        item.category or "unknown"
        for item
        in final_observations
    )

    control_counts = Counter(
        item.control or "unknown"
        for item
        in final_observations
    )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    metrics: list[
        KubernetesMetric
    ] = [
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.security.observations"
            ),
            value=float(
                len(
                    final_observations
                )
            ),
            unit="{observation}",
            timestamp=utc_now(),
        )
    ]

    for severity, count in sorted(
        severity_counts.items()
    ):
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.security.observations.by_severity"
                ),
                value=float(count),
                unit="{observation}",
                timestamp=utc_now(),
                dimensions={
                    "security.severity": (
                        severity
                    ),
                },
            )
        )

    for category, count in sorted(
        category_counts.items()
    ):
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.security.observations.by_category"
                ),
                value=float(count),
                unit="{observation}",
                timestamp=utc_now(),
                dimensions={
                    "security.category": (
                        category
                    ),
                },
            )
        )

    return KubernetesSecurityCollection(
        cluster=cluster,
        security=final_observations,
        metrics=tuple(metrics),
        attributes={
            "observation_count": len(
                final_observations
            ),
            "severity_counts": dict(
                sorted(
                    severity_counts.items()
                )
            ),
            "category_counts": dict(
                sorted(
                    category_counts.items()
                )
            ),
            "control_counts": dict(
                sorted(
                    control_counts.items()
                )
            ),
            "critical_count": (
                severity_counts.get(
                    "critical",
                    0,
                )
            ),
            "high_count": (
                severity_counts.get(
                    "high",
                    0,
                )
            ),
            "medium_count": (
                severity_counts.get(
                    "medium",
                    0,
                )
            ),
            "low_count": (
                severity_counts.get(
                    "low",
                    0,
                )
            ),
        },
    )


def collect_security_result(
    *,
    cluster: KubernetesClusterIdentity,
    namespaces: Sequence[
        KubernetesNamespace
    ] = (),
    pods: Sequence[
        KubernetesPod
    ] = (),
    containers: Sequence[
        KubernetesContainer
    ] = (),
    services: Sequence[
        KubernetesService
    ] = (),
    ingresses: Sequence[
        KubernetesIngress
    ] = (),
    network_policies: Sequence[
        KubernetesNetworkPolicy
    ] = (),
    roles: Sequence[
        KubernetesRBACRole
    ] = (),
    cluster_roles: Sequence[
        KubernetesRBACRole
    ] = (),
    role_bindings: Sequence[
        KubernetesRBACBinding
    ] = (),
    cluster_role_bindings: Sequence[
        KubernetesRBACBinding
    ] = (),
    persistent_volumes: Sequence[
        KubernetesPersistentVolume
    ] = (),
    storage_classes: Sequence[
        KubernetesStorageClass
    ] = (),
    config: KubernetesSecurityConfig | None = None,
) -> KubernetesCollectionResult:
    """Collect security through the common result contract."""

    collected = collect_security_domain(
        cluster=cluster,
        namespaces=namespaces,
        pods=pods,
        containers=containers,
        services=services,
        ingresses=ingresses,
        network_policies=(
            network_policies
        ),
        roles=roles,
        cluster_roles=cluster_roles,
        role_bindings=role_bindings,
        cluster_role_bindings=(
            cluster_role_bindings
        ),
        persistent_volumes=(
            persistent_volumes
        ),
        storage_classes=(
            storage_classes
        ),
        config=config,
    )

    return KubernetesCollectionResult(
        domain=(
            KubernetesDomain.SECURITY
        ),
        cluster=cluster,
        metrics=collected.metrics,
        security=collected.security,
        attributes=(
            collected.attributes
        ),
        observed_at=utc_now(),
    )


__all__ = [
    "KubernetesSecurityCollection",
    "KubernetesSecurityConfig",
    "collect_security_domain",
    "collect_security_result",
    "evaluate_containers",
    "evaluate_namespaces",
    "evaluate_networking",
    "evaluate_pods",
    "evaluate_rbac",
    "evaluate_storage",
]
