"""
Kubernetes RBAC inventory and authorization-topology collector.

Coverage:

- ServiceAccounts
- Roles
- ClusterRoles
- RoleBindings
- ClusterRoleBindings
- RBAC PolicyRules
- API groups, resources, subresources, verbs, resourceNames
- non-resource URL permissions
- ClusterRole aggregation selectors
- RoleBinding/ClusterRoleBinding subjects
- RoleRef resolution
- ServiceAccount -> Role/ClusterRole authorization topology
- group and user subjects as lightweight authorization identities
- wildcard permissions
- dangerous or privilege-relevant Kubernetes resources
- high-impact verbs
- bind, escalate, impersonate, and service-account token capabilities
- RBAC metrics and partial API-access diagnostics

Important semantic boundary:

This collector reports permissions represented in RBAC objects. It does not
claim that a subject can necessarily exercise a permission successfully in
every circumstance. Admission control, namespace scope, Node authorizers,
webhooks, Pod Security Admission, and other authorization/admission layers
can further constrain an operation.

Security boundary:

ServiceAccount objects are inventory only.

The collector never retrieves or retains:

- ServiceAccount bearer-token values
- Secret payload values
- projected token contents
- kubeconfig credentials
- bootstrap tokens
- registry credentials

Secret names may appear in RBAC resource rules because they are part of the
authorization policy itself. Secret contents are never collected.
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
    utc_now,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

HIGH_IMPACT_VERBS = frozenset(
    {
        "*",
        "create",
        "update",
        "patch",
        "delete",
        "deletecollection",
        "bind",
        "escalate",
        "impersonate",
    }
)

PRIVILEGE_RELEVANT_RESOURCES = frozenset(
    {
        "*",
        "pods",
        "pods/exec",
        "pods/attach",
        "pods/portforward",
        "pods/ephemeralcontainers",
        "secrets",
        "serviceaccounts",
        "serviceaccounts/token",
        "roles",
        "rolebindings",
        "clusterroles",
        "clusterrolebindings",
        "nodes",
        "nodes/proxy",
        "certificatesigningrequests",
        "mutatingwebhookconfigurations",
        "validatingwebhookconfigurations",
        "customresourcedefinitions",
    }
)

# These resources can often be used as pivots depending on the granted verbs.
WORKLOAD_CONTROLLER_RESOURCES = frozenset(
    {
        "pods",
        "deployments",
        "daemonsets",
        "statefulsets",
        "replicasets",
        "replicationcontrollers",
        "jobs",
        "cronjobs",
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
class KubernetesRBACRule:
    """One normalized Kubernetes PolicyRule."""

    verbs: tuple[str, ...] = ()

    api_groups: tuple[str, ...] = ()
    resources: tuple[str, ...] = ()
    resource_names: tuple[str, ...] = ()

    non_resource_urls: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        for name in (
            "verbs",
            "api_groups",
            "resources",
            "resource_names",
            "non_resource_urls",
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

    @property
    def wildcard_verbs(
        self,
    ) -> bool:
        return "*" in self.verbs

    @property
    def wildcard_resources(
        self,
    ) -> bool:
        return "*" in self.resources

    @property
    def wildcard_api_groups(
        self,
    ) -> bool:
        return "*" in self.api_groups


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesAggregationRule:
    """ClusterRole aggregation selector."""

    selectors: tuple[
        Mapping[str, Any],
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "selectors",
            tuple(
                MappingProxyType(
                    dict(item)
                )
                for item
                in self.selectors
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRBACRole:
    """Role or ClusterRole."""

    name: str
    uid: str | None

    kind: KubernetesResourceKind
    kubernetes_kind: str

    namespace: str | None = None

    rules: tuple[
        KubernetesRBACRule,
        ...
    ] = ()

    aggregation_rule: KubernetesAggregationRule | None = None

    labels: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    annotations: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    creation_timestamp: Any | None = None
    deletion_timestamp: Any | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "rules",
            tuple(self.rules),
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
                dict(self.annotations)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRBACSubject:
    """One RoleBinding or ClusterRoleBinding subject."""

    kind: str
    name: str

    namespace: str | None = None
    api_group: str | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRoleReference:
    """RoleBinding roleRef."""

    api_group: str
    kind: str
    name: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRBACBinding:
    """RoleBinding or ClusterRoleBinding."""

    name: str
    uid: str | None

    kind: KubernetesResourceKind
    kubernetes_kind: str

    namespace: str | None

    role_ref: KubernetesRoleReference

    subjects: tuple[
        KubernetesRBACSubject,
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

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "subjects",
            tuple(self.subjects),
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
                dict(self.annotations)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesServiceAccount:
    """Safe ServiceAccount inventory."""

    name: str
    namespace: str
    uid: str | None

    automount_service_account_token: bool | None = None

    secret_names: tuple[str, ...] = ()
    image_pull_secret_names: tuple[str, ...] = ()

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

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        for name in (
            "secret_names",
            "image_pull_secret_names",
            "owner_references",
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
            "labels",
            MappingProxyType(
                dict(self.labels)
            ),
        )

        object.__setattr__(
            self,
            "annotations",
            MappingProxyType(
                dict(self.annotations)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRBACCollection:
    """Detailed Kubernetes RBAC collection."""

    cluster: KubernetesClusterIdentity

    service_accounts: tuple[
        KubernetesServiceAccount,
        ...
    ] = ()

    roles: tuple[
        KubernetesRBACRole,
        ...
    ] = ()

    cluster_roles: tuple[
        KubernetesRBACRole,
        ...
    ] = ()

    role_bindings: tuple[
        KubernetesRBACBinding,
        ...
    ] = ()

    cluster_role_bindings: tuple[
        KubernetesRBACBinding,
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
            "service_accounts",
            "roles",
            "cluster_roles",
            "role_bindings",
            "cluster_role_bindings",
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
    if value is None:
        return None

    selected = str(value).strip()

    return (
        selected
        if selected
        else None
    )


def _boolean(
    value: Any,
) -> bool | None:
    return (
        value
        if isinstance(
            value,
            bool,
        )
        else None
    )


# ---------------------------------------------------------------------------
# Policy rules
# ---------------------------------------------------------------------------

def parse_policy_rules(
    value: Any,
) -> tuple[
    KubernetesRBACRule,
    ...
]:
    """Parse Role/ClusterRole PolicyRules."""

    output: list[
        KubernetesRBACRule
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        output.append(
            KubernetesRBACRule(
                verbs=tuple(
                    str(selected)
                    for selected
                    in _sequence(
                        item.get("verbs")
                    )
                    if selected
                    is not None
                ),
                api_groups=tuple(
                    str(selected)
                    for selected
                    in _sequence(
                        item.get(
                            "apiGroups"
                        )
                    )
                    if selected
                    is not None
                ),
                resources=tuple(
                    str(selected)
                    for selected
                    in _sequence(
                        item.get(
                            "resources"
                        )
                    )
                    if selected
                    is not None
                ),
                resource_names=tuple(
                    str(selected)
                    for selected
                    in _sequence(
                        item.get(
                            "resourceNames"
                        )
                    )
                    if selected
                    is not None
                ),
                non_resource_urls=tuple(
                    str(selected)
                    for selected
                    in _sequence(
                        item.get(
                            "nonResourceURLs"
                        )
                    )
                    if selected
                    is not None
                ),
            )
        )

    return tuple(output)


def _parse_selector(
    value: Any,
) -> Mapping[str, Any]:
    """Parse a ClusterRole aggregation selector."""

    selected = _mapping(value)

    return MappingProxyType(
        {
            "match_labels": dict(
                _mapping(
                    selected.get(
                        "matchLabels"
                    )
                )
            ),
            "match_expressions": tuple(
                {
                    "key": _text(
                        item.get("key")
                    ),
                    "operator": _text(
                        item.get(
                            "operator"
                        )
                    ),
                    "values": tuple(
                        str(selected_value)
                        for selected_value
                        in _sequence(
                            item.get(
                                "values"
                            )
                        )
                        if selected_value
                        is not None
                    ),
                }
                for item
                in _sequence(
                    selected.get(
                        "matchExpressions"
                    )
                )
                if isinstance(
                    item,
                    Mapping,
                )
            ),
        }
    )


def parse_aggregation_rule(
    value: Any,
) -> KubernetesAggregationRule | None:
    """Parse ClusterRole aggregationRule."""

    selected = _mapping(value)

    if not selected:
        return None

    selectors = tuple(
        _parse_selector(item)
        for item
        in _sequence(
            selected.get(
                "clusterRoleSelectors"
            )
        )
        if isinstance(
            item,
            Mapping,
        )
    )

    if not selectors:
        return None

    return KubernetesAggregationRule(
        selectors=selectors
    )


# ---------------------------------------------------------------------------
# Role parsing
# ---------------------------------------------------------------------------

def role_from_object(
    value: Mapping[str, Any],
    *,
    cluster_role: bool,
    observed_at: Any | None = None,
) -> KubernetesRBACRole | None:
    """Convert Role or ClusterRole."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    if (
        not cluster_role
        and metadata.namespace
        is None
    ):
        return None

    return KubernetesRBACRole(
        name=metadata.name,
        uid=metadata.uid,
        kind=(
            KubernetesResourceKind.CLUSTER_ROLE
            if cluster_role
            else KubernetesResourceKind.ROLE
        ),
        kubernetes_kind=(
            "ClusterRole"
            if cluster_role
            else "Role"
        ),
        namespace=(
            None
            if cluster_role
            else metadata.namespace
        ),
        rules=parse_policy_rules(
            value.get("rules")
        ),
        aggregation_rule=(
            parse_aggregation_rule(
                value.get(
                    "aggregationRule"
                )
            )
            if cluster_role
            else None
        ),
        labels=metadata.labels,
        annotations=(
            metadata.annotations
        ),
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Binding parsing
# ---------------------------------------------------------------------------

def parse_subjects(
    value: Any,
) -> tuple[
    KubernetesRBACSubject,
    ...
]:
    """Parse RBAC subjects."""

    output: list[
        KubernetesRBACSubject
    ] = []

    for item in _sequence(value):
        if not isinstance(
            item,
            Mapping,
        ):
            continue

        kind = _text(
            item.get("kind")
        )

        name = _text(
            item.get("name")
        )

        if (
            kind is None
            or name is None
        ):
            continue

        output.append(
            KubernetesRBACSubject(
                kind=kind,
                name=name,
                namespace=_text(
                    item.get(
                        "namespace"
                    )
                ),
                api_group=_text(
                    item.get(
                        "apiGroup"
                    )
                ),
            )
        )

    return tuple(output)


def binding_from_object(
    value: Mapping[str, Any],
    *,
    cluster_binding: bool,
    observed_at: Any | None = None,
) -> KubernetesRBACBinding | None:
    """Convert RoleBinding or ClusterRoleBinding."""

    observed_at = (
        observed_at
        or utc_now()
    )

    metadata = object_metadata(
        value
    )

    if metadata is None:
        return None

    if (
        not cluster_binding
        and metadata.namespace
        is None
    ):
        return None

    role_ref = _mapping(
        value.get("roleRef")
    )

    api_group = _text(
        role_ref.get(
            "apiGroup"
        )
    )

    kind = _text(
        role_ref.get("kind")
    )

    name = _text(
        role_ref.get("name")
    )

    if (
        api_group is None
        or kind is None
        or name is None
    ):
        return None

    return KubernetesRBACBinding(
        name=metadata.name,
        uid=metadata.uid,
        kind=(
            KubernetesResourceKind.CLUSTER_ROLE_BINDING
            if cluster_binding
            else KubernetesResourceKind.ROLE_BINDING
        ),
        kubernetes_kind=(
            "ClusterRoleBinding"
            if cluster_binding
            else "RoleBinding"
        ),
        namespace=(
            None
            if cluster_binding
            else metadata.namespace
        ),
        role_ref=(
            KubernetesRoleReference(
                api_group=api_group,
                kind=kind,
                name=name,
            )
        ),
        subjects=parse_subjects(
            value.get("subjects")
        ),
        labels=metadata.labels,
        annotations=(
            metadata.annotations
        ),
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# ServiceAccount parsing
# ---------------------------------------------------------------------------

def service_account_from_object(
    value: Mapping[str, Any],
    *,
    observed_at: Any | None = None,
) -> KubernetesServiceAccount | None:
    """Convert ServiceAccount safely."""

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

    secret_names = tuple(
        selected_name
        for selected_name
        in (
            _text(
                _mapping(
                    item
                ).get("name")
            )
            for item
            in _sequence(
                value.get("secrets")
            )
        )
        if selected_name
    )

    image_pull_secret_names = (
        tuple(
            selected_name
            for selected_name
            in (
                _text(
                    _mapping(
                        item
                    ).get("name")
                )
                for item
                in _sequence(
                    value.get(
                        "imagePullSecrets"
                    )
                )
            )
            if selected_name
        )
    )

    return KubernetesServiceAccount(
        name=metadata.name,
        namespace=metadata.namespace,
        uid=metadata.uid,
        automount_service_account_token=(
            _boolean(
                value.get(
                    "automountServiceAccountToken"
                )
            )
        ),
        secret_names=secret_names,
        image_pull_secret_names=(
            image_pull_secret_names
        ),
        owner_references=(
            metadata.owner_references
        ),
        labels=metadata.labels,
        annotations=(
            metadata.annotations
        ),
        creation_timestamp=(
            metadata.creation_timestamp
        ),
        deletion_timestamp=(
            metadata.deletion_timestamp
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# IDs
# ---------------------------------------------------------------------------

def service_account_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version="v1",
        kind="ServiceAccount",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def role_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "rbac.authorization.k8s.io/v1"
        ),
        kind="Role",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def cluster_role_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "rbac.authorization.k8s.io/v1"
        ),
        kind="ClusterRole",
        name=name,
        uid=uid,
    )


def role_binding_resource_id(
    cluster_id: str,
    namespace: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "rbac.authorization.k8s.io/v1"
        ),
        kind="RoleBinding",
        namespace=namespace,
        name=name,
        uid=uid,
    )


def cluster_role_binding_resource_id(
    cluster_id: str,
    name: str,
    *,
    uid: str | None = None,
) -> str:
    return kubernetes_resource_id(
        cluster_id=cluster_id,
        api_version=(
            "rbac.authorization.k8s.io/v1"
        ),
        kind="ClusterRoleBinding",
        name=name,
        uid=uid,
    )


def subject_resource_id(
    cluster_id: str,
    subject: KubernetesRBACSubject,
    *,
    binding_namespace: str | None,
) -> str:
    """Build subject ID."""

    if subject.kind == "ServiceAccount":
        namespace = (
            subject.namespace
            or binding_namespace
            or "default"
        )

        return service_account_resource_id(
            cluster_id,
            namespace,
            subject.name,
        )

    return (
        cluster_id
        + "/rbac-subject/"
        + subject.kind.lower()
        + "/"
        + subject.name
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _rule_attributes(
    rule: KubernetesRBACRule,
) -> Mapping[str, Any]:
    return MappingProxyType(
        {
            "verbs": rule.verbs,
            "api_groups": (
                rule.api_groups
            ),
            "resources": (
                rule.resources
            ),
            "resource_names": (
                rule.resource_names
            ),
            "non_resource_urls": (
                rule.non_resource_urls
            ),
        }
    )


def role_resource(
    cluster: KubernetesClusterIdentity,
    role: KubernetesRBACRole,
) -> KubernetesResource:
    """Build Role/ClusterRole resource."""

    if role.kind == KubernetesResourceKind.ROLE:
        assert role.namespace is not None

        resource_id = role_resource_id(
            cluster.cluster_id,
            role.namespace,
            role.name,
            uid=role.uid,
        )

        parent = namespace_resource_id(
            cluster.cluster_id,
            role.namespace,
        )

        scope = (
            KubernetesResourceScope.NAMESPACED
        )

    else:
        resource_id = (
            cluster_role_resource_id(
                cluster.cluster_id,
                role.name,
                uid=role.uid,
            )
        )

        parent = cluster_resource_id(
            cluster.cluster_id
        )

        scope = (
            KubernetesResourceScope.CLUSTER
        )

    return KubernetesResource(
        resource_id=resource_id,
        cluster_id=(
            cluster.cluster_id
        ),
        kind=role.kind,
        name=role.name,
        namespace=role.namespace,
        uid=role.uid,
        api_version=(
            "rbac.authorization.k8s.io/v1"
        ),
        kubernetes_kind=(
            role.kubernetes_kind
        ),
        state=(
            KubernetesState.DELETING
            if role.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            role.creation_timestamp
        ),
        deletion_timestamp=(
            role.deletion_timestamp
        ),
        scope=scope,
        parent_resource_id=parent,
        labels=role.labels,
        annotations=role.annotations,
        attributes={
            "rules": tuple(
                dict(
                    _rule_attributes(
                        rule
                    )
                )
                for rule in role.rules
            ),
            "aggregation_rule": (
                {
                    "selectors": tuple(
                        dict(item)
                        for item
                        in role.aggregation_rule.selectors
                    ),
                }
                if role.aggregation_rule
                is not None
                else None
            ),
        },
        observed_at=role.observed_at,
    )


def binding_resource(
    cluster: KubernetesClusterIdentity,
    binding: KubernetesRBACBinding,
) -> KubernetesResource:
    """Build RoleBinding/ClusterRoleBinding resource."""

    if (
        binding.kind
        == KubernetesResourceKind.ROLE_BINDING
    ):
        assert binding.namespace is not None

        resource_id = (
            role_binding_resource_id(
                cluster.cluster_id,
                binding.namespace,
                binding.name,
                uid=binding.uid,
            )
        )

        parent = namespace_resource_id(
            cluster.cluster_id,
            binding.namespace,
        )

        scope = (
            KubernetesResourceScope.NAMESPACED
        )

    else:
        resource_id = (
            cluster_role_binding_resource_id(
                cluster.cluster_id,
                binding.name,
                uid=binding.uid,
            )
        )

        parent = cluster_resource_id(
            cluster.cluster_id
        )

        scope = (
            KubernetesResourceScope.CLUSTER
        )

    return KubernetesResource(
        resource_id=resource_id,
        cluster_id=(
            cluster.cluster_id
        ),
        kind=binding.kind,
        name=binding.name,
        namespace=(
            binding.namespace
        ),
        uid=binding.uid,
        api_version=(
            "rbac.authorization.k8s.io/v1"
        ),
        kubernetes_kind=(
            binding.kubernetes_kind
        ),
        state=(
            KubernetesState.DELETING
            if binding.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            binding.creation_timestamp
        ),
        deletion_timestamp=(
            binding.deletion_timestamp
        ),
        scope=scope,
        parent_resource_id=parent,
        labels=binding.labels,
        annotations=(
            binding.annotations
        ),
        attributes={
            "role_ref": {
                "api_group": (
                    binding.role_ref.api_group
                ),
                "kind": (
                    binding.role_ref.kind
                ),
                "name": (
                    binding.role_ref.name
                ),
            },
            "subjects": tuple(
                {
                    "kind": (
                        subject.kind
                    ),
                    "name": (
                        subject.name
                    ),
                    "namespace": (
                        subject.namespace
                    ),
                    "api_group": (
                        subject.api_group
                    ),
                }
                for subject
                in binding.subjects
            ),
        },
        observed_at=(
            binding.observed_at
        ),
    )


def service_account_resource(
    cluster: KubernetesClusterIdentity,
    account: KubernetesServiceAccount,
) -> KubernetesResource:
    """Build safe ServiceAccount resource."""

    return KubernetesResource(
        resource_id=(
            service_account_resource_id(
                cluster.cluster_id,
                account.namespace,
                account.name,
                uid=account.uid,
            )
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.SERVICE_ACCOUNT
        ),
        name=account.name,
        namespace=account.namespace,
        uid=account.uid,
        api_version="v1",
        kubernetes_kind=(
            "ServiceAccount"
        ),
        state=(
            KubernetesState.DELETING
            if account.deletion_timestamp
            is not None
            else KubernetesState.ACTIVE
        ),
        creation_timestamp=(
            account.creation_timestamp
        ),
        deletion_timestamp=(
            account.deletion_timestamp
        ),
        scope=(
            KubernetesResourceScope.NAMESPACED
        ),
        parent_resource_id=(
            namespace_resource_id(
                cluster.cluster_id,
                account.namespace,
            )
        ),
        owner_references=(
            account.owner_references
        ),
        labels=account.labels,
        annotations=(
            account.annotations
        ),
        attributes={
            "automount_service_account_token": (
                account.automount_service_account_token
            ),
            "secret_names": (
                account.secret_names
            ),
            "image_pull_secret_names": (
                account.image_pull_secret_names
            ),
        },
        observed_at=(
            account.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# RBAC analysis
# ---------------------------------------------------------------------------

def rule_risk_flags(
    rule: KubernetesRBACRule,
) -> tuple[str, ...]:
    """Return high-level privilege-relevant rule flags."""

    flags: set[str] = set()

    verbs = set(rule.verbs)
    resources = set(
        rule.resources
    )
    groups = set(
        rule.api_groups
    )

    if "*" in verbs:
        flags.add(
            "wildcard_verbs"
        )

    if "*" in resources:
        flags.add(
            "wildcard_resources"
        )

    if "*" in groups:
        flags.add(
            "wildcard_api_groups"
        )

    if (
        "*" in verbs
        and "*" in resources
        and "*" in groups
    ):
        flags.add(
            "all_api_permissions"
        )

    if "impersonate" in verbs:
        flags.add("impersonate")

    if "bind" in verbs:
        flags.add("bind")

    if "escalate" in verbs:
        flags.add("escalate")

    if (
        resources
        & {
            "secrets",
            "*",
        }
        and verbs
        & {
            "get",
            "list",
            "watch",
            "*",
        }
    ):
        flags.add(
            "read_secrets"
        )

    if (
        resources
        & {
            "serviceaccounts/token",
            "*",
        }
        and verbs
        & {
            "create",
            "*",
        }
    ):
        flags.add(
            "create_serviceaccount_token"
        )

    if (
        resources
        & {
            "pods/exec",
            "pods/attach",
            "*",
        }
        and verbs
        & {
            "create",
            "get",
            "*",
        }
    ):
        flags.add(
            "interactive_pod_access"
        )

    if (
        resources
        & WORKLOAD_CONTROLLER_RESOURCES
        and verbs
        & {
            "create",
            "update",
            "patch",
            "*",
        }
    ):
        flags.add(
            "modify_workloads"
        )

    if (
        resources
        & PRIVILEGE_RELEVANT_RESOURCES
        and verbs
        & HIGH_IMPACT_VERBS
    ):
        flags.add(
            "high_impact_rule"
        )

    if (
        "*" in rule.non_resource_urls
        and (
            "*" in verbs
            or "get" in verbs
        )
    ):
        flags.add(
            "wildcard_non_resource_urls"
        )

    return tuple(
        sorted(flags)
    )


def role_risk_flags(
    role: KubernetesRBACRole,
) -> tuple[str, ...]:
    """Aggregate RBAC risk flags over a role."""

    return tuple(
        sorted(
            {
                flag
                for rule in role.rules
                for flag
                in rule_risk_flags(
                    rule
                )
            }
        )
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def _role_ref_id(
    cluster: KubernetesClusterIdentity,
    binding: KubernetesRBACBinding,
) -> str:
    """Resolve binding roleRef identity."""

    if (
        binding.role_ref.kind
        == "ClusterRole"
    ):
        return cluster_role_resource_id(
            cluster.cluster_id,
            binding.role_ref.name,
        )

    namespace = (
        binding.namespace
        or "default"
    )

    return role_resource_id(
        cluster.cluster_id,
        namespace,
        binding.role_ref.name,
    )


def rbac_relationships(
    cluster: KubernetesClusterIdentity,
    *,
    role_bindings: Sequence[
        KubernetesRBACBinding
    ],
    cluster_role_bindings: Sequence[
        KubernetesRBACBinding
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Build binding, role, and subject authorization topology."""

    output: list[
        KubernetesRelationship
    ] = []

    for binding in (
        *role_bindings,
        *cluster_role_bindings,
    ):
        if (
            binding.kind
            == KubernetesResourceKind.ROLE_BINDING
        ):
            assert (
                binding.namespace
                is not None
            )

            binding_id = (
                role_binding_resource_id(
                    cluster.cluster_id,
                    binding.namespace,
                    binding.name,
                    uid=binding.uid,
                )
            )

        else:
            binding_id = (
                cluster_role_binding_resource_id(
                    cluster.cluster_id,
                    binding.name,
                    uid=binding.uid,
                )
            )

        role_id = _role_ref_id(
            cluster,
            binding,
        )

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    binding_id
                ),
                target_resource_id=(
                    role_id
                ),
                relationship=(
                    KubernetesRelationshipType.BINDS_ROLE
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    binding.observed_at
                ),
                attributes={
                    "role_ref_kind": (
                        binding.role_ref.kind
                    ),
                },
            )
        )

        for subject in (
            binding.subjects
        ):
            subject_id = (
                subject_resource_id(
                    cluster.cluster_id,
                    subject,
                    binding_namespace=(
                        binding.namespace
                    ),
                )
            )

            output.extend(
                (
                    KubernetesRelationship(
                        source_resource_id=(
                            binding_id
                        ),
                        target_resource_id=(
                            subject_id
                        ),
                        relationship=(
                            KubernetesRelationshipType.ASSIGNED_TO
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        observed_at=(
                            binding.observed_at
                        ),
                        attributes={
                            "subject_kind": (
                                subject.kind
                            ),
                        },
                    ),
                    KubernetesRelationship(
                        source_resource_id=(
                            subject_id
                        ),
                        target_resource_id=(
                            role_id
                        ),
                        relationship=(
                            KubernetesRelationshipType.AUTHORIZED_BY
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        observed_at=(
                            binding.observed_at
                        ),
                        attributes={
                            "binding_resource_id": (
                                binding_id
                            ),
                            "binding_kind": (
                                binding.kubernetes_kind
                            ),
                            "binding_namespace": (
                                binding.namespace
                            ),
                        },
                    ),
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Collection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class _RBACAPI:
    group: str
    resource: str


_RBAC_APIS = (
    _RBACAPI(
        group="",
        resource=(
            "serviceaccounts"
        ),
    ),
    _RBACAPI(
        group=(
            "rbac.authorization.k8s.io"
        ),
        resource="roles",
    ),
    _RBACAPI(
        group=(
            "rbac.authorization.k8s.io"
        ),
        resource="clusterroles",
    ),
    _RBACAPI(
        group=(
            "rbac.authorization.k8s.io"
        ),
        resource="rolebindings",
    ),
    _RBACAPI(
        group=(
            "rbac.authorization.k8s.io"
        ),
        resource=(
            "clusterrolebindings"
        ),
    ),
)


def _collect_lists(
    *,
    client: KubernetesAPIClient,
    discovery: KubernetesDiscoveryResult,
) -> tuple[
    Mapping[
        str,
        KubernetesListResult,
    ],
    tuple[
        KubernetesCollectorIssue,
        ...
    ],
]:
    """Collect available RBAC APIs."""

    results: dict[
        str,
        KubernetesListResult
    ] = {}

    issues: list[
        KubernetesCollectorIssue
    ] = []

    for api in _RBAC_APIS:
        key = (
            api.group
            + "/"
            + api.resource
        )

        gvr = discovery.preferred(
            group=api.group,
            resource=api.resource,
        )

        if gvr is None:
            issues.append(
                KubernetesCollectorIssue(
                    domain=(
                        KubernetesDomain.RBAC
                    ),
                    code=(
                        api.resource
                        + "_api_not_discovered"
                    ),
                    message=(
                        "The Kubernetes "
                        + api.resource
                        + " API was not present "
                        "in discovery."
                    ),
                    severity=(
                        KubernetesIssueSeverity.INFO
                    ),
                    observed_at=utc_now(),
                    api_group=api.group,
                    api_resource=(
                        api.resource
                    ),
                )
            )
            continue

        results[key] = (
            client.list_resources(
                gvr,
                domain=(
                    KubernetesDomain.RBAC
                ),
            )
        )

    return (
        MappingProxyType(results),
        tuple(issues),
    )


def collect_rbac_domain(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesRBACCollection:
    """Collect Kubernetes RBAC inventory and topology."""

    observed_at = utc_now()

    listings, missing_issues = (
        _collect_lists(
            client=client,
            discovery=discovery,
        )
    )

    def items(
        group: str,
        resource: str,
    ) -> tuple[
        Mapping[str, Any],
        ...
    ]:
        result = listings.get(
            group
            + "/"
            + resource
        )

        return (
            result.items
            if result is not None
            else ()
        )

    service_accounts = tuple(
        selected
        for item in items(
            "",
            "serviceaccounts",
        )
        if (
            selected
            := service_account_from_object(
                item,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    roles = tuple(
        selected
        for item in items(
            "rbac.authorization.k8s.io",
            "roles",
        )
        if (
            selected
            := role_from_object(
                item,
                cluster_role=False,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    cluster_roles = tuple(
        selected
        for item in items(
            "rbac.authorization.k8s.io",
            "clusterroles",
        )
        if (
            selected
            := role_from_object(
                item,
                cluster_role=True,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    role_bindings = tuple(
        selected
        for item in items(
            "rbac.authorization.k8s.io",
            "rolebindings",
        )
        if (
            selected
            := binding_from_object(
                item,
                cluster_binding=False,
                observed_at=(
                    observed_at
                ),
            )
        )
        is not None
    )

    cluster_role_bindings = (
        tuple(
            selected
            for item in items(
                "rbac.authorization.k8s.io",
                "clusterrolebindings",
            )
            if (
                selected
                := binding_from_object(
                    item,
                    cluster_binding=True,
                    observed_at=(
                        observed_at
                    ),
                )
            )
            is not None
        )
    )

    resources: list[
        KubernetesResource
    ] = []

    resources.extend(
        service_account_resource(
            cluster,
            account,
        )
        for account
        in service_accounts
    )

    resources.extend(
        role_resource(
            cluster,
            role,
        )
        for role in (
            *roles,
            *cluster_roles,
        )
    )

    resources.extend(
        binding_resource(
            cluster,
            binding,
        )
        for binding in (
            *role_bindings,
            *cluster_role_bindings,
        )
    )

    # User and Group subjects are represented as lightweight graph resources.
    subject_resources: dict[
        str,
        KubernetesResource
    ] = {}

    for binding in (
        *role_bindings,
        *cluster_role_bindings,
    ):
        for subject in (
            binding.subjects
        ):
            if (
                subject.kind
                == "ServiceAccount"
            ):
                continue

            resource_id = (
                subject_resource_id(
                    cluster.cluster_id,
                    subject,
                    binding_namespace=(
                        binding.namespace
                    ),
                )
            )

            if (
                resource_id
                in subject_resources
            ):
                continue

            subject_resources[
                resource_id
            ] = KubernetesResource(
                resource_id=(
                    resource_id
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                kind=(
                    KubernetesResourceKind.SECURITY_CONTROL
                ),
                name=subject.name,
                api_version=(
                    "rbac.authorization.k8s.io/v1"
                ),
                kubernetes_kind=(
                    "RBACSubject"
                ),
                state=(
                    KubernetesState.ACTIVE
                ),
                scope=(
                    KubernetesResourceScope.CLUSTER
                ),
                parent_resource_id=(
                    cluster_resource_id(
                        cluster.cluster_id
                    )
                ),
                attributes={
                    "subject_kind": (
                        subject.kind
                    ),
                    "api_group": (
                        subject.api_group
                    ),
                },
                observed_at=(
                    observed_at
                ),
            )

    resources.extend(
        subject_resources.values()
    )

    relationships = (
        rbac_relationships(
            cluster,
            role_bindings=(
                role_bindings
            ),
            cluster_role_bindings=(
                cluster_role_bindings
            ),
        )
    )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        missing_issues
    )

    observations: list[
        KubernetesAPIObservation
    ] = []

    collection_complete = (
        len(listings)
        == len(_RBAC_APIS)
    )

    for result in listings.values():
        issues.extend(
            result.issues
        )

        observations.extend(
            result.observations
        )

        collection_complete = (
            collection_complete
            and result.complete
        )

    all_roles = (
        *roles,
        *cluster_roles,
    )

    flagged_roles = {
        (
            role.namespace,
            role.kubernetes_kind,
            role.name,
        ): role_risk_flags(role)
        for role in all_roles
        if role_risk_flags(role)
    }

    wildcard_roles = tuple(
        role
        for role in all_roles
        if any(
            flag.startswith(
                "wildcard_"
            )
            or flag
            == "all_api_permissions"
            for flag
            in role_risk_flags(
                role
            )
        )
    )

    all_permission_roles = tuple(
        role
        for role in all_roles
        if (
            "all_api_permissions"
            in role_risk_flags(role)
        )
    )

    escalation_roles = tuple(
        role
        for role in all_roles
        if (
            set(
                role_risk_flags(
                    role
                )
            )
            & {
                "bind",
                "escalate",
                "impersonate",
                "create_serviceaccount_token",
            }
        )
    )

    if all_permission_roles:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.RBAC
                ),
                code=(
                    "rbac_all_api_permissions"
                ),
                message=(
                    f"{len(all_permission_roles)} "
                    "Role/ClusterRole object(s) "
                    "contain wildcard API-group, "
                    "resource, and verb permissions."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "roles": tuple(
                        {
                            "kind": (
                                role.kubernetes_kind
                            ),
                            "namespace": (
                                role.namespace
                            ),
                            "name": (
                                role.name
                            ),
                        }
                        for role
                        in all_permission_roles[
                            :1000
                        ]
                    ),
                },
            )
        )

    if escalation_roles:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.RBAC
                ),
                code=(
                    "rbac_privilege_relevant_permissions"
                ),
                message=(
                    f"{len(escalation_roles)} "
                    "Role/ClusterRole object(s) "
                    "contain bind, escalate, "
                    "impersonate, or ServiceAccount "
                    "token-creation permissions."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "roles": tuple(
                        {
                            "kind": (
                                role.kubernetes_kind
                            ),
                            "namespace": (
                                role.namespace
                            ),
                            "name": (
                                role.name
                            ),
                            "flags": (
                                role_risk_flags(
                                    role
                                )
                            ),
                        }
                        for role
                        in escalation_roles[
                            :1000
                        ]
                    ),
                },
            )
        )

    dangling_bindings = tuple(
        binding
        for binding in (
            *role_bindings,
            *cluster_role_bindings,
        )
        if (
            (
                binding.role_ref.kind
                == "ClusterRole"
                and not any(
                    role.name
                    == binding.role_ref.name
                    for role
                    in cluster_roles
                )
            )
            or (
                binding.role_ref.kind
                == "Role"
                and not any(
                    role.name
                    == binding.role_ref.name
                    and role.namespace
                    == binding.namespace
                    for role in roles
                )
            )
        )
    )

    if dangling_bindings:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.RBAC
                ),
                code=(
                    "rbac_binding_role_not_observed"
                ),
                message=(
                    f"{len(dangling_bindings)} "
                    "RBAC binding(s) reference a "
                    "Role or ClusterRole that was "
                    "not observed."
                ),
                severity=(
                    KubernetesIssueSeverity.INFO
                ),
                observed_at=observed_at,
                attributes={
                    "count": len(
                        dangling_bindings
                    ),
                },
            )
        )

    metrics: list[
        KubernetesMetric
    ] = []

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    summary = (
        (
            "service_accounts",
            len(service_accounts),
            "{serviceaccount}",
        ),
        (
            "roles",
            len(roles),
            "{role}",
        ),
        (
            "cluster_roles",
            len(cluster_roles),
            "{clusterrole}",
        ),
        (
            "role_bindings",
            len(role_bindings),
            "{rolebinding}",
        ),
        (
            "cluster_role_bindings",
            len(
                cluster_role_bindings
            ),
            "{clusterrolebinding}",
        ),
        (
            "wildcard_roles",
            len(wildcard_roles),
            "{role}",
        ),
        (
            "all_permission_roles",
            len(
                all_permission_roles
            ),
            "{role}",
        ),
        (
            "privilege_relevant_roles",
            len(escalation_roles),
            "{role}",
        ),
    )

    for suffix, value, unit in summary:
        metrics.append(
            KubernetesMetric(
                resource_id=root_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                name=(
                    "kubernetes.rbac."
                    + suffix
                ),
                value=float(value),
                unit=unit,
                timestamp=observed_at,
            )
        )

    subject_kind_counts = Counter(
        subject.kind
        for binding in (
            *role_bindings,
            *cluster_role_bindings,
        )
        for subject
        in binding.subjects
    )

    risk_counts = Counter(
        flag
        for flags
        in flagged_roles.values()
        for flag in flags
    )

    return KubernetesRBACCollection(
        cluster=cluster,
        service_accounts=(
            service_accounts
        ),
        roles=roles,
        cluster_roles=(
            cluster_roles
        ),
        role_bindings=(
            role_bindings
        ),
        cluster_role_bindings=(
            cluster_role_bindings
        ),
        resources=tuple(resources),
        relationships=relationships,
        metrics=tuple(metrics),
        issues=tuple(issues),
        api_observations=tuple(
            observations
        ),
        attributes={
            "service_account_count": (
                len(service_accounts)
            ),
            "role_count": len(roles),
            "cluster_role_count": (
                len(cluster_roles)
            ),
            "role_binding_count": (
                len(role_bindings)
            ),
            "cluster_role_binding_count": (
                len(
                    cluster_role_bindings
                )
            ),
            "wildcard_role_count": (
                len(wildcard_roles)
            ),
            "all_permission_role_count": (
                len(
                    all_permission_roles
                )
            ),
            "privilege_relevant_role_count": (
                len(escalation_roles)
            ),
            "dangling_binding_count": (
                len(dangling_bindings)
            ),
            "subject_kind_counts": dict(
                sorted(
                    subject_kind_counts.items()
                )
            ),
            "risk_flag_counts": dict(
                sorted(
                    risk_counts.items()
                )
            ),
            "flagged_roles": {
                (
                    (
                        namespace + "/"
                    )
                    if namespace
                    else ""
                )
                + kind
                + "/"
                + name:
                    flags
                for (
                    namespace,
                    kind,
                    name,
                ), flags
                in flagged_roles.items()
            },
            "collection_complete": (
                collection_complete
            ),
            "resource_versions": {
                key: (
                    result.metadata.resource_version
                )
                for key, result
                in listings.items()
            },
        },
    )


def collect_rbac_result(
    *,
    client: KubernetesAPIClient,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> KubernetesCollectionResult:
    """Collect RBAC through the common result contract."""

    collected = collect_rbac_domain(
        client=client,
        cluster=cluster,
        discovery=discovery,
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.RBAC,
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


__all__ = [
    "HIGH_IMPACT_VERBS",
    "KubernetesAggregationRule",
    "KubernetesRBACBinding",
    "KubernetesRBACCollection",
    "KubernetesRBACRole",
    "KubernetesRBACRule",
    "KubernetesRBACSubject",
    "KubernetesRoleReference",
    "KubernetesServiceAccount",
    "PRIVILEGE_RELEVANT_RESOURCES",
    "WORKLOAD_CONTROLLER_RESOURCES",
    "binding_from_object",
    "binding_resource",
    "cluster_role_binding_resource_id",
    "cluster_role_resource_id",
    "collect_rbac_domain",
    "collect_rbac_result",
    "parse_aggregation_rule",
    "parse_policy_rules",
    "parse_subjects",
    "rbac_relationships",
    "role_binding_resource_id",
    "role_from_object",
    "role_resource",
    "role_resource_id",
    "role_risk_flags",
    "rule_risk_flags",
    "service_account_from_object",
    "service_account_resource",
    "service_account_resource_id",
    "subject_resource_id",
]
