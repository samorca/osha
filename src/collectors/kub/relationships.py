"""
Kubernetes topology normalization and cross-runtime correlation.

This module performs no Kubernetes API calls. It consolidates resources and
relationships emitted by the Kubernetes domain collectors, rewrites safe
name-based fallback IDs to observed UID-based IDs, adds owner-reference edges,
and optionally correlates Kubernetes Nodes and containers with Linux inventory.

Correlation policy:

- Kubernetes object canonicalization requires an exact
  cluster/API/kind/scope/name identity match against an observed resource.
- Node-to-Linux-host correlation prefers exact machine ID, system UUID, or
  boot ID. Hostname/IP matches are supporting evidence and are not accepted
  alone unless explicitly enabled.
- Kubernetes-to-runtime-container correlation requires an exact normalized
  runtime container ID.
- Ambiguous matches are not emitted.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field, replace
from types import MappingProxyType
from typing import Any

from .schema import (
    KubernetesAPIObservation,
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
    cluster_resource_id,
    kubernetes_resource_id,
    utc_now,
)


# ---------------------------------------------------------------------------
# Configuration and models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesRelationshipConfig:
    """Topology normalization and external-correlation settings."""

    allow_hostname_only_node_match: bool = False
    allow_ip_only_node_match: bool = False

    minimum_node_match_score: int = 80

    max_issue_evidence: int = 1000

    def __post_init__(self) -> None:
        if not (
            0
            <= self.minimum_node_match_score
            <= 100
        ):
            raise ValueError(
                "minimum_node_match_score must be "
                "between 0 and 100"
            )

        if self.max_issue_evidence <= 0:
            raise ValueError(
                "max_issue_evidence must be positive"
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ExternalResource:
    """
    Minimal external inventory resource used for correlation.

    Linux-host and runtime-container collectors can be adapted into this
    contract without making the Kubernetes collector depend on their schema.
    """

    resource_id: str
    kind: str

    name: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
class KubernetesRelationshipsCollection:
    """Normalized Kubernetes topology result."""

    cluster: KubernetesClusterIdentity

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
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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


def _strings(
    value: Any,
) -> tuple[str, ...]:
    """Normalize string collections."""

    if isinstance(
        value,
        str,
    ):
        return (
            (value,)
            if value
            else ()
        )

    if not isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        return ()

    return tuple(
        str(item)
        for item
        in value
        if (
            item is not None
            and str(item)
        )
    )


def _normalized_runtime_id(
    value: Any,
) -> str | None:
    """
    Normalize a CRI/runtime container identifier.

    Examples:

    containerd://abc123 -> abc123
    cri-o://abc123      -> abc123
    docker://abc123     -> abc123
    sha256:abc123       -> abc123
    """

    selected = _text(value)

    if not selected:
        return None

    if "://" in selected:
        selected = selected.split(
            "://",
            1,
        )[1]

    if selected.startswith(
        "sha256:"
    ):
        selected = selected[
            len("sha256:"):
        ]

    selected = selected.strip()

    return (
        selected
        if selected
        else None
    )


def _resource_identity(
    resource: KubernetesResource,
) -> tuple[
    str,
    str,
    str,
    str,
]:
    """
    Return Kubernetes object identity.

    Namespace is represented as `_cluster` for cluster-scoped objects.
    """

    return (
        resource.api_version,
        resource.kubernetes_kind,
        (
            resource.namespace
            or "_cluster"
        ),
        resource.name,
    )


# ---------------------------------------------------------------------------
# Resource deduplication
# ---------------------------------------------------------------------------

def deduplicate_resources(
    resources: Sequence[
        KubernetesResource
    ],
) -> tuple[
    KubernetesResource,
    ...
]:
    """
    Deduplicate resources.

    Earlier domain collectors intentionally overlap in places. For example,
    pods.py emits a preliminary container resource and containers.py emits the
    enriched version using the same resource ID.

    Prefer the richer observation.
    """

    selected: dict[
        str,
        KubernetesResource
    ] = {}

    for resource in resources:
        previous = selected.get(
            resource.resource_id
        )

        if previous is None:
            selected[
                resource.resource_id
            ] = resource
            continue

        previous_score = (
            len(previous.attributes)
            + len(previous.labels)
            + len(previous.annotations)
            + len(previous.conditions)
        )

        current_score = (
            len(resource.attributes)
            + len(resource.labels)
            + len(resource.annotations)
            + len(resource.conditions)
        )

        if (
            current_score
            > previous_score
        ):
            selected[
                resource.resource_id
            ] = resource

        elif (
            current_score
            == previous_score
            and resource.observed_at
            > previous.observed_at
        ):
            selected[
                resource.resource_id
            ] = resource

    return tuple(
        sorted(
            selected.values(),
            key=lambda item:
                item.resource_id,
        )
    )


# ---------------------------------------------------------------------------
# Canonical ID rewriting
# ---------------------------------------------------------------------------

def canonical_id_map(
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
) -> Mapping[
    str,
    str,
]:
    """
    Map safe name-based fallback IDs to observed UID-based IDs.

    Kubernetes references often contain only names:

        Pod.spec.nodeName
        Service backend Service names
        PVC.spec.volumeName

    Other references often include UIDs:

        ownerReferences
        EndpointSlice targetRef
        PV claimRef

    When exactly one observed object matches the Kubernetes identity, its
    UID-based resource ID becomes canonical.
    """

    output: dict[
        str,
        str
    ] = {}

    by_identity: defaultdict[
        tuple[
            str,
            str,
            str,
            str,
        ],
        list[
            KubernetesResource
        ],
    ] = defaultdict(list)

    for resource in resources:
        by_identity[
            _resource_identity(
                resource
            )
        ].append(resource)

    for identity, matches in (
        by_identity.items()
    ):
        canonical_matches = [
            item
            for item in matches
            if item.uid
        ]

        if len(
            canonical_matches
        ) != 1:
            continue

        canonical = (
            canonical_matches[0]
        )

        (
            api_version,
            kind,
            scope,
            name,
        ) = identity

        fallback = (
            kubernetes_resource_id(
                cluster_id=(
                    cluster.cluster_id
                ),
                api_version=(
                    api_version
                ),
                kind=kind,
                namespace=(
                    None
                    if scope == "_cluster"
                    else scope
                ),
                name=name,
            )
        )

        output[
            fallback
        ] = canonical.resource_id

        for match in matches:
            output[
                match.resource_id
            ] = canonical.resource_id

    return MappingProxyType(
        output
    )


def _rewrite_id(
    value: str,
    aliases: Mapping[
        str,
        str,
    ],
) -> str:
    """Resolve alias chains safely."""

    selected = value

    seen: set[str] = set()

    while (
        selected in aliases
        and selected not in seen
    ):
        seen.add(selected)

        selected = aliases[
            selected
        ]

    return selected


def canonicalize_relationships(
    relationships: Sequence[
        KubernetesRelationship
    ],
    aliases: Mapping[
        str,
        str,
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """Rewrite relationship endpoints to canonical IDs."""

    return tuple(
        replace(
            relationship,
            source_resource_id=(
                _rewrite_id(
                    relationship.source_resource_id,
                    aliases,
                )
            ),
            target_resource_id=(
                _rewrite_id(
                    relationship.target_resource_id,
                    aliases,
                )
            ),
        )
        for relationship
        in relationships
    )


# ---------------------------------------------------------------------------
# Owner references
# ---------------------------------------------------------------------------

def owner_reference_relationships(
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """
    Build owner-reference edges across every collected Kubernetes object.

    Domain collectors may already emit these edges. Final deduplication removes
    duplicates.
    """

    output: list[
        KubernetesRelationship
    ] = []

    for resource in resources:
        for owner in (
            resource.owner_references
        ):
            owner_id = (
                kubernetes_resource_id(
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    api_version=(
                        owner.api_version
                    ),
                    kind=owner.kind,
                    namespace=(
                        resource.namespace
                    ),
                    name=owner.name,
                    uid=owner.uid,
                )
            )

            attributes = {
                "controller": (
                    owner.controller
                ),
                "block_owner_deletion": (
                    owner.block_owner_deletion
                ),
                "evidence": (
                    "metadata.ownerReferences"
                ),
            }

            output.extend(
                (
                    KubernetesRelationship(
                        source_resource_id=(
                            owner_id
                        ),
                        target_resource_id=(
                            resource.resource_id
                        ),
                        relationship=(
                            KubernetesRelationshipType.OWNS
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        observed_at=(
                            resource.observed_at
                        ),
                        attributes=(
                            attributes
                        ),
                    ),
                    KubernetesRelationship(
                        source_resource_id=(
                            resource.resource_id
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
                            resource.observed_at
                        ),
                        attributes=(
                            attributes
                        ),
                    ),
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Pod -> workload chains
# ---------------------------------------------------------------------------

def workload_chain_relationships(
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """
    Connect Pods to top-level controllers through owner chains.

    Examples:

        Pod -> ReplicaSet -> Deployment
        Pod -> Job -> CronJob

    The direct owner relationships remain present. MANAGED_BY represents the
    transitive management relationship.
    """

    owner_edges = (
        owner_reference_relationships(
            cluster,
            resources,
        )
    )

    owners: defaultdict[
        str,
        list[str],
    ] = defaultdict(list)

    kinds = {
        resource.resource_id:
            resource.kind
        for resource in resources
    }

    for relationship in owner_edges:
        if (
            relationship.relationship
            != KubernetesRelationshipType.OWNED_BY
        ):
            continue

        owners[
            relationship.source_resource_id
        ].append(
            relationship.target_resource_id
        )

    workload_kinds = {
        KubernetesResourceKind.DEPLOYMENT,
        KubernetesResourceKind.STATEFULSET,
        KubernetesResourceKind.DAEMONSET,
        KubernetesResourceKind.JOB,
        KubernetesResourceKind.CRONJOB,
        KubernetesResourceKind.REPLICATION_CONTROLLER,
    }

    output: list[
        KubernetesRelationship
    ] = []

    for resource in resources:
        if (
            resource.kind
            != KubernetesResourceKind.POD
        ):
            continue

        queue = list(
            owners.get(
                resource.resource_id,
                (),
            )
        )

        visited: set[str] = set()

        while queue:
            owner_id = queue.pop(0)

            if owner_id in visited:
                continue

            visited.add(owner_id)

            if (
                kinds.get(owner_id)
                in workload_kinds
            ):
                output.append(
                    KubernetesRelationship(
                        source_resource_id=(
                            resource.resource_id
                        ),
                        target_resource_id=(
                            owner_id
                        ),
                        relationship=(
                            KubernetesRelationshipType.MANAGED_BY
                        ),
                        cluster_id=(
                            cluster.cluster_id
                        ),
                        observed_at=(
                            resource.observed_at
                        ),
                        attributes={
                            "transitive": True,
                            "evidence": (
                                "ownerReference chain"
                            ),
                        },
                    )
                )

            queue.extend(
                owners.get(
                    owner_id,
                    (),
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# External Linux-host correlation
# ---------------------------------------------------------------------------

def _external_value(
    resource: ExternalResource,
    *keys: str,
) -> str | None:
    """Read one normalized external attribute."""

    for key in keys:
        selected = _text(
            resource.attributes.get(
                key
            )
        )

        if selected:
            return selected.lower()

    return None


def _external_values(
    resource: ExternalResource,
    *keys: str,
) -> set[str]:
    """Read normalized external attribute values."""

    output: set[str] = set()

    for key in keys:
        output.update(
            item.lower()
            for item
            in _strings(
                resource.attributes.get(
                    key
                )
            )
        )

    return output


def node_linux_host_relationships(
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
    linux_hosts: Sequence[
        ExternalResource
    ],
    *,
    config: KubernetesRelationshipConfig,
) -> tuple[
    tuple[
        KubernetesRelationship,
        ...
    ],
    tuple[
        Mapping[str, Any],
        ...
    ],
]:
    """
    Correlate Kubernetes Nodes with Linux hosts.

    Strong identifiers:

    - machine ID
    - system UUID
    - boot ID

    Supporting identifiers:

    - hostname
    - InternalIP

    Ambiguous matches are deliberately rejected.
    """

    output: list[
        KubernetesRelationship
    ] = []

    ambiguous: list[
        Mapping[str, Any]
    ] = []

    for node in resources:
        if (
            node.kind
            != KubernetesResourceKind.NODE
        ):
            continue

        correlation = (
            node.attributes.get(
                "linux_host_correlation",
                {},
            )
        )

        if not isinstance(
            correlation,
            Mapping,
        ):
            correlation = {}

        machine_id = _text(
            correlation.get(
                "machine_id"
            )
        )

        system_uuid = _text(
            correlation.get(
                "system_uuid"
            )
        )

        boot_id = _text(
            correlation.get(
                "boot_id"
            )
        )

        hostname = (
            _text(
                correlation.get(
                    "hostname"
                )
            )
            or node.name
        )

        internal_ips = {
            item.lower()
            for item
            in _strings(
                correlation.get(
                    "internal_ips"
                )
            )
        }

        candidates: list[
            tuple[
                int,
                ExternalResource,
                tuple[str, ...],
            ]
        ] = []

        for host in linux_hosts:
            score = 0

            evidence: list[str] = []

            if (
                machine_id
                and machine_id.lower()
                == _external_value(
                    host,
                    "machine_id",
                    "machineId",
                )
            ):
                score += 100
                evidence.append(
                    "machine_id"
                )

            if (
                system_uuid
                and system_uuid.lower()
                == _external_value(
                    host,
                    "system_uuid",
                    "systemUUID",
                    "product_uuid",
                )
            ):
                score += 100
                evidence.append(
                    "system_uuid"
                )

            if (
                boot_id
                and boot_id.lower()
                == _external_value(
                    host,
                    "boot_id",
                    "bootID",
                )
            ):
                score += 90
                evidence.append(
                    "boot_id"
                )

            host_name = (
                _external_value(
                    host,
                    "hostname",
                    "host_name",
                    "name",
                )
                or (
                    host.name
                    or ""
                ).lower()
            )

            if (
                hostname
                and hostname.lower()
                == host_name
            ):
                score += 40
                evidence.append(
                    "hostname"
                )

            host_ips = (
                _external_values(
                    host,
                    "ip_addresses",
                    "ips",
                    "addresses",
                    "internal_ips",
                )
            )

            if (
                internal_ips
                & host_ips
            ):
                score += 40
                evidence.append(
                    "internal_ip"
                )

            strong = bool(
                {
                    "machine_id",
                    "system_uuid",
                    "boot_id",
                }
                & set(evidence)
            )

            allowed_weak = (
                (
                    config.allow_hostname_only_node_match
                    and evidence
                    == [
                        "hostname"
                    ]
                )
                or (
                    config.allow_ip_only_node_match
                    and evidence
                    == [
                        "internal_ip"
                    ]
                )
            )

            if (
                score
                >= config.minimum_node_match_score
                and (
                    strong
                    or allowed_weak
                )
            ):
                candidates.append(
                    (
                        score,
                        host,
                        tuple(evidence),
                    )
                )

        candidates.sort(
            key=lambda item: (
                -item[0],
                item[1].resource_id,
            )
        )

        if not candidates:
            continue

        top_score = (
            candidates[0][0]
        )

        top = [
            item
            for item in candidates
            if item[0] == top_score
        ]

        if len(top) != 1:
            ambiguous.append(
                MappingProxyType(
                    {
                        "node": (
                            node.name
                        ),
                        "score": (
                            top_score
                        ),
                        "host_resource_ids": tuple(
                            item[
                                1
                            ].resource_id
                            for item
                            in top
                        ),
                    }
                )
            )

            continue

        (
            score,
            host,
            evidence,
        ) = top[0]

        output.extend(
            (
                KubernetesRelationship(
                    source_resource_id=(
                        node.resource_id
                    ),
                    target_resource_id=(
                        host.resource_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.CORRELATES_TO
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        node.observed_at
                    ),
                    attributes={
                        "score": score,
                        "evidence": (
                            evidence
                        ),
                    },
                ),
                KubernetesRelationship(
                    source_resource_id=(
                        host.resource_id
                    ),
                    target_resource_id=(
                        node.resource_id
                    ),
                    relationship=(
                        KubernetesRelationshipType.REPRESENTS
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    observed_at=(
                        node.observed_at
                    ),
                    attributes={
                        "score": score,
                        "evidence": (
                            evidence
                        ),
                    },
                ),
            )
        )

    return (
        tuple(output),
        tuple(ambiguous),
    )


# ---------------------------------------------------------------------------
# Runtime-container correlation
# ---------------------------------------------------------------------------

def container_runtime_relationships(
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
    runtime_containers: Sequence[
        ExternalResource
    ],
) -> tuple[
    tuple[
        KubernetesRelationship,
        ...
    ],
    tuple[
        Mapping[str, Any],
        ...
    ],
]:
    """
    Correlate Kubernetes containers with Linux runtime inventory.

    The exact CRI/runtime container ID is required. Names are intentionally
    not used as primary evidence.
    """

    runtime_index: defaultdict[
        str,
        list[
            ExternalResource
        ],
    ] = defaultdict(list)

    for runtime in (
        runtime_containers
    ):
        identifier = (
            _normalized_runtime_id(
                runtime.attributes.get(
                    "runtime_id"
                )
                or runtime.attributes.get(
                    "container_id"
                )
                or runtime.attributes.get(
                    "id"
                )
            )
        )

        if identifier:
            runtime_index[
                identifier
            ].append(runtime)

    output: list[
        KubernetesRelationship
    ] = []

    ambiguous: list[
        Mapping[str, Any]
    ] = []

    container_kinds = {
        KubernetesResourceKind.CONTAINER,
        KubernetesResourceKind.INIT_CONTAINER,
        KubernetesResourceKind.EPHEMERAL_CONTAINER,
    }

    for resource in resources:
        if (
            resource.kind
            not in container_kinds
        ):
            continue

        identifier = (
            _normalized_runtime_id(
                resource.attributes.get(
                    "runtime_id"
                )
                or resource.attributes.get(
                    "runtime_container_id"
                )
                or resource.attributes.get(
                    "container_id"
                )
            )
        )

        if not identifier:
            continue

        matches = runtime_index.get(
            identifier,
            (),
        )

        if len(matches) > 1:
            ambiguous.append(
     MappingProxyType(
                    {
                        "container_resource_id": (
                            resource.resource_id
                        ),
                        "runtime_id": (
                            identifier
                        ),
                        "runtime_resource_ids": tuple(
                            item.resource_id
                            for item
                            in matches
                        ),
                    }
                )
            )

            continue

        if len(matches) != 1:
            continue

        runtime = matches[0]

        output.append(
            KubernetesRelationship(
                source_resource_id=(
                    resource.resource_id
                ),
                target_resource_id=(
                    runtime.resource_id
                ),
                relationship=(
                    KubernetesRelationshipType.CORRELATES_TO
                ),
                cluster_id=(
                    cluster.cluster_id
                ),
                observed_at=(
                    resource.observed_at
                ),
                attributes={
                    "evidence": (
                        "exact_runtime_id",
                    ),
                    "runtime_id": (
                        identifier
                    ),
                },
            )
        )

    return (
        tuple(output),
        tuple(ambiguous),
    )


# ---------------------------------------------------------------------------
# Relationship deduplication
# ---------------------------------------------------------------------------

def deduplicate_relationships(
    relationships: Sequence[
        KubernetesRelationship
    ],
) -> tuple[
    KubernetesRelationship,
    ...
]:
    """
    Deduplicate graph edges.

    Relationship identity is:

        source + type + target

    If duplicate edges carry different attributes, retain the richer one.
    """

    selected: dict[
        tuple[
            str,
            str,
            KubernetesRelationshipType,
        ],
        KubernetesRelationship,
    ] = {}

    for relationship in relationships:
        key = (
            relationship.source_resource_id,
            relationship.target_resource_id,
            relationship.relationship,
        )

        previous = selected.get(
            key
        )

        if (
            previous is None
            or len(
                relationship.attributes
            )
            > len(
                previous.attributes
            )
        ):
            selected[key] = (
                relationship
            )

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.source_resource_id,
                item.relationship.value,
                item.target_resource_id,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_relationships_domain(
    *,
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
    relationships: Sequence[
        KubernetesRelationship
    ] = (),
    linux_hosts: Sequence[
        ExternalResource
    ] = (),
    runtime_containers: Sequence[
        ExternalResource
    ] = (),
    config: KubernetesRelationshipConfig | None = None,
) -> KubernetesRelationshipsCollection:
    """
    Normalize Kubernetes topology and add safe external correlations.

    This should run after the inventory domains have completed.
    """

    config = (
        config
        or KubernetesRelationshipConfig()
    )

    observed_at = utc_now()

    normalized_resources = (
        deduplicate_resources(
            resources
        )
    )

    aliases = canonical_id_map(
        cluster,
        normalized_resources,
    )

    generated_owner_edges = (
        owner_reference_relationships(
            cluster,
            normalized_resources,
        )
    )

    generated_workload_edges = (
        workload_chain_relationships(
            cluster,
            normalized_resources,
        )
    )

    (
        host_edges,
        ambiguous_hosts,
    ) = node_linux_host_relationships(
        cluster,
        normalized_resources,
        linux_hosts,
        config=config,
    )

    (
        runtime_edges,
        ambiguous_containers,
    ) = container_runtime_relationships(
        cluster,
        normalized_resources,
        runtime_containers,
    )

    all_relationships = (
        canonicalize_relationships(
            (
                *relationships,
                *generated_owner_edges,
                *generated_workload_edges,
                *host_edges,
                *runtime_edges,
            ),
            aliases,
        )
    )

    normalized_relationships = (
        deduplicate_relationships(
            all_relationships
        )
    )

    issues: list[
        KubernetesCollectorIssue
    ] = []

    if ambiguous_hosts:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.RELATIONSHIP
                ),
                code=(
                    "ambiguous_node_linux_host_correlation"
                ),
                message=(
                    f"{len(ambiguous_hosts)} Kubernetes "
                    "Node correlation(s) matched multiple "
                    "Linux hosts with the same score."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "matches": (
                        ambiguous_hosts[
                            :config.max_issue_evidence
                        ]
                    ),
                },
            )
        )

    if ambiguous_containers:
        issues.append(
            KubernetesCollectorIssue(
                domain=(
                    KubernetesDomain.RELATIONSHIP
                ),
                code=(
                    "ambiguous_runtime_container_correlation"
                ),
                message=(
                    f"{len(ambiguous_containers)} "
                    "Kubernetes container correlation(s) "
                    "matched multiple runtime containers."
                ),
                severity=(
                    KubernetesIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "matches": (
                        ambiguous_containers[
                            :config.max_issue_evidence
                        ]
                    ),
                },
            )
        )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    relationship_type_counts = (
        Counter(
            item.relationship.value
            for item
            in normalized_relationships
        )
    )

    metrics = (
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.relationships"
            ),
            value=float(
                len(
                    normalized_relationships
                )
            ),
            unit="{relationship}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.relationships."
                "canonical_aliases"
            ),
            value=float(
                len(aliases)
            ),
            unit="{alias}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.relationships."
                "linux_host_correlations"
            ),
            value=float(
                len(host_edges)
                // 2
            ),
            unit="{correlation}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.relationships."
                "runtime_container_correlations"
            ),
            value=float(
                len(runtime_edges)
            ),
            unit="{correlation}",
            timestamp=observed_at,
        ),
    )

    return KubernetesRelationshipsCollection(
        cluster=cluster,
        resources=(
            normalized_resources
        ),
        relationships=(
            normalized_relationships
        ),
        metrics=metrics,
        issues=tuple(issues),
        attributes={
            "resource_count": len(
                normalized_resources
            ),
            "input_relationship_count": (
                len(relationships)
            ),
            "relationship_count": len(
                normalized_relationships
            ),
            "canonical_alias_count": (
                len(aliases)
            ),
            "owner_edge_count": len(
                generated_owner_edges
            ),
            "workload_chain_edge_count": (
                len(
                    generated_workload_edges
                )
            ),
            "linux_host_correlation_count": (
                len(host_edges)
                // 2
            ),
            "runtime_container_correlation_count": (
                len(runtime_edges)
            ),
            "ambiguous_host_correlation_count": (
                len(ambiguous_hosts)
            ),
            "ambiguous_container_correlation_count": (
                len(
                    ambiguous_containers
                )
            ),
            "relationship_type_counts": dict(
                sorted(
                    relationship_type_counts.items()
                )
            ),
            "canonical_id_map": dict(
                aliases
            ),
        },
    )


def collect_relationships_result(
    *,
    cluster: KubernetesClusterIdentity,
    resources: Sequence[
        KubernetesResource
    ],
    relationships: Sequence[
        KubernetesRelationship
    ] = (),
    linux_hosts: Sequence[
        ExternalResource
    ] = (),
    runtime_containers: Sequence[
        ExternalResource
    ] = (),
    config: KubernetesRelationshipConfig | None = None,
) -> KubernetesCollectionResult:
    """
    Collect normalized relationships through the common result contract.
    """

    collected = (
        collect_relationships_domain(
            cluster=cluster,
            resources=resources,
            relationships=(
                relationships
            ),
            linux_hosts=linux_hosts,
            runtime_containers=(
                runtime_containers
            ),
            config=config,
        )
    )

    return KubernetesCollectionResult(
        domain=(
            KubernetesDomain.RELATIONSHIP
        ),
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
    "ExternalResource",
    "KubernetesRelationshipConfig",
    "KubernetesRelationshipsCollection",
    "canonical_id_map",
    "canonicalize_relationships",
    "collect_relationships_domain",
    "collect_relationships_result",
    "container_runtime_relationships",
    "deduplicate_relationships",
    "deduplicate_resources",
    "node_linux_host_relationships",
    "owner_reference_relationships",
    "workload_chain_relationships",
]
