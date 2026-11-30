"""
Kubernetes cluster identity and API discovery collector.

Coverage:

- stable cluster identity
- Kubernetes API-server address provenance
- Kubernetes server version
- Git version and commit
- server platform
- build date
- kubeconfig/in-cluster connection provenance
- API groups
- API group versions
- preferred API versions
- discovered API resources
- resource scope
- supported verbs
- short names and categories
- discovery access outcomes
- discovery metrics
- root cluster resource

This module is intended to run first.

Later collectors should reuse:

- KubernetesClusterIdentity
- KubernetesAPIClient
- KubernetesDiscoveryResult

rather than performing independent cluster discovery.

Security boundary:

The cluster collector does not retain:

- bearer tokens
- ServiceAccount token contents
- kubeconfig authentication values
- client private keys
- exec-plugin credentials
- certificate contents
- proxy credentials

Only safe connection provenance and a hash of the certificate authority
certificate are retained.
"""

from __future__ import annotations

import hashlib
import re
import time
from collections import Counter
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any
from urllib.parse import urlsplit

from .client import (
    KubernetesAPIClient,
    KubernetesConnectionInfo,
    KubernetesDiscoveryResult,
    certificate_authority_hash,
    stable_cluster_id,
)
from .schema import (
    KubernetesAPIObservation,
    KubernetesAccessOutcome,
    KubernetesClusterIdentity,
    KubernetesCollectionResult,
    KubernetesCollectorIssue,
    KubernetesDomain,
    KubernetesGroupVersionResource,
    KubernetesIssueSeverity,
    KubernetesMetric,
    KubernetesRelationship,
    KubernetesRelationshipType,
    KubernetesResource,
    KubernetesResourceKind,
    KubernetesResourceScope,
    KubernetesState,
    api_group_resource_id,
    api_resource_resource_id,
    cluster_resource_id,
    parse_kubernetes_timestamp,
    utc_now,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

VERSION_PATH = "/version"

MAX_VERSION_FIELD_LENGTH = 16 * 1024
MAX_API_GROUPS = 100_000
MAX_API_RESOURCES = 100_000


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesServerVersion:
    """Kubernetes API server version metadata."""

    major: str | None = None
    minor: str | None = None

    git_version: str | None = None
    git_commit: str | None = None
    git_tree_state: str | None = None

    build_date: datetime | None = None

    go_version: str | None = None
    compiler: str | None = None
    platform: str | None = None

    def __post_init__(self) -> None:
        if self.build_date is not None:
            from .schema import ensure_utc

            object.__setattr__(
                self,
                "build_date",
                ensure_utc(
                    self.build_date
                ),
            )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class KubernetesClusterCollection:
    """Detailed Kubernetes cluster-domain collection."""

    cluster: KubernetesClusterIdentity

    connection: KubernetesConnectionInfo

    version: KubernetesServerVersion | None = None

    discovery: KubernetesDiscoveryResult = field(
        default_factory=KubernetesDiscoveryResult
    )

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
    """Normalize bounded optional version text."""

    if value is None:
        return None

    selected = str(
        value
    ).strip()

    if not selected:
        return None

    return selected[
        :MAX_VERSION_FIELD_LENGTH
    ]


def _safe_server(
    server: str | None,
) -> str | None:
    """
    Return safe API-server origin.

    User information and URL credentials are deliberately excluded even if
    an unusual explicit URL supplied them.
    """

    if not server:
        return None

    try:
        parsed = urlsplit(
            server
        )
    except ValueError:
        return None

    if not parsed.scheme:
        return None

    hostname = parsed.hostname

    if not hostname:
        return None

    if ":" in hostname:
        hostname = (
            "["
            + hostname
            + "]"
        )

    port = (
        ":"
        + str(parsed.port)
        if parsed.port
        else ""
    )

    return (
        parsed.scheme
        + "://"
        + hostname
        + port
    )


def _cluster_name(
    connection: KubernetesConnectionInfo,
) -> str:
    """Derive a human-readable non-secret cluster name."""

    if connection.context:
        return connection.context

    server = _safe_server(
        connection.server
    )

    if server:
        try:
            hostname = urlsplit(
                server
            ).hostname

            if hostname:
                return hostname
        except ValueError:
            pass

    return "kubernetes-cluster"


def server_version_from_response(
    value: Mapping[str, Any],
) -> KubernetesServerVersion:
    """Parse the Kubernetes /version response."""

    return KubernetesServerVersion(
        major=_text(
            value.get("major")
        ),
        minor=_text(
            value.get("minor")
        ),
        git_version=_text(
            value.get("gitVersion")
        ),
        git_commit=_text(
            value.get("gitCommit")
        ),
        git_tree_state=_text(
            value.get("gitTreeState")
        ),
        build_date=(
            parse_kubernetes_timestamp(
                value.get("buildDate")
            )
        ),
        go_version=_text(
            value.get("goVersion")
        ),
        compiler=_text(
            value.get("compiler")
        ),
        platform=_text(
            value.get("platform")
        ),
    )


def normalized_kubernetes_version(
    version: KubernetesServerVersion | None,
) -> str | None:
    """Return normalized major.minor version."""

    if version is None:
        return None

    if version.major and version.minor:
        # Kubernetes sometimes reports minor strings such as "31+".
        minor_match = re.match(
            r"^\d+",
            version.minor,
        )

        minor = (
            minor_match.group(0)
            if minor_match
            else version.minor
        )

        return (
            version.major
            + "."
            + minor
        )

    if version.git_version:
        return (
            version.git_version.lstrip(
                "v"
            )
        )

    return None


def _api_version_resource_id(
    cluster_id: str,
    *,
    group: str,
    version: str,
) -> str:
    """Build a stable API group/version resource ID."""

    group_name = (
        group
        if group
        else "core"
    )

    return (
        cluster_id
        + "/api-version/"
        + group_name
        + "/"
        + version
    )


# ---------------------------------------------------------------------------
# Server version
# ---------------------------------------------------------------------------

def collect_server_version(
    client: KubernetesAPIClient,
) -> tuple[
    KubernetesServerVersion | None,
    KubernetesAPIObservation,
    KubernetesCollectorIssue | None,
]:
    """Collect Kubernetes API-server version."""

    placeholder = (
        KubernetesGroupVersionResource(
            group="",
            version="v1",
            resource="version",
            kind="Version",
            scope=(
                KubernetesResourceScope.CLUSTER
            ),
            namespaced=False,
        )
    )

    started_at = utc_now()
    monotonic_start = (
        time.monotonic()
    )

    try:
        value = client.get_path(
            VERSION_PATH
        )

        finished_at = utc_now()

        return (
            server_version_from_response(
                value
            ),
            KubernetesAPIObservation(
                operation="get_version",
                gvr=placeholder,
                started_at=started_at,
                finished_at=(
                    finished_at
                ),
                duration_seconds=(
                    time.monotonic()
                    - monotonic_start
                ),
                outcome=(
                    KubernetesAccessOutcome.ALLOWED
                ),
                status_code=200,
                attributes={
                    "path": VERSION_PATH,
                },
            ),
            None,
        )

    except Exception as error:
        finished_at = utc_now()

        status = getattr(
            error,
            "status",
            None,
        )

        outcome = (
            KubernetesAccessOutcome.UNAUTHORIZED
            if status == 401
            else KubernetesAccessOutcome.FORBIDDEN
            if status == 403
            else KubernetesAccessOutcome.NOT_FOUND
            if status == 404
            else KubernetesAccessOutcome.UNAVAILABLE
            if status in {
                408,
                429,
                500,
                502,
                503,
                504,
            }
            else KubernetesAccessOutcome.ERROR
        )

        issue = KubernetesCollectorIssue(
            domain=KubernetesDomain.CLUSTER,
            code="server_version_unavailable",
            message=(
                "Kubernetes API-server version "
                "could not be collected."
            ),
            severity=(
                KubernetesIssueSeverity.WARNING
            ),
            observed_at=finished_at,
            api_group="",
            api_version="v1",
            api_resource="version",
            access_outcome=outcome,
            retryable=(
                outcome
                == KubernetesAccessOutcome.UNAVAILABLE
            ),
            attributes={
                "error_type": (
                    type(error).__name__
                ),
                "status": status,
            },
        )

        observation = (
            KubernetesAPIObservation(
                operation="get_version",
                gvr=placeholder,
                started_at=started_at,
                finished_at=(
                    finished_at
                ),
                duration_seconds=(
                    time.monotonic()
                    - monotonic_start
                ),
                outcome=outcome,
                status_code=status,
                error_type=(
                    type(error).__name__
                ),
                error_message=_text(
                    getattr(
                        error,
                        "reason",
                        None,
                    )
                ),
                attributes={
                    "path": VERSION_PATH,
                },
            )
        )

        return (
            None,
            observation,
            issue,
        )


# ---------------------------------------------------------------------------
# Cluster identity
# ---------------------------------------------------------------------------

def build_cluster_identity(
    *,
    connection: KubernetesConnectionInfo,
    version: KubernetesServerVersion | None,
    observed_at: datetime | None = None,
) -> KubernetesClusterIdentity:
    """Build stable cluster identity from safe connection provenance."""

    observed_at = (
        observed_at
        or utc_now()
    )

    ca_hash = (
        certificate_authority_hash(
            connection.certificate_authority
        )
    )

    safe_server = _safe_server(
        connection.server
    )

    cluster_id = stable_cluster_id(
        server=safe_server,
        certificate_authority_hash_value=(
            ca_hash
        ),
        context=connection.context,
    )

    normalized_version = (
        normalized_kubernetes_version(
            version
        )
    )

    return KubernetesClusterIdentity(
        cluster_id=cluster_id,
        name=_cluster_name(
            connection
        ),
        server=safe_server,
        context=connection.context,
        kubernetes_version=(
            normalized_version
        ),
        platform=(
            version.platform
            if version
            else None
        ),
        git_version=(
            version.git_version
            if version
            else None
        ),
        git_commit=(
            version.git_commit
            if version
            else None
        ),
        build_date=(
            version.build_date
            if version
            else None
        ),
        api_server_certificate_authority_hash=(
            ca_hash
        ),
        in_cluster=(
            connection.in_cluster
        ),
        observed_at=observed_at,
        attributes={
            "authentication_type": (
                connection.authentication_type
            ),
            "verify_ssl": (
                connection.verify_ssl
            ),
            "client_version": (
                connection.client_version
            ),
        },
    )


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _cluster_resource(
    cluster: KubernetesClusterIdentity,
    *,
    version: KubernetesServerVersion | None,
) -> KubernetesResource:
    """Build root cluster resource."""

    return KubernetesResource(
        resource_id=cluster_resource_id(
            cluster.cluster_id
        ),
        cluster_id=(
            cluster.cluster_id
        ),
        kind=(
            KubernetesResourceKind.CLUSTER
        ),
        name=cluster.name,
        api_version="internal/v1",
        kubernetes_kind="Cluster",
        state=KubernetesState.ACTIVE,
        scope=(
            KubernetesResourceScope.CLUSTER
        ),
        attributes={
            "server": cluster.server,
            "context": cluster.context,
            "kubernetes_version": (
                cluster.kubernetes_version
            ),
            "git_version": (
                cluster.git_version
            ),
            "git_commit": (
                cluster.git_commit
            ),
            "platform": (
                cluster.platform
            ),
            "build_date": (
                cluster.build_date
            ),
            "in_cluster": (
                cluster.in_cluster
            ),
            "api_server_ca_hash": (
                cluster.api_server_certificate_authority_hash
            ),
            "major": (
                version.major
                if version
                else None
            ),
            "minor": (
                version.minor
                if version
                else None
            ),
            "git_tree_state": (
                version.git_tree_state
                if version
                else None
            ),
            "go_version": (
                version.go_version
                if version
                else None
            ),
            "compiler": (
                version.compiler
                if version
                else None
            ),
            **dict(
                cluster.attributes
            ),
        },
        labels={
            "kubernetes.cluster.name": (
                cluster.name
            ),
        },
        observed_at=(
            cluster.observed_at
        ),
    )


def _discovery_resources(
    *,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> tuple[
    tuple[
        KubernetesResource,
        ...
    ],
    tuple[
        KubernetesRelationship,
        ...
    ],
]:
    """Convert API discovery into resources and topology."""

    resources: list[
        KubernetesResource
    ] = []

    relationships: list[
        KubernetesRelationship
    ] = []

    observed_at = (
        cluster.observed_at
    )

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    grouped: dict[
        str,
        list[
            KubernetesGroupVersionResource
        ],
    ] = {}

    for gvr in discovery.resources[
        :MAX_API_RESOURCES
    ]:
        grouped.setdefault(
            gvr.group,
            [],
        ).append(gvr)

    for group, gvrs in sorted(
        grouped.items(),
        key=lambda item: item[0],
    )[
        :MAX_API_GROUPS
    ]:
        group_name = (
            group
            if group
            else "core"
        )

        group_id = (
            api_group_resource_id(
                cluster.cluster_id,
                group,
            )
        )

        preferred_version = (
            discovery.preferred_versions.get(
                group
            )
            or (
                "v1"
                if not group
                else None
            )
        )

        versions = tuple(
            sorted(
                {
                    gvr.version
                    for gvr
                    in gvrs
                }
            )
        )

        resources.append(
            KubernetesResource(
                resource_id=group_id,
                cluster_id=(
                    cluster.cluster_id
                ),
                kind=(
                    KubernetesResourceKind.API_GROUP
                ),
                name=group_name,
                api_version="internal/v1",
                kubernetes_kind=(
                    "APIGroup"
                ),
                state=(
                    KubernetesState.ACTIVE
                ),
                scope=(
                    KubernetesResourceScope.CLUSTER
                ),
                parent_resource_id=(
                    root_id
                ),
                attributes={
                    "group": group,
                    "versions": versions,
                    "preferred_version": (
                        preferred_version
                    ),
                    "resource_count": (
                        len(gvrs)
                    ),
                },
                observed_at=(
                    observed_at
                ),
            )
        )

        relationships.append(
            KubernetesRelationship(
                source_resource_id=root_id,
                target_resource_id=group_id,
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
        )

        for version_name in versions:
            version_id = (
                _api_version_resource_id(
                    cluster.cluster_id,
                    group=group,
                    version=(
                        version_name
                    ),
                )
            )

            resources.append(
                KubernetesResource(
                    resource_id=(
                        version_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    kind=(
                        KubernetesResourceKind.API_RESOURCE
                    ),
                    name=(
                        group_name
                        + "/"
                        + version_name
                    ),
                    api_version=(
                        "internal/v1"
                    ),
                    kubernetes_kind=(
                        "APIVersion"
                    ),
                    state=(
                        KubernetesState.ACTIVE
                    ),
                    scope=(
                        KubernetesResourceScope.CLUSTER
                    ),
                    parent_resource_id=(
                        group_id
                    ),
                    attributes={
                        "group": group,
                        "version": (
                            version_name
                        ),
                        "preferred": (
                            version_name
                            == preferred_version
                        ),
                        "discovery_type": (
                            "api_version"
                        ),
                    },
                    observed_at=(
                        observed_at
                    ),
                )
            )

            relationships.append(
                KubernetesRelationship(
                    source_resource_id=(
                        group_id
                    ),
                    target_resource_id=(
                        version_id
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
            )

        for gvr in sorted(
            gvrs,
            key=lambda item: (
                item.version,
                item.resource,
            ),
        ):
            resource_id = (
                api_resource_resource_id(
                    cluster.cluster_id,
                    gvr,
                )
            )

            version_id = (
                _api_version_resource_id(
                    cluster.cluster_id,
                    group=group,
                    version=(
                        gvr.version
                    ),
                )
            )

            resources.append(
                KubernetesResource(
                    resource_id=(
                        resource_id
                    ),
                    cluster_id=(
                        cluster.cluster_id
                    ),
                    kind=(
                        KubernetesResourceKind.API_RESOURCE
                    ),
                    name=gvr.resource,
                    api_version=(
                        gvr.api_version
                    ),
                    kubernetes_kind=(
                        gvr.kind
                        or "APIResource"
                    ),
                    state=(
                        KubernetesState.ACTIVE
                    ),
                    scope=gvr.scope,
                    parent_resource_id=(
                        version_id
                    ),
                    attributes={
                        "group": gvr.group,
                        "version": (
                            gvr.version
                        ),
                        "resource": (
                            gvr.resource
                        ),
                        "kind": gvr.kind,
                        "namespaced": (
                            gvr.namespaced
                        ),
                        "verbs": (
                            gvr.verbs
                        ),
                        "short_names": (
                            gvr.short_names
                        ),
                        "categories": (
                            gvr.categories
                        ),
                        "preferred": (
                            gvr.preferred
                        ),
                        "identity": (
                            gvr.identity
                        ),
                        "discovery_type": (
                            "api_resource"
                        ),
                    },
                    labels={
                        "kubernetes.api.group": (
                            gvr.group
                            or "core"
                        ),
                        "kubernetes.api.version": (
                            gvr.version
                        ),
                        "kubernetes.api.resource": (
                            gvr.resource
                        ),
                    },
                    observed_at=(
                        observed_at
                    ),
                )
            )

            relationships.append(
                KubernetesRelationship(
                    source_resource_id=(
                        version_id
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
            )

    return (
        tuple(resources),
        tuple(relationships),
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _cluster_metrics(
    *,
    cluster: KubernetesClusterIdentity,
    discovery: KubernetesDiscoveryResult,
) -> tuple[
    KubernetesMetric,
    ...
]:
    """Build cluster discovery metrics."""

    root_id = cluster_resource_id(
        cluster.cluster_id
    )

    observed_at = (
        cluster.observed_at
    )

    groups = {
        gvr.group
        for gvr
        in discovery.resources
    }

    namespaced = sum(
        1
        for gvr
        in discovery.resources
        if gvr.namespaced is True
    )

    cluster_scoped = sum(
        1
        for gvr
        in discovery.resources
        if gvr.namespaced is False
    )

    listable = sum(
        1
        for gvr
        in discovery.resources
        if "list" in gvr.verbs
    )

    watchable = sum(
        1
        for gvr
        in discovery.resources
        if "watch" in gvr.verbs
    )

    writable = sum(
        1
        for gvr
        in discovery.resources
        if any(
            verb in gvr.verbs
            for verb in (
                "create",
                "update",
                "patch",
                "delete",
            )
        )
    )

    return (
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.groups"
            ),
            value=float(
                len(groups)
            ),
            unit="{group}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.resources"
            ),
            value=float(
                len(
                    discovery.resources
                )
            ),
            unit="{resource}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.resources.namespaced"
            ),
            value=float(namespaced),
            unit="{resource}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.resources.cluster_scoped"
            ),
            value=float(
                cluster_scoped
            ),
            unit="{resource}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.resources.listable"
            ),
            value=float(listable),
            unit="{resource}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.resources.watchable"
            ),
            value=float(watchable),
            unit="{resource}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.resources.writable"
            ),
            value=float(writable),
            unit="{resource}",
            timestamp=observed_at,
        ),
        KubernetesMetric(
            resource_id=root_id,
            cluster_id=(
                cluster.cluster_id
            ),
            name=(
                "kubernetes.api.discovery_issues"
            ),
            value=float(
                len(
                    discovery.issues
                )
            ),
            unit="{issue}",
            timestamp=observed_at,
        ),
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_cluster_domain(
    *,
    client: KubernetesAPIClient,
) -> KubernetesClusterCollection:
    """
    Collect cluster identity and API discovery.

    The caller should retain both `client` and `result.discovery` for all
    later Kubernetes collectors.
    """

    observed_at = utc_now()

    connection = (
        client.connection_info
    )

    (
        version,
        version_observation,
        version_issue,
    ) = collect_server_version(
        client
    )

    cluster = build_cluster_identity(
        connection=connection,
        version=version,
        observed_at=observed_at,
    )

    discovery = client.discover()

    resources: list[
        KubernetesResource
    ] = [
        _cluster_resource(
            cluster,
            version=version,
        )
    ]

    relationships: list[
        KubernetesRelationship
    ] = []

    (
        discovery_resources,
        discovery_relationships,
    ) = _discovery_resources(
        cluster=cluster,
        discovery=discovery,
    )

    resources.extend(
        discovery_resources
    )

    relationships.extend(
        discovery_relationships
    )

    issues: list[
        KubernetesCollectorIssue
    ] = list(
        discovery.issues
    )

    if version_issue is not None:
        issues.append(
            version_issue
        )

    api_observations = (
        version_observation,
        *discovery.observations,
    )

    metrics = _cluster_metrics(
        cluster=cluster,
        discovery=discovery,
    )

    group_counts = Counter(
        gvr.group
        or "core"
        for gvr
        in discovery.resources
    )

    version_counts = Counter(
        gvr.api_version
        for gvr
        in discovery.resources
    )

    denied_discovery_count = sum(
        1
        for issue
        in discovery.issues
        if issue.access_outcome
        in {
            KubernetesAccessOutcome.FORBIDDEN,
            KubernetesAccessOutcome.UNAUTHORIZED,
        }
    )

    return KubernetesClusterCollection(
        cluster=cluster,
        connection=connection,
        version=version,
        discovery=discovery,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=metrics,
        issues=tuple(issues),
        api_observations=(
            api_observations
        ),
        attributes={
            "cluster_id": (
                cluster.cluster_id
            ),
            "cluster_name": (
                cluster.name
            ),
            "server": cluster.server,
            "context": cluster.context,
            "in_cluster": (
                cluster.in_cluster
            ),
            "authentication_type": (
                connection.authentication_type
            ),
            "verify_ssl": (
                connection.verify_ssl
            ),
            "kubernetes_version": (
                cluster.kubernetes_version
            ),
            "git_version": (
                cluster.git_version
            ),
            "git_commit": (
                cluster.git_commit
            ),
            "platform": (
                cluster.platform
            ),
            "discovered_resource_count": (
                len(
                    discovery.resources
                )
            ),
            "discovered_group_count": (
                len(group_counts)
            ),
            "groups": dict(
                sorted(
                    group_counts.items()
                )
            ),
            "api_versions": dict(
                sorted(
                    version_counts.items()
                )
            ),
            "preferred_versions": dict(
                discovery.preferred_versions
            ),
            "discovery_issue_count": (
                len(
                    discovery.issues
                )
            ),
            "denied_discovery_count": (
                denied_discovery_count
            ),
        },
    )


def collect_cluster_result(
    *,
    client: KubernetesAPIClient,
) -> KubernetesCollectionResult:
    """Collect cluster through the shared domain contract."""

    collected = (
        collect_cluster_domain(
            client=client
        )
    )

    return KubernetesCollectionResult(
        domain=KubernetesDomain.CLUSTER,
        cluster=collected.cluster,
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
        observed_at=(
            collected.cluster.observed_at
        ),
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "KubernetesClusterCollection",
    "KubernetesServerVersion",
    "build_cluster_identity",
    "collect_cluster_domain",
    "collect_cluster_result",
    "collect_server_version",
    "normalized_kubernetes_version",
    "server_version_from_response",
]
