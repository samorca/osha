"""
Canonical cloud-resource normalization for the OSHA cloud collector.

This module converts provider-native resource records into provider-neutral
CloudResource objects.

It centralizes normalization of:

- canonical resource identity
- provider-native identity
- ResourceKind
- OperationalState
- HealthStatus
- resource names
- regions and availability zones
- creation/update timestamps
- tags and labels
- safe provider attributes
- normalization provenance
- normalization warnings

Provider adapters should use this module rather than constructing
CloudResource objects independently.

Security boundary:

Provider SDK clients, credentials, passwords, private keys, tokens, client
secrets, authorization headers, cookies, message bodies, and customer
payloads must never be placed in provider_data or normalization warnings.
"""

from __future__ import annotations

from collections.abc import (
    Iterable,
    Mapping,
)
from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudResource,
    HealthStatus,
    OperationalState,
    ResourceKind,
)
from .context import (
    NormalizationContext,
    NormalizationDomain,
    NormalizationInputKind,
    NormalizationWarning,
    NormalizationWarningCode,
)
from .identifiers import (
    NormalizedResourceIdentity,
    normalize_resource_identity,
)
from .values import (
    normalize_datetime,
    normalize_enum,
    normalize_safe_attributes,
    normalize_string,
    normalize_string_mapping,
    normalize_tags,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _enum_member(
    enum_type: type[Enum],
    *names: str,
) -> Enum | None:
    """
    Return first available enum member.

    This keeps normalization compatible with projects whose core enums may
    not yet expose every optional member.
    """

    for name in names:
        if hasattr(
            enum_type,
            name,
        ):
            return getattr(
                enum_type,
                name,
            )

    return None


def _enum_default(
    enum_type: type[Enum],
    *preferred_names: str,
) -> Enum:
    """Return a safe enum default."""

    member = _enum_member(
        enum_type,
        *preferred_names,
        "UNKNOWN",
    )

    if member is not None:
        return member

    return next(
        iter(
            enum_type
        )
    )


def _enum_aliases(
    enum_type: type[Enum],
    definitions: Mapping[
        str,
        tuple[str, ...],
    ],
) -> dict[
    str,
    Enum,
]:
    """Build aliases only for members present in the target enum."""

    aliases: dict[
        str,
        Enum,
    ] = {}

    for member_name, values in (
        definitions.items()
    ):
        member = _enum_member(
            enum_type,
            member_name,
        )

        if member is None:
            continue

        for value in values:
            aliases[
                value.lower()
            ] = member

    return aliases


# ---------------------------------------------------------------------------
# State aliases
# ---------------------------------------------------------------------------

OPERATIONAL_STATE_ALIASES: Mapping[
    str,
    OperationalState,
] = MappingProxyType(
    _enum_aliases(
        OperationalState,
        {
            "RUNNING": (
                "running",
                "run",
                "started",
                "online",
                "ready",
                "available",
                "operational",
                "up",
            ),
            "ACTIVE": (
                "active",
                "activated",
                "enabled",
                "serving",
            ),
            "STARTING": (
                "starting",
                "booting",
                "initializing",
            ),
            "PENDING": (
                "pending",
                "queued",
                "waiting",
            ),
            "PROVISIONING": (
                "provisioning",
                "creating",
                "deploying",
                "configuring",
            ),
            "UPDATING": (
                "updating",
                "modifying",
                "patching",
                "resizing",
            ),
            "STOPPING": (
                "stopping",
                "shutting down",
                "shutting_down",
                "deactivating",
            ),
            "STOPPED": (
                "stopped",
                "offline",
                "down",
                "terminated",
                "deallocated",
            ),
            "SUSPENDED": (
                "suspended",
                "paused",
                "frozen",
            ),
            "DELETED": (
                "deleted",
                "removed",
                "destroyed",
            ),
            "FAILED": (
                "failed",
                "failure",
                "provisioning failed",
            ),
            "ERROR": (
                "error",
                "faulted",
                "fault",
                "broken",
            ),
            "UNKNOWN": (
                "unknown",
                "undefined",
                "not available",
            ),
        },
    )
)


# ---------------------------------------------------------------------------
# Health aliases
# ---------------------------------------------------------------------------

HEALTH_STATUS_ALIASES: Mapping[
    str,
    HealthStatus,
] = MappingProxyType(
    _enum_aliases(
        HealthStatus,
        {
            "HEALTHY": (
                "healthy",
                "ok",
                "good",
                "available",
                "ready",
                "normal",
                "passing",
                "up",
            ),
            "DEGRADED": (
                "degraded",
                "warning",
                "warn",
                "impaired",
                "partially available",
                "partial",
            ),
            "UNHEALTHY": (
                "unhealthy",
                "not healthy",
                "failing",
                "unavailable",
                "down",
            ),
            "CRITICAL": (
                "critical",
                "fatal",
                "severe",
                "emergency",
            ),
            "UNKNOWN": (
                "unknown",
                "not available",
                "undefined",
                "not reported",
            ),
        },
    )
)


# ---------------------------------------------------------------------------
# Resource-kind aliases
# ---------------------------------------------------------------------------

RESOURCE_KIND_ALIASES: Mapping[
    str,
    ResourceKind,
] = MappingProxyType(
    _enum_aliases(
        ResourceKind,
        {
            "COMPUTE_INSTANCE": (
                "compute.instance",
                "instance",
                "virtual machine",
                "virtual_machine",
                "vm",
                "server",
            ),
            "COMPUTE_IMAGE": (
                "compute.image",
                "machine image",
                "virtual machine image",
                "ami",
            ),
            "COMPUTE_TEMPLATE": (
                "compute.template",
                "launch template",
                "instance template",
                "machine template",
            ),
            "COMPUTE_GROUP": (
                "compute.group",
                "autoscaling group",
                "auto scaling group",
                "instance group",
                "scale set",
            ),
            "CONTAINER": (
                "container",
                "container instance",
                "container task",
            ),
            "CONTAINER_CLUSTER": (
                "container.cluster",
                "container cluster",
                "kubernetes cluster",
                "k8s cluster",
            ),
            "DATABASE": (
                "database",
                "database instance",
                "managed database",
            ),
            "DATABASE_INSTANCE": (
                "database.instance",
                "db instance",
                "database server",
            ),
            "DATABASE_CLUSTER": (
                "database.cluster",
                "db cluster",
                "database cluster",
            ),
            "DATABASE_REPLICA": (
                "database.replica",
                "read replica",
                "database replica",
            ),
            "NETWORK": (
                "network",
                "virtual network",
                "vpc",
                "vnet",
            ),
            "SUBNET": (
                "network.subnet",
                "subnet",
            ),
            "ROUTE_TABLE": (
                "network.route_table",
                "route table",
            ),
            "FIREWALL": (
                "network.firewall",
                "firewall",
                "security group",
            ),
            "LOAD_BALANCER": (
                "network.load_balancer",
                "load balancer",
                "load_balancer",
            ),
            "DNS_ZONE": (
                "network.dns_zone",
                "dns zone",
            ),
            "PUBLIC_IP": (
                "network.public_ip",
                "public ip",
                "elastic ip",
            ),
            "STORAGE_VOLUME": (
                "storage.volume",
                "block volume",
                "disk",
                "volume",
            ),
            "STORAGE_BUCKET": (
                "storage.bucket",
                "object storage",
                "bucket",
                "container storage",
            ),
            "STORAGE_FILE_SYSTEM": (
                "storage.file_system",
                "file system",
                "filesystem",
                "file share",
            ),
            "STORAGE_SNAPSHOT": (
                "storage.snapshot",
                "snapshot",
                "volume snapshot",
            ),
            "IDENTITY_USER": (
                "identity.user",
                "iam user",
                "user identity",
                "directory user",
            ),
            "IDENTITY_GROUP": (
                "identity.group",
                "iam group",
                "directory group",
            ),
            "IDENTITY_ROLE": (
                "identity.role",
                "iam role",
                "role",
            ),
            "IDENTITY_POLICY": (
                "identity.policy",
                "iam policy",
                "access policy",
            ),
            "SERVICE": (
                "service",
                "managed service",
                "cloud service",
            ),
            "SERVERLESS_FUNCTION": (
                "service.serverless",
                "serverless function",
                "function",
                "lambda",
            ),
            "API_GATEWAY": (
                "service.api_gateway",
                "api gateway",
                "api management",
            ),
            "QUEUE": (
                "service.queue",
                "queue",
                "message queue",
            ),
            "TOPIC": (
                "service.topic",
                "topic",
                "notification topic",
            ),
            "STREAM": (
                "service.stream",
                "stream",
                "event stream",
            ),
            "UNKNOWN": (
                "unknown",
                "other",
                "unclassified",
            ),
        },
    )
)


# ---------------------------------------------------------------------------
# Normalized resource input
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceNormalizationInput:
    """
    Provider-neutral input accepted by ResourceNormalizer.

    Provider adapters extract SDK objects into this safe structure before
    canonical resource construction.
    """

    kind: ResourceKind | str

    native_id: str | None = None

    identity_material: str | None = None

    name: Any = None

    region: Any = None

    availability_zone: Any = None

    state: Any = None

    health: Any = None

    created_at: Any = None

    updated_at: Any = None

    tags: Any = None

    labels: Any = None

    attributes: Any = None

    provider_data: Any = None

    global_resource: bool = False

    source_resource_type: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        if (
            self.native_id is None
            and self.identity_material is None
        ):
            raise ValueError(
                "native_id or identity_material "
                "must be provided"
            )


# ---------------------------------------------------------------------------
# Normalization result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceNormalizationResult:
    """Canonical resource plus final normalization context."""

    resource: CloudResource

    identity: NormalizedResourceIdentity

    context: NormalizationContext

    warnings: tuple[
        NormalizationWarning,
        ...
    ]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "warnings",
            tuple(
                self.warnings
            ),
        )

    @property
    def warning_count(
        self,
    ) -> int:
        """Return number of resource normalization warnings."""

        return len(
            self.warnings
        )

    @property
    def has_errors(
        self,
    ) -> bool:
        """Return whether final context includes error warnings."""

        return self.context.has_errors


# ---------------------------------------------------------------------------
# Resource normalizer
# ---------------------------------------------------------------------------

class ResourceNormalizer:
    """Construct canonical CloudResource objects."""

    __slots__ = (
        "_context",
    )

    def __init__(
        self,
        context: NormalizationContext,
    ) -> None:
        self._context = context.child(
            input_kind=(
                NormalizationInputKind.INVENTORY
            ),
        )

    @property
    def context(
        self,
    ) -> NormalizationContext:
        """Return root resource-normalization context."""

        return self._context

    # ------------------------------------------------------------------
    # Main normalization
    # ------------------------------------------------------------------

    def normalize(
        self,
        value: ResourceNormalizationInput,
    ) -> ResourceNormalizationResult:
        """Normalize one provider-native resource input."""

        context = self._context

        if value.source_resource_type:
            context = context.with_provenance(
                source_resource_type=(
                    value.source_resource_type
                ),
            )

        region, context = normalize_string(
            value.region,
            context=context,
            field="region",
            default=(
                None
                if value.global_resource
                else context.region
            ),
        )

        availability_zone, context = normalize_string(
            value.availability_zone,
            context=context,
            field="availability_zone",
            default=(
                None
                if value.global_resource
                else context.availability_zone
            ),
        )

        identity, context = (
            normalize_resource_identity(
                context,
                kind=(
                    value.kind
                ),
                native_id=(
                    value.native_id
                ),
                identity_material=(
                    value.identity_material
                ),
                region=region,
                global_resource=(
                    value.global_resource
                ),
            )
        )

        kind, context = self.normalize_kind(
            value.kind,
            context=context,
        )

        name, context = normalize_string(
            value.name,
            context=context,
            field="name",
            default=None,
            max_length=1024,
        )

        state, context = self.normalize_state(
            value.state,
            context=context,
        )

        health, context = self.normalize_health(
            value.health,
            context=context,
        )

        created_at, context = (
            normalize_datetime(
                value.created_at,
                context=context,
                field="created_at",
                default=None,
            )
        )

        updated_at, context = (
            normalize_datetime(
                value.updated_at,
                context=context,
                field="updated_at",
                default=None,
            )
        )

        tags, context = normalize_tags(
            value.tags,
            context=context,
            field="tags",
        )

        labels, context = (
            normalize_string_mapping(
                value.labels,
                context=context,
                field="labels",
            )
        )

        attributes, context = (
            normalize_safe_attributes(
                value.attributes,
                context=context,
                field="attributes",
            )
        )

        provider_data, context = (
            normalize_safe_attributes(
                value.provider_data,
                context=context,
                field="provider_data",
            )
        )

        canonical_attributes = dict(
            attributes
        )

        canonical_attributes.update(
            {
                "normalization.collection_id": (
                    context.collection_id
                ),
                "normalization.domain": (
                    context.domain.value
                ),
                "normalization.input_kind": (
                    context.input_kind.value
                ),
                "normalization.warning_count": (
                    context.warning_count
                ),
                "normalization.identity.opaque": (
                    identity.opaque
                ),
            }
        )

        if (
            context.provenance.source_service
            is not None
        ):
            canonical_attributes[
                "normalization.source.service"
            ] = (
                context.provenance.source_service
            )

        if (
            context.provenance.source_operation
            is not None
        ):
            canonical_attributes[
                "normalization.source.operation"
            ] = (
                context.provenance.source_operation
            )

        if value.metadata:
            metadata, context = (
                normalize_safe_attributes(
                    value.metadata,
                    context=context,
                    field="normalization_metadata",
                )
            )

            for key, item in (
                metadata.items()
            ):
                canonical_attributes[
                    "normalization."
                    + key
                ] = item

        resource = CloudResource(
            resource_id=(
                identity.resource_id
            ),
            native_id=(
                identity.native_id
            ),
            kind=kind,
            provider=(
                context.provider
            ),
            platform=(
                context.platform
            ),
            account_id=(
                context.account_id
            ),
            name=name,
            region=region,
            availability_zone=(
                availability_zone
            ),
            state=state,
            health=health,
            created_at=created_at,
            updated_at=updated_at,
            tags=tags,
            labels=labels,
            attributes=(
                canonical_attributes
            ),
            provider_data=(
                provider_data
            ),
        )

        return ResourceNormalizationResult(
            resource=resource,
            identity=identity,
            context=context,
            warnings=(
                context.warnings
            ),
        )

    # ------------------------------------------------------------------
    # Resource kind
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_kind(
        value: ResourceKind | str,
        *,
        context: NormalizationContext,
    ) -> tuple[
        ResourceKind,
        NormalizationContext,
    ]:
        """Normalize ResourceKind with conservative aliases."""

        default = _enum_default(
            ResourceKind,
            "UNKNOWN",
            "OTHER",
        )

        if isinstance(
            value,
            ResourceKind,
        ):
            return (
                value,
                context,
            )

        kind, context = normalize_enum(
            value,
            ResourceKind,
            aliases=(
                RESOURCE_KIND_ALIASES
            ),
            context=context,
            field="kind",
            default=default,
        )

        assert kind is not None

        if kind == default:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_RESOURCE_TYPE,
                (
                    "Provider resource type could "
                    "not be mapped to a known "
                    "ResourceKind."
                ),
                field="kind",
                native_value=value,
            )

        return (
            kind,
            context,
        )

    # ------------------------------------------------------------------
    # Operational state
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_state(
        value: Any,
        *,
        context: NormalizationContext,
    ) -> tuple[
        OperationalState,
        NormalizationContext,
    ]:
        """Normalize provider operational state."""

        default = _enum_default(
            OperationalState,
            "UNKNOWN",
        )

        if value is None:
            return (
                default,
                context,
            )

        state, context = normalize_enum(
            value,
            OperationalState,
            aliases=(
                OPERATIONAL_STATE_ALIASES
            ),
            context=context,
            field="state",
            default=default,
        )

        assert state is not None

        if state == default:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_STATE,
                (
                    "Provider operational state "
                    "could not be mapped."
                ),
                field="state",
                native_value=value,
            )

        return (
            state,
            context,
        )

    # ------------------------------------------------------------------
    # Health
    # ------------------------------------------------------------------

    @staticmethod
    def normalize_health(
        value: Any,
        *,
        context: NormalizationContext,
    ) -> tuple[
        HealthStatus,
        NormalizationContext,
    ]:
        """Normalize provider health state."""

        default = _enum_default(
            HealthStatus,
            "UNKNOWN",
        )

        if value is None:
            return (
                default,
                context,
            )

        health, context = normalize_enum(
            value,
            HealthStatus,
            aliases=(
                HEALTH_STATUS_ALIASES
            ),
            context=context,
            field="health",
            default=default,
        )

        assert health is not None

        if health == default:
            context = context.warn(
                NormalizationWarningCode.UNKNOWN_HEALTH,
                (
                    "Provider health value could "
                    "not be mapped."
                ),
                field="health",
                native_value=value,
            )

        return (
            health,
            context,
        )


# ---------------------------------------------------------------------------
# Batch normalization
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceNormalizationBatch:
    """Immutable batch of normalized resources."""

    results: tuple[
        ResourceNormalizationResult,
        ...
    ]

    context: NormalizationContext

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "results",
            tuple(
                self.results
            ),
        )

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return normalized resources."""

        return tuple(
            result.resource
            for result
            in self.results
        )

    @property
    def warnings(
        self,
    ) -> tuple[
        NormalizationWarning,
        ...
    ]:
        """Return unique warnings from normalized results."""

        warnings: list[
            NormalizationWarning
        ] = []

        seen: set[
            tuple[
                str,
                str,
                str | None,
                str | None,
            ]
        ] = set()

        for result in self.results:
            for warning in result.warnings:
                key = (
                    warning.code.value,
                    warning.message,
                    warning.field,
                    warning.resource_id,
                )

                if key in seen:
                    continue

                seen.add(
                    key
                )

                warnings.append(
                    warning
                )

        return tuple(
            warnings
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return normalization batch summary."""

        return {
            "resource_count": (
                len(
                    self.results
                )
            ),
            "warning_count": (
                len(
                    self.warnings
                )
            ),
            "error_resource_count": sum(
                1
                for result
                in self.results
                if result.has_errors
            ),
            "collection_id": (
                self.context.collection_id
            ),
            "provider": (
                self.context.provider.value
            ),
            "account_id": (
                self.context.account_id
            ),
            "region": (
                self.context.region
            ),
        }


def normalize_resources(
    context: NormalizationContext,
    values: Iterable[
        ResourceNormalizationInput
    ],
) -> ResourceNormalizationBatch:
    """Normalize several resources under one collection context."""

    normalizer = ResourceNormalizer(
        context
    )

    results = tuple(
        normalizer.normalize(
            value
        )
        for value
        in values
    )

    return ResourceNormalizationBatch(
        results=results,
        context=(
            normalizer.context
        ),
    )


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

def normalize_resource(
    context: NormalizationContext,
    *,
    kind: ResourceKind | str,
    native_id: str | None = None,
    identity_material: str | None = None,
    name: Any = None,
    region: Any = None,
    availability_zone: Any = None,
    state: Any = None,
    health: Any = None,
    created_at: Any = None,
    updated_at: Any = None,
    tags: Any = None,
    labels: Any = None,
    attributes: Any = None,
    provider_data: Any = None,
    global_resource: bool = False,
    source_resource_type: str | None = None,
    metadata: Mapping[str, Any] | None = None,
) -> ResourceNormalizationResult:
    """Normalize one provider-native resource."""

    return ResourceNormalizer(
        context
    ).normalize(
        ResourceNormalizationInput(
            kind=kind,
            native_id=native_id,
            identity_material=(
                identity_material
            ),
            name=name,
            region=region,
            availability_zone=(
                availability_zone
            ),
            state=state,
            health=health,
            created_at=created_at,
            updated_at=updated_at,
            tags=tags,
            labels=labels,
            attributes=attributes,
            provider_data=(
                provider_data
            ),
            global_resource=(
                global_resource
            ),
            source_resource_type=(
                source_resource_type
            ),
            metadata=(
                metadata
                or {}
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "HEALTH_STATUS_ALIASES",
    "OPERATIONAL_STATE_ALIASES",
    "RESOURCE_KIND_ALIASES",
    "ResourceNormalizationBatch",
    "ResourceNormalizationInput",
    "ResourceNormalizationResult",
    "ResourceNormalizer",
    "normalize_resource",
    "normalize_resources",
]
