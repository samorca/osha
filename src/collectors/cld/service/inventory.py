"""
Managed cloud-service inventory for the OSHA cloud collector.

This module models provider-neutral application and platform services that
do not naturally belong to compute, database, network, or storage.

Examples include:

- serverless functions
- API gateways
- application services
- container services
- queues
- topics
- event buses
- streaming services
- search services
- CDN/distribution services
- managed caches not modeled as databases
- workflow services
- integration services

Provider adapters normalize native services into these models.

Examples of provider-native resources include:

- AWS Lambda
- AWS API Gateway
- AWS ECS services
- AWS SQS / SNS / EventBridge
- AWS Kinesis
- AWS CloudFront
- Azure Functions
- Azure App Service
- Azure Container Apps
- Azure Service Bus
- Azure Event Grid / Event Hubs
- Azure Front Door / CDN
- Google Cloud Functions
- Google Cloud Run
- Google Pub/Sub
- Google Eventarc
- Google Cloud CDN
- IBM Code Engine
- IBM Event Streams

Secret environment values, credentials, tokens, connection strings, private
keys, message contents, and customer payloads must never be stored here.
"""

from __future__ import annotations

from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    Attributes,
    CloudProvider,
    CloudRelationship,
    CloudResource,
    HealthStatus,
    OperationalState,
    RelationshipType,
    ResourceKind,
    ResourceRef,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        timezone.utc
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Service class
# ---------------------------------------------------------------------------

class ServiceClass(StrEnum):
    """High-level managed-service classification."""

    SERVERLESS = "serverless"

    APPLICATION = "application"

    CONTAINER = "container"

    API_GATEWAY = "api_gateway"

    QUEUE = "queue"

    TOPIC = "topic"

    MESSAGING = "messaging"

    EVENT_BUS = "event_bus"

    STREAM = "stream"

    SEARCH = "search"

    CDN = "cdn"

    WORKFLOW = "workflow"

    INTEGRATION = "integration"

    CACHE = "cache"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Service endpoint type
# ---------------------------------------------------------------------------

class ServiceEndpointType(StrEnum):
    """Managed-service endpoint type."""

    HTTP = "http"

    HTTPS = "https"

    TCP = "tcp"

    GRPC = "grpc"

    WEBSOCKET = "websocket"

    PROVIDER = "provider"

    PRIVATE = "private"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Scaling model
# ---------------------------------------------------------------------------

class ServiceScalingMode(StrEnum):
    """Managed-service scaling model."""

    FIXED = "fixed"

    MANUAL = "manual"

    AUTO = "auto"

    SERVERLESS = "serverless"

    ELASTIC = "elastic"

    PROVIDER_MANAGED = (
        "provider_managed"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Delivery semantics
# ---------------------------------------------------------------------------

class DeliverySemantics(StrEnum):
    """Messaging/event delivery semantics."""

    AT_MOST_ONCE = "at_most_once"

    AT_LEAST_ONCE = "at_least_once"

    EXACTLY_ONCE = "exactly_once"

    BEST_EFFORT = "best_effort"

    PROVIDER_MANAGED = (
        "provider_managed"
    )

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Endpoint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceEndpoint:
    """Public/private endpoint exposed by a managed service."""

    address: str

    endpoint_type: ServiceEndpointType = (
        ServiceEndpointType.UNKNOWN
    )

    port: int | None = None

    public: bool | None = None

    primary: bool = False

    network_resource_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "address",
            _require_text(
                "address",
                self.address,
            ),
        )

        if self.port is not None:
            if not (
                0
                <= self.port
                <= 65535
            ):
                raise ValueError(
                    "port must be between "
                    "0 and 65535"
                )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Scaling
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceScaling:
    """Managed-service scaling configuration."""

    mode: ServiceScalingMode = (
        ServiceScalingMode.UNKNOWN
    )

    minimum_instances: int | None = None

    maximum_instances: int | None = None

    desired_instances: int | None = None

    current_instances: int | None = None

    concurrency: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "minimum_instances",
            "maximum_instances",
            "desired_instances",
            "current_instances",
            "concurrency",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        if (
            self.minimum_instances is not None
            and self.maximum_instances is not None
            and self.maximum_instances
            < self.minimum_instances
        ):
            raise ValueError(
                "maximum_instances must not "
                "be lower than minimum_instances"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Runtime
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceRuntime:
    """Runtime metadata for serverless/application services."""

    runtime: str | None = None

    runtime_version: str | None = None

    architecture: str | None = None

    memory_bytes: int | None = None

    timeout_seconds: float | None = None

    ephemeral_storage_bytes: int | None = None

    image_id: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "memory_bytes",
            "ephemeral_storage_bytes",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        if (
            self.timeout_seconds is not None
            and self.timeout_seconds < 0
        ):
            raise ValueError(
                "timeout_seconds must not "
                "be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Messaging configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class MessagingConfiguration:
    """Queue/topic/event-stream configuration."""

    delivery_semantics: DeliverySemantics = (
        DeliverySemantics.UNKNOWN
    )

    fifo: bool | None = None

    partition_count: int | None = None

    retention_seconds: int | None = None

    visibility_timeout_seconds: int | None = None

    dead_letter_resource_id: str | None = None

    encryption_enabled: bool | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "partition_count",
            "retention_seconds",
            "visibility_timeout_seconds",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value < 0
            ):
                raise ValueError(
                    f"{name} must not "
                    "be negative"
                )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Managed service
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ManagedService:
    """Provider-neutral cloud managed service."""

    resource: CloudResource

    service_class: ServiceClass

    service_type: str

    version: str | None = None

    endpoints: tuple[
        ServiceEndpoint,
        ...
    ] = ()

    scaling: ServiceScaling | None = None

    runtime: ServiceRuntime | None = None

    messaging: MessagingConfiguration | None = None

    network_resource_ids: tuple[
        str,
        ...
    ] = ()

    security_resource_ids: tuple[
        str,
        ...
    ] = ()

    dependency_resource_ids: tuple[
        str,
        ...
    ] = ()

    target_resource_ids: tuple[
        str,
        ...
    ] = ()

    public: bool | None = None

    encrypted: bool | None = None

    created_at: datetime | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "service_type",
            _require_text(
                "service_type",
                self.service_type,
            ),
        )

        object.__setattr__(
            self,
            "endpoints",
            tuple(
                self.endpoints
            ),
        )

        object.__setattr__(
            self,
            "network_resource_ids",
            tuple(
                self.network_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "security_resource_ids",
            tuple(
                self.security_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "dependency_resource_ids",
            tuple(
                self.dependency_resource_ids
            ),
        )

        object.__setattr__(
            self,
            "target_resource_ids",
            tuple(
                self.target_resource_ids
            ),
        )

        if self.created_at is not None:
            object.__setattr__(
                self,
                "created_at",
                _as_utc(
                    "created_at",
                    self.created_at,
                ),
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def ref(
        self,
    ) -> ResourceRef:
        """Return canonical resource reference."""

        return self.resource.ref

    @property
    def public_endpoints(
        self,
    ) -> tuple[
        ServiceEndpoint,
        ...
    ]:
        """Return explicitly public endpoints."""

        return tuple(
            endpoint
            for endpoint
            in self.endpoints
            if endpoint.public is True
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return API/dashboard-friendly service summary."""

        return {
            "resource_id": (
                self.resource.resource_id
            ),
            "native_id": (
                self.resource.native_id
            ),
            "name": (
                self.resource.name
            ),
            "provider": (
                self.resource.provider.value
            ),
            "platform": (
                self.resource.platform
            ),
            "account_id": (
                self.resource.account_id
            ),
            "region": (
                self.resource.region
            ),
            "state": (
                self.resource.state.value
            ),
            "health": (
                self.resource.health.value
            ),
            "service_class": (
                self.service_class.value
            ),
            "service_type": (
                self.service_type
            ),
            "version": (
                self.version
            ),
            "endpoint_count": (
                len(
                    self.endpoints
                )
            ),
            "public_endpoint_count": (
                len(
                    self.public_endpoints
                )
            ),
            "public": (
                self.public
            ),
            "encrypted": (
                self.encrypted
            ),
            "scaling_mode": (
                self.scaling.mode.value
                if self.scaling
                else None
            ),
            "current_instances": (
                self.scaling.current_instances
                if self.scaling
                else None
            ),
            "runtime": (
                self.runtime.runtime
                if self.runtime
                else None
            ),
        }


# ---------------------------------------------------------------------------
# Service inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceInventory:
    """Immutable managed-service inventory."""

    services: tuple[
        ManagedService,
        ...
    ]

    collected_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "services",
            tuple(
                self.services
            ),
        )

        object.__setattr__(
            self,
            "collected_at",
            _as_utc(
                "collected_at",
                self.collected_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        seen: set[str] = set()

        for service in (
            self.services
        ):
            resource_id = (
                service.resource.resource_id
            )

            if resource_id in seen:
                raise ValueError(
                    "duplicate service resource: "
                    f"{resource_id}"
                )

            seen.add(
                resource_id
            )

    @property
    def resources(
        self,
    ) -> tuple[
        CloudResource,
        ...
    ]:
        """Return all canonical service resources."""

        return tuple(
            service.resource
            for service
            in self.services
        )

    def get(
        self,
        resource_id: str,
    ) -> ManagedService | None:
        """Return service by canonical resource ID."""

        for service in (
            self.services
        ):
            if (
                service.resource.resource_id
                == resource_id
            ):
                return service

        return None

    def by_class(
        self,
        service_class: ServiceClass,
    ) -> tuple[
        ManagedService,
        ...
    ]:
        """Return services matching class."""

        return tuple(
            service
            for service
            in self.services
            if (
                service.service_class
                == service_class
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return service inventory summary."""

        classes = Counter(
            service.service_class.value
            for service
            in self.services
        )

        service_types = Counter(
            service.service_type
            for service
            in self.services
        )

        health = Counter(
            service.resource.health.value
            for service
            in self.services
        )

        states = Counter(
            service.resource.state.value
            for service
            in self.services
        )

        providers = Counter(
            service.resource.provider.value
            for service
            in self.services
        )

        return {
            "service_count": (
                len(
                    self.services
                )
            ),
            "public_service_count": sum(
                1
                for service
                in self.services
                if (
                    service.public is True
                    or service.public_endpoints
                )
            ),
            "encrypted_service_count": sum(
                1
                for service
                in self.services
                if service.encrypted
                is True
            ),
            "by_class": dict(
                sorted(
                    classes.items()
                )
            ),
            "by_type": dict(
                sorted(
                    service_types.items()
                )
            ),
            "by_provider": dict(
                sorted(
                    providers.items()
                )
            ),
            "by_state": dict(
                sorted(
                    states.items()
                )
            ),
            "by_health": dict(
                sorted(
                    health.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# Index
# ---------------------------------------------------------------------------

class ServiceInventoryIndex:
    """Fast lookup index for managed cloud services."""

    __slots__ = (
        "_inventory",
        "_services",
        "_by_class",
        "_dependencies",
        "_targets",
    )

    def __init__(
        self,
        inventory: ServiceInventory,
    ) -> None:
        self._inventory = (
            inventory
        )

        self._services = {
            service.resource.resource_id: service
            for service
            in inventory.services
        }

        self._by_class: dict[
            ServiceClass,
            list[
                ManagedService
            ],
        ] = defaultdict(
            list
        )

        self._dependencies: dict[
            str,
            list[
                ManagedService
            ],
        ] = defaultdict(
            list
        )

        self._targets: dict[
            str,
            list[
                ManagedService
            ],
        ] = defaultdict(
            list
        )

        for service in (
            inventory.services
        ):
            self._by_class[
                service.service_class
            ].append(
                service
            )

            for resource_id in (
                service.dependency_resource_ids
            ):
                self._dependencies[
                    resource_id
                ].append(
                    service
                )

            for resource_id in (
                service.target_resource_ids
            ):
                self._targets[
                    resource_id
                ].append(
                    service
                )

    @property
    def inventory(
        self,
    ) -> ServiceInventory:
        return self._inventory

    def service(
        self,
        resource_id: str,
    ) -> ManagedService | None:
        """Return managed service."""

        return self._services.get(
            resource_id
        )

    def service_class(
        self,
        service_class: ServiceClass,
    ) -> tuple[
        ManagedService,
        ...
    ]:
        """Return services by class."""

        return tuple(
            self._by_class.get(
                service_class,
                (),
            )
        )

    def consumers_of(
        self,
        resource_id: str,
    ) -> tuple[
        ManagedService,
        ...
    ]:
        """Return services depending on a resource."""

        return tuple(
            self._dependencies.get(
                resource_id,
                (),
            )
        )

    def services_targeting(
        self,
        resource_id: str,
    ) -> tuple[
        ManagedService,
        ...
    ]:
        """Return services targeting another resource."""

        return tuple(
            self._targets.get(
                resource_id,
                (),
            )
        )


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class ServiceInventoryBuilder:
    """Incremental managed-service inventory builder."""

    __slots__ = (
        "_services",
        "_metadata",
    )

    def __init__(
        self,
        *,
        metadata: Mapping[str, Any] | None = None,
    ) -> None:
        self._services: dict[
            str,
            ManagedService,
        ] = {}

        self._metadata = dict(
            metadata
            or {}
        )

    def add(
        self,
        service: ManagedService,
        *,
        replace: bool = False,
    ) -> ServiceInventoryBuilder:
        """Add a normalized managed service."""

        resource_id = (
            service.resource.resource_id
        )

        if (
            resource_id
            in self._services
            and not replace
        ):
            raise ValueError(
                "service already registered: "
                f"{resource_id}"
            )

        self._services[
            resource_id
        ] = service

        return self

    def extend(
        self,
        services: Iterable[
            ManagedService
        ],
        *,
        replace: bool = False,
    ) -> ServiceInventoryBuilder:
        """Add several managed services."""

        for service in services:
            self.add(
                service,
                replace=replace,
            )

        return self

    def build(
        self,
    ) -> ServiceInventory:
        """Build immutable service inventory."""

        return ServiceInventory(
            services=tuple(
                sorted(
                    self._services.values(),
                    key=lambda service: (
                        service.resource.region
                        or "",
                        service.service_class.value,
                        service.resource.name
                        or "",
                        service.resource.resource_id,
                    ),
                )
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Canonical service resource
# ---------------------------------------------------------------------------

def make_service_resource(
    *,
    resource_id: str,
    native_id: str,
    provider: CloudProvider,
    platform: str,
    account_id: str,
    kind: ResourceKind,
    name: str | None = None,
    region: str | None = None,
    availability_zone: str | None = None,
    state: OperationalState = (
        OperationalState.UNKNOWN
    ),
    health: HealthStatus = (
        HealthStatus.UNKNOWN
    ),
    created_at: datetime | None = None,
    updated_at: datetime | None = None,
    tags: Attributes | None = None,
    labels: Attributes | None = None,
    attributes: Attributes | None = None,
    provider_data: Attributes | None = None,
) -> CloudResource:
    """Create canonical CloudResource for a managed service."""

    return CloudResource(
        resource_id=(
            _require_text(
                "resource_id",
                resource_id,
            )
        ),
        native_id=(
            _require_text(
                "native_id",
                native_id,
            )
        ),
        kind=kind,
        provider=provider,
        platform=(
            _require_text(
                "platform",
                platform,
            )
        ),
        account_id=(
            _require_text(
                "account_id",
                account_id,
            )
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
        tags=tags or {},
        labels=labels or {},
        attributes=attributes or {},
        provider_data=(
            provider_data
            or {}
        ),
    )


# ---------------------------------------------------------------------------
# Relationships
# ---------------------------------------------------------------------------

def service_relationships(
    inventory: ServiceInventory,
    *,
    additional_resources: Iterable[
        CloudResource
    ] = (),
) -> tuple[
    CloudRelationship,
    ...
]:
    """
    Build conservative managed-service topology relationships.

    additional_resources allows service references to resolve resources
    maintained by compute, database, network, or storage subsystems.
    """

    resource_list = (
        *inventory.resources,
        *tuple(
            additional_resources
        ),
    )

    resources = {
        resource.resource_id: resource
        for resource
        in resource_list
    }

    native = {
        resource.native_id: resource
        for resource
        in resource_list
    }

    def resolve(
        identifier: str,
    ) -> CloudResource | None:
        return (
            resources.get(
                identifier
            )
            or native.get(
                identifier
            )
        )

    relationships: list[
        CloudRelationship
    ] = []

    seen: set[
        tuple[
            str,
            str,
            RelationshipType,
        ]
    ] = set()

    def add(
        source: ResourceRef,
        target: ResourceRef,
        relationship: RelationshipType,
        evidence: str,
    ) -> None:
        if (
            source.resource_id
            == target.resource_id
        ):
            return

        key = (
            source.resource_id,
            target.resource_id,
            relationship,
        )

        if key in seen:
            return

        seen.add(
            key
        )

        relationships.append(
            CloudRelationship(
                source=source,
                target=target,
                relationship=relationship,
                confidence=1.0,
                evidence=(
                    evidence,
                ),
            )
        )

    for service in (
        inventory.services
    ):
        for dependency_id in (
            service.dependency_resource_ids
        ):
            dependency = resolve(
                dependency_id
            )

            if dependency is not None:
                add(
                    service.resource.ref,
                    dependency.ref,
                    RelationshipType.DEPENDS_ON,
                    (
                        "managed service references "
                        "dependency resource"
                    ),
                )

        for target_id in (
            service.target_resource_ids
        ):
            target = resolve(
                target_id
            )

            if target is not None:
                add(
                    service.resource.ref,
                    target.ref,
                    RelationshipType.ROUTES_TO,
                    (
                        "managed service references "
                        "target resource"
                    ),
                )

        for network_id in (
            service.network_resource_ids
        ):
            network = resolve(
                network_id
            )

            if network is not None:
                add(
                    service.resource.ref,
                    network.ref,
                    RelationshipType.CONNECTED_TO,
                    (
                        "managed service references "
                        "network resource"
                    ),
                )

        for security_id in (
            service.security_resource_ids
        ):
            security = resolve(
                security_id
            )

            if security is not None:
                add(
                    service.resource.ref,
                    security.ref,
                    RelationshipType.SECURED_BY,
                    (
                        "managed service references "
                        "security resource"
                    ),
                )

        if (
            service.messaging is not None
            and (
                service.messaging.dead_letter_resource_id
                is not None
            )
        ):
            dead_letter = resolve(
                service.messaging.dead_letter_resource_id
            )

            if dead_letter is not None:
                add(
                    service.resource.ref,
                    dead_letter.ref,
                    RelationshipType.ROUTES_TO,
                    (
                        "messaging service references "
                        "dead-letter resource"
                    ),
                )

    return tuple(
        relationships
    )


# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------

def service_dashboard_data(
    inventory: ServiceInventory,
) -> dict[str, Any]:
    """Return managed-service inventory for OSHA's API/console."""

    return {
        "summary": (
            inventory.summary()
        ),
        "services": [
            service.summary()
            for service
            in inventory.services
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DeliverySemantics",
    "ManagedService",
    "MessagingConfiguration",
    "ServiceClass",
    "ServiceEndpoint",
    "ServiceEndpointType",
    "ServiceInventory",
    "ServiceInventoryBuilder",
    "ServiceInventoryIndex",
    "ServiceRuntime",
    "ServiceScaling",
    "ServiceScalingMode",
    "make_service_resource",
    "service_dashboard_data",
    "service_relationships",
]
