"""
Core interfaces for the OSHA cloud collection subsystem.

This module defines provider-neutral contracts for:

- cloud provider adapters
- environment discovery
- resource discovery
- compute collection
- network collection
- storage collection
- database collection
- service discovery
- telemetry collection
- topology discovery
- security collection
- capacity and cost collection
- collector lifecycle management

Provider implementations should depend on these interfaces instead of
exposing provider SDK objects directly to the rest of OSHA.

The interfaces are asynchronous because cloud collection is predominantly
I/O bound and may involve many APIs, regions, accounts, projects, services,
and telemetry endpoints.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from collections.abc import AsyncIterator, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from types import MappingProxyType
from typing import Any, Generic, TypeVar

from .capabilities import (
    CloudCapability,
    ProviderCapabilities,
)
from .models import (
    CloudEnvironment,
    CloudEvent,
    CloudLog,
    CloudMetric,
    CloudProvider,
    CloudRelationship,
    CloudResource,
    CloudSpan,
    CollectionResult,
    ResourceKind,
    ResourceRef,
    SecurityFinding,
    utc_now,
)


# ---------------------------------------------------------------------------
# Generic types
# ---------------------------------------------------------------------------

T = TypeVar("T")


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate and normalize required text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _require_positive(
    name: str,
    value: int,
) -> int:
    """Require a positive integer."""

    if value <= 0:
        raise ValueError(
            f"{name} must be greater than zero"
        )

    return value


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalize a timezone-aware datetime to UTC."""

    if (
        value.tzinfo is None
        or value.utcoffset() is None
    ):
        raise ValueError(
            f"{name} must be timezone-aware"
        )

    return value.astimezone(
        utc_now().tzinfo
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Create a read-only shallow copy of metadata."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Cancellation
# ---------------------------------------------------------------------------

class CollectionCancelled(Exception):
    """
    Raised when a collection operation has been explicitly cancelled.
    """


@dataclass(
    slots=True,
)
class CancellationToken:
    """
    Cooperative cancellation token.

    Long-running collectors should periodically inspect this token so runtime
    shutdown does not need to abruptly terminate provider operations.
    """

    _cancelled: bool = False
    _reason: str | None = None

    @property
    def cancelled(self) -> bool:
        """Return whether cancellation was requested."""

        return self._cancelled

    @property
    def reason(self) -> str | None:
        """Return the cancellation reason."""

        return self._reason

    def cancel(
        self,
        reason: str | None = None,
    ) -> None:
        """Request cancellation."""

        self._cancelled = True
        self._reason = reason

    def raise_if_cancelled(
        self,
    ) -> None:
        """Raise CollectionCancelled when cancellation was requested."""

        if self._cancelled:
            message = (
                self._reason
                or "collection cancelled"
            )

            raise CollectionCancelled(
                message
            )


# ---------------------------------------------------------------------------
# Collection time range
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class TimeWindow:
    """
    Inclusive/exclusive telemetry collection window.

    start is inclusive.
    end is exclusive.
    """

    start: datetime
    end: datetime

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "start",
            _as_utc(
                "start",
                self.start,
            ),
        )

        object.__setattr__(
            self,
            "end",
            _as_utc(
                "end",
                self.end,
            ),
        )

        if self.end <= self.start:
            raise ValueError(
                "end must be later than start"
            )

    @property
    def duration(self) -> timedelta:
        """Return window duration."""

        return self.end - self.start


# ---------------------------------------------------------------------------
# Pagination and incremental collection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CollectionCursor:
    """
    Provider-neutral incremental collection cursor.

    value contains an opaque provider or collector cursor. OSHA does not
    interpret provider cursor contents.
    """

    value: str

    collector: str | None = None

    watermark: datetime | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "value",
            _require_text(
                "value",
                self.value,
            ),
        )

        if self.collector is not None:
            object.__setattr__(
                self,
                "collector",
                _require_text(
                    "collector",
                    self.collector,
                ),
            )

        if self.watermark is not None:
            object.__setattr__(
                self,
                "watermark",
                _as_utc(
                    "watermark",
                    self.watermark,
                ),
            )


# ---------------------------------------------------------------------------
# Collection page
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CollectionPage(Generic[T]):
    """
    One page of collected records.

    Provider APIs frequently use pagination. This abstraction prevents
    provider-specific pagination tokens from leaking into OSHA runtime code.
    """

    items: tuple[T, ...] = ()

    next_cursor: CollectionCursor | None = None

    complete: bool = True

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "items",
            tuple(self.items),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    def __len__(self) -> int:
        return len(
            self.items
        )

    def __bool__(self) -> bool:
        return bool(
            self.items
        )


# ---------------------------------------------------------------------------
# Collection context
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CollectionContext:
    """
    Runtime context supplied to collectors.

    Collectors receive execution constraints through this object rather than
    reading global runtime state.
    """

    run_id: str

    provider: CloudProvider

    account_id: str | None = None
    region: str | None = None
    availability_zone: str | None = None

    page_size: int = 500

    timeout_seconds: float = 30.0

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "run_id",
            _require_text(
                "run_id",
                self.run_id,
            ),
        )

        _require_positive(
            "page_size",
            self.page_size,
        )

        if self.timeout_seconds <= 0:
            raise ValueError(
                "timeout_seconds must be "
                "greater than zero"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Base collector interface
# ---------------------------------------------------------------------------

class Collector(ABC):
    """
    Base contract implemented by all cloud collectors.
    """

    @property
    @abstractmethod
    def name(self) -> str:
        """Unique collector name."""

        raise NotImplementedError

    @property
    @abstractmethod
    def provider(self) -> CloudProvider:
        """Cloud provider handled by the collector."""

        raise NotImplementedError

    @abstractmethod
    async def initialize(
        self,
    ) -> None:
        """
        Initialize provider clients and local resources.

        Implementations should avoid performing full inventory collection
        during initialization.
        """

        raise NotImplementedError

    @abstractmethod
    async def close(
        self,
    ) -> None:
        """
        Release provider clients, sessions, connections, or local resources.
        """

        raise NotImplementedError

    @abstractmethod
    async def health_check(
        self,
        context: CollectionContext,
    ) -> CollectionResult:
        """
        Check collector/provider connectivity and runtime health.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Capability provider
# ---------------------------------------------------------------------------

class CapabilityProvider(ABC):
    """
    Contract for capability discovery.
    """

    @abstractmethod
    async def capabilities(
        self,
    ) -> ProviderCapabilities:
        """Return current provider capabilities."""

        raise NotImplementedError

    async def supports(
        self,
        capability: CloudCapability,
    ) -> bool:
        """Return whether the capability is implemented."""

        capabilities = await self.capabilities()

        return capabilities.supports(
            capability
        )

    async def available(
        self,
        capability: CloudCapability,
    ) -> bool:
        """Return whether a capability can currently execute."""

        capabilities = await self.capabilities()

        return capabilities.available(
            capability
        )


# ---------------------------------------------------------------------------
# Environment discovery
# ---------------------------------------------------------------------------

class EnvironmentCollector(ABC):
    """
    Discover cloud environment identity and placement information.
    """

    @abstractmethod
    async def detect_environment(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
    ) -> CloudEnvironment:
        """Detect and describe the current cloud environment."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Resource inventory discovery
# ---------------------------------------------------------------------------

class ResourceCollector(ABC):
    """
    Discover provider resources.
    """

    @abstractmethod
    async def collect_resources(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        kinds: Sequence[ResourceKind] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""
        Collect one page of cloud resources.

        kinds may restrict discovery to specific normalized resource types.
        """

        raise NotImplementedError

    async def iter_resources(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        kinds: Sequence[ResourceKind] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> AsyncIterator"""
        Iterate every resource across provider pagination.

        Implementations normally only need to implement collect_resources().
        """

        current_cursor = cursor

        while True:
            cancellation.raise_if_cancelled()

            page = await self.collect_resources(
                context,
                cancellation,
                kinds=kinds,
                cursor=current_cursor,
            )

            for resource in page.items:
                cancellation.raise_if_cancelled()
                yield resource

            if (
                page.complete
                or page.next_cursor is None
            ):
                break

            if (
                current_cursor is not None
                and page.next_cursor.value
                == current_cursor.value
            ):
                raise RuntimeError(
                    f"{type(self).__name__} returned "
                    "the same pagination cursor twice"
                )

            current_cursor = page.next_cursor


# ---------------------------------------------------------------------------
# Compute collection
# ---------------------------------------------------------------------------

class ComputeCollector(ABC):
    """
    Collect compute-specific inventory and health information.
    """

    @abstractmethod
    async def collect_compute(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect compute resources."""

        raise NotImplementedError

    @abstractmethod
    async def collect_compute_metrics(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
    ) -> CollectionPage"""Collect compute telemetry."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Network collection
# ---------------------------------------------------------------------------

class NetworkCollector(ABC):
    """
    Collect networks, interfaces, IPs, routes, gateways, load balancers,
    firewalls, flow information, and network telemetry.
    """

    @abstractmethod
    async def collect_network_resources(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect network inventory."""

        raise NotImplementedError

    @abstractmethod
    async def collect_network_metrics(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
    ) -> CollectionPage"""Collect network metrics."""

        raise NotImplementedError

    @abstractmethod
    async def collect_network_relationships(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect network topology relationships."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Storage collection
# ---------------------------------------------------------------------------

class StorageCollector(ABC):
    """
    Collect block, file, object, snapshot, and storage-related resources.
    """

    @abstractmethod
    async def collect_storage_resources(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect storage inventory."""

        raise NotImplementedError

    @abstractmethod
    async def collect_storage_metrics(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
    ) -> CollectionPage"""Collect storage telemetry."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Database collection
# ---------------------------------------------------------------------------

class DatabaseCollector(ABC):
    """
    Collect managed or provider-visible database infrastructure.
    """

    @abstractmethod
    async def collect_database_resources(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect database inventory."""

        raise NotImplementedError

    @abstractmethod
    async def collect_database_metrics(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
    ) -> CollectionPage"""Collect database metrics."""

        raise NotImplementedError

    @abstractmethod
    async def collect_database_relationships(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""
        Collect database relationships such as replicas, storage attachment,
        network placement, or service dependencies.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Service discovery
# ---------------------------------------------------------------------------

class ServiceCollector(ABC):
    """
    Discover cloud-managed services and their dependencies.
    """

    @abstractmethod
    async def collect_services(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect service inventory."""

        raise NotImplementedError

    @abstractmethod
    async def collect_service_relationships(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Discover service dependencies."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Generic telemetry collection
# ---------------------------------------------------------------------------

class MetricsCollector(ABC):
    """Provider-level metrics collection contract."""

    @abstractmethod
    async def collect_metrics(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect normalized cloud metrics."""

        raise NotImplementedError


class LogsCollector(ABC):
    """Provider-level logs collection contract."""

    @abstractmethod
    async def collect_logs(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect normalized cloud logs."""

        raise NotImplementedError


class TracesCollector(ABC):
    """Provider-level trace collection contract."""

    @abstractmethod
    async def collect_traces(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect normalized trace spans."""

        raise NotImplementedError


class EventsCollector(ABC):
    """Provider-level event collection contract."""

    @abstractmethod
    async def collect_events(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        resources: Sequence[ResourceRef] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect normalized operational events."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Topology collection
# ---------------------------------------------------------------------------

class TopologyCollector(ABC):
    """
    Discover relationships between infrastructure resources.
    """

    @abstractmethod
    async def collect_relationships(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        resources: Sequence[ResourceRef] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""
        Collect resource relationships for OSHA's infrastructure graph.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Security collection
# ---------------------------------------------------------------------------

class SecurityCollector(ABC):
    """
    Collect security posture information.

    Implementations should collect metadata necessary for posture analysis
    and must not expose credential secret values through normalized records.
    """

    @abstractmethod
    async def collect_security_findings(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        resources: Sequence[ResourceRef] | None = None,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect normalized security findings."""

        raise NotImplementedError

    @abstractmethod
    async def collect_security_resources(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""
        Collect IAM, policy, certificate, key, and permitted secret metadata.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Capacity collection
# ---------------------------------------------------------------------------

class CapacityCollector(ABC):
    """
    Collect quotas, limits, allocations, and provider capacity observations.
    """

    @abstractmethod
    async def collect_capacity(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""
        Collect normalized quota, capacity, and utilization observations.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Cost collection
# ---------------------------------------------------------------------------

class CostCollector(ABC):
    """
    Collect provider cost and billing observations.

    Cost telemetry can have different freshness characteristics from
    operational metrics, so implementations must preserve source timestamps.
    """

    @abstractmethod
    async def collect_cost_metrics(
        self,
        context: CollectionContext,
        cancellation: CancellationToken,
        window: TimeWindow,
        *,
        cursor: CollectionCursor | None = None,
    ) -> CollectionPage"""Collect normalized cost observations."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Full provider adapter
# ---------------------------------------------------------------------------

class CloudProviderAdapter(
    Collector,
    CapabilityProvider,
    EnvironmentCollector,
    ResourceCollector,
    ComputeCollector,
    NetworkCollector,
    StorageCollector,
    DatabaseCollector,
    ServiceCollector,
    MetricsCollector,
    LogsCollector,
    TracesCollector,
    EventsCollector,
    TopologyCollector,
    SecurityCollector,
    CapacityCollector,
    CostCollector,
    ABC,
):
    """
    Complete OSHA cloud provider adapter contract.

    A fully featured provider implementation may implement this interface.

    Examples include future adapters for:

        AWS
        Azure
        Google Cloud
        IBM Cloud
        OpenStack

    Adapters should normalize provider-native resources and telemetry before
    returning them to the OSHA runtime.
    """

    @property
    @abstractmethod
    def adapter_version(self) -> str:
        """Return adapter implementation version."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Provider adapter factory
# ---------------------------------------------------------------------------

class CloudProviderAdapterFactory(ABC):
    """
    Factory contract used by the runtime to construct provider adapters.
    """

    @property
    @abstractmethod
    def provider(self) -> CloudProvider:
        """Provider created by this factory."""

        raise NotImplementedError

    @abstractmethod
    async def create(
        self,
        *,
        configuration: Mapping[str, Any],
    ) -> CloudProviderAdapter:
        """
        Build a configured cloud provider adapter.

        Credentials should be resolved by the provider implementation or a
        secure credential subsystem rather than copied into telemetry models.
        """

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Optional lightweight provider plugin
# ---------------------------------------------------------------------------

class CloudCollectorPlugin(
    Collector,
    CapabilityProvider,
    ABC,
):
    """
    Base contract for smaller provider plugins.

    This allows a provider integration to implement only the collectors it
    actually supports rather than being forced to implement every cloud
    capability immediately.

    Runtime code can use capability declarations and isinstance checks to
    discover optional interfaces.
    """


# ---------------------------------------------------------------------------
# Result sink
# ---------------------------------------------------------------------------

class CollectionSink(ABC):
    """
    Destination for normalized observations.

    The runtime can use a sink to decouple collection from storage,
    transport, correlation, or downstream processing.
    """

    @abstractmethod
    async def write_resources(
        self,
        records: Sequence[CloudResource],
    ) -> None:
        """Write resource observations."""

        raise NotImplementedError

    @abstractmethod
    async def write_metrics(
        self,
        records: Sequence[CloudMetric],
    ) -> None:
        """Write metric observations."""

        raise NotImplementedError

    @abstractmethod
    async def write_logs(
        self,
        records: Sequence[CloudLog],
    ) -> None:
        """Write log observations."""

        raise NotImplementedError

    @abstractmethod
    async def write_traces(
        self,
        records: Sequence[CloudSpan],
    ) -> None:
        """Write trace observations."""

        raise NotImplementedError

    @abstractmethod
    async def write_events(
        self,
        records: Sequence[CloudEvent],
    ) -> None:
        """Write event observations."""

        raise NotImplementedError

    @abstractmethod
    async def write_relationships(
        self,
        records: Sequence[CloudRelationship],
    ) -> None:
        """Write topology relationships."""

        raise NotImplementedError

    @abstractmethod
    async def write_security_findings(
        self,
        records: Sequence[SecurityFinding],
    ) -> None:
        """Write security findings."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CancellationToken",
    "CapacityCollector",
    "CapabilityProvider",
    "CloudCollectorPlugin",
    "CloudProviderAdapter",
    "CloudProviderAdapterFactory",
    "CollectionCancelled",
    "CollectionContext",
    "CollectionCursor",
    "CollectionPage",
    "CollectionSink",
    "Collector",
    "ComputeCollector",
    "CostCollector",
    "DatabaseCollector",
    "EnvironmentCollector",
    "EventsCollector",
    "LogsCollector",
    "MetricsCollector",
    "NetworkCollector",
    "ResourceCollector",
    "SecurityCollector",
    "ServiceCollector",
    "StorageCollector",
    "TimeWindow",
    "TopologyCollector",
    "TracesCollector",
]
