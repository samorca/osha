"""
Capability model for the OSHA cloud collector.

A provider adapter uses this module to declare what it is capable of
discovering or collecting.

The runtime can then make decisions without hard-coding assumptions about
AWS, Azure, GCP, IBM Cloud, OpenStack, or another provider.

Important distinction:

    supported
        The provider/adapter knows how to perform the capability.

    enabled
        OSHA configuration allows the capability to run.

    available
        The capability is currently usable in this environment.

A capability can therefore be supported but unavailable because of missing
permissions, missing provider services, configuration, rate limits, or other
runtime conditions.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from types import MappingProxyType
from typing import Iterable, Mapping

from .models import CloudProvider


# ---------------------------------------------------------------------------
# Capability categories
# ---------------------------------------------------------------------------

class CapabilityCategory(StrEnum):
    """High-level grouping of cloud collector capabilities."""

    ENVIRONMENT = "environment"
    DISCOVERY = "discovery"
    COMPUTE = "compute"
    NETWORK = "network"
    STORAGE = "storage"
    DATABASE = "database"
    SERVICE = "service"
    TELEMETRY = "telemetry"
    SECURITY = "security"
    IDENTITY = "identity"
    TOPOLOGY = "topology"
    COST = "cost"
    CAPACITY = "capacity"
    RUNTIME = "runtime"


# ---------------------------------------------------------------------------
# Individual capabilities
# ---------------------------------------------------------------------------

class CloudCapability(StrEnum):
    """
    Canonical capabilities understood by the OSHA cloud collector.

    Provider adapters should declare capabilities from this enumeration
    rather than inventing provider-specific capability names.
    """

    # ------------------------------------------------------------------
    # Environment detection and cloud metadata
    # ------------------------------------------------------------------

    ENVIRONMENT_DETECTION = "environment.detection"
    ENVIRONMENT_METADATA = "environment.metadata"
    REGIONS = "environment.regions"
    AVAILABILITY_ZONES = "environment.availability_zones"

    # ------------------------------------------------------------------
    # Generic discovery
    # ------------------------------------------------------------------

    RESOURCE_DISCOVERY = "discovery.resources"
    RESOURCE_CONFIGURATION = "discovery.configuration"
    RESOURCE_TAGS = "discovery.tags"
    RESOURCE_LABELS = "discovery.labels"

    # ------------------------------------------------------------------
    # Compute
    # ------------------------------------------------------------------

    COMPUTE_INVENTORY = "compute.inventory"
    COMPUTE_CONFIGURATION = "compute.configuration"
    COMPUTE_METRICS = "compute.metrics"
    COMPUTE_HEALTH = "compute.health"
    COMPUTE_IMAGES = "compute.images"
    COMPUTE_AUTOSCALING = "compute.autoscaling"

    # ------------------------------------------------------------------
    # Network
    # ------------------------------------------------------------------

    NETWORK_INVENTORY = "network.inventory"
    NETWORK_CONFIGURATION = "network.configuration"
    NETWORK_TOPOLOGY = "network.topology"
    NETWORK_METRICS = "network.metrics"
    NETWORK_FLOWS = "network.flows"
    NETWORK_ROUTES = "network.routes"
    NETWORK_INTERFACES = "network.interfaces"
    NETWORK_FIREWALLS = "network.firewalls"
    NETWORK_SECURITY_GROUPS = "network.security_groups"
    NETWORK_LOAD_BALANCERS = "network.load_balancers"
    NETWORK_DNS = "network.dns"
    NETWORK_VPN = "network.vpn"
    NETWORK_PEERING = "network.peering"

    # ------------------------------------------------------------------
    # Storage
    # ------------------------------------------------------------------

    STORAGE_INVENTORY = "storage.inventory"
    STORAGE_CONFIGURATION = "storage.configuration"
    STORAGE_METRICS = "storage.metrics"
    STORAGE_HEALTH = "storage.health"
    STORAGE_SNAPSHOTS = "storage.snapshots"
    STORAGE_BACKUPS = "storage.backups"
    STORAGE_ENCRYPTION = "storage.encryption"

    # ------------------------------------------------------------------
    # Databases
    # ------------------------------------------------------------------

    DATABASE_DISCOVERY = "database.discovery"
    DATABASE_INVENTORY = "database.inventory"
    DATABASE_CONFIGURATION = "database.configuration"
    DATABASE_METRICS = "database.metrics"
    DATABASE_HEALTH = "database.health"
    DATABASE_CONNECTIONS = "database.connections"
    DATABASE_REPLICATION = "database.replication"
    DATABASE_BACKUPS = "database.backups"

    # ------------------------------------------------------------------
    # Application / managed services
    # ------------------------------------------------------------------

    SERVICE_DISCOVERY = "service.discovery"
    SERVICE_CONFIGURATION = "service.configuration"
    SERVICE_HEALTH = "service.health"
    SERVICE_DEPENDENCIES = "service.dependencies"

    # ------------------------------------------------------------------
    # Telemetry
    # ------------------------------------------------------------------

    METRICS = "telemetry.metrics"
    LOGS = "telemetry.logs"
    TRACES = "telemetry.traces"
    EVENTS = "telemetry.events"
    AUDIT_EVENTS = "telemetry.audit_events"

    # ------------------------------------------------------------------
    # Topology and relationships
    # ------------------------------------------------------------------

    TOPOLOGY = "topology.discovery"
    RELATIONSHIPS = "topology.relationships"
    DEPENDENCIES = "topology.dependencies"

    # ------------------------------------------------------------------
    # Identity and access
    # ------------------------------------------------------------------

    IDENTITY_INVENTORY = "identity.inventory"
    ROLES = "identity.roles"
    POLICIES = "identity.policies"
    ROLE_ASSIGNMENTS = "identity.role_assignments"
    SERVICE_IDENTITIES = "identity.service_identities"

    # ------------------------------------------------------------------
    # Security
    # ------------------------------------------------------------------

    SECURITY_POSTURE = "security.posture"
    SECURITY_FINDINGS = "security.findings"
    SECURITY_AUDIT = "security.audit"
    SECURITY_ENCRYPTION = "security.encryption"
    SECURITY_CERTIFICATES = "security.certificates"
    SECURITY_SECRET_METADATA = "security.secret_metadata"

    # ------------------------------------------------------------------
    # Capacity
    # ------------------------------------------------------------------

    CAPACITY = "capacity.inventory"
    QUOTAS = "capacity.quotas"
    LIMITS = "capacity.limits"
    UTILIZATION = "capacity.utilization"

    # ------------------------------------------------------------------
    # Cost
    # ------------------------------------------------------------------

    COST = "cost.usage"
    BILLING = "cost.billing"
    BUDGETS = "cost.budgets"

    # ------------------------------------------------------------------
    # Runtime
    # ------------------------------------------------------------------

    HEALTH_CHECK = "runtime.health_check"


# ---------------------------------------------------------------------------
# Capability lifecycle / availability
# ---------------------------------------------------------------------------

class CapabilityStatus(StrEnum):
    """
    Current state of a capability.

    This prevents OSHA from treating absence of data as equivalent to a
    healthy resource or an unsupported provider feature.
    """

    AVAILABLE = "available"

    DISABLED = "disabled"

    UNSUPPORTED = "unsupported"

    NOT_CONFIGURED = "not_configured"

    PERMISSION_DENIED = "permission_denied"

    RATE_LIMITED = "rate_limited"

    TEMPORARILY_UNAVAILABLE = "temporarily_unavailable"

    DEGRADED = "degraded"

    ERROR = "error"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Collection mode
# ---------------------------------------------------------------------------

class CollectionMode(StrEnum):
    """
    Describes how a capability obtains observations.
    """

    POLL = "poll"
    STREAM = "stream"
    EVENT = "event"
    HYBRID = "hybrid"
    ON_DEMAND = "on_demand"


# ---------------------------------------------------------------------------
# Support level
# ---------------------------------------------------------------------------

class SupportLevel(StrEnum):
    """
    Describes implementation maturity of a capability.
    """

    STABLE = "stable"
    BETA = "beta"
    EXPERIMENTAL = "experimental"
    PARTIAL = "partial"


# ---------------------------------------------------------------------------
# Helper functions
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate and normalize a required text value."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _freeze_string_mapping(
    values: Mapping[str, str] | None,
) -> Mapping[str, str]:
    """Create an immutable copy of string metadata."""

    if not values:
        return MappingProxyType({})

    normalized: dict[str, str] = {}

    for key, value in values.items():
        normalized[
            _require_text(
                "metadata key",
                str(key),
            )
        ] = str(value)

    return MappingProxyType(normalized)


# ---------------------------------------------------------------------------
# Individual capability declaration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class Capability:
    """
    Description of one capability exposed by a cloud provider adapter.

    Example:

        Capability(
            name=CloudCapability.NETWORK_INVENTORY,
            category=CapabilityCategory.NETWORK,
            supported=True,
            enabled=True,
            status=CapabilityStatus.AVAILABLE,
        )
    """

    name: CloudCapability

    category: CapabilityCategory

    supported: bool = True

    enabled: bool = True

    status: CapabilityStatus = (
        CapabilityStatus.AVAILABLE
    )

    mode: CollectionMode = (
        CollectionMode.POLL
    )

    support_level: SupportLevel = (
        SupportLevel.STABLE
    )

    reason: str | None = None

    minimum_interval_seconds: float | None = None

    metadata: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "metadata",
            _freeze_string_mapping(
                self.metadata
            ),
        )

        if self.minimum_interval_seconds is not None:
            if self.minimum_interval_seconds <= 0:
                raise ValueError(
                    "minimum_interval_seconds "
                    "must be greater than zero"
                )

        if not self.supported:
            if self.status == CapabilityStatus.AVAILABLE:
                object.__setattr__(
                    self,
                    "status",
                    CapabilityStatus.UNSUPPORTED,
                )

        if not self.enabled:
            if self.status == CapabilityStatus.AVAILABLE:
                object.__setattr__(
                    self,
                    "status",
                    CapabilityStatus.DISABLED,
                )

    @property
    def usable(self) -> bool:
        """
        Return True only when the capability can currently be executed.
        """

        return (
            self.supported
            and self.enabled
            and self.status
            in {
                CapabilityStatus.AVAILABLE,
                CapabilityStatus.DEGRADED,
            }
        )


# ---------------------------------------------------------------------------
# Provider capability set
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCapabilities:
    """
    Complete capability declaration for one cloud provider adapter.

    This object is intended to be returned by provider adapters during
    initialization and runtime capability discovery.
    """

    provider: CloudProvider

    adapter_name: str

    adapter_version: str = "1.0.0"

    capabilities: tuple[Capability, ...] = ()

    metadata: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "adapter_name",
            _require_text(
                "adapter_name",
                self.adapter_name,
            ),
        )

        object.__setattr__(
            self,
            "adapter_version",
            _require_text(
                "adapter_version",
                self.adapter_version,
            ),
        )

        object.__setattr__(
            self,
            "capabilities",
            tuple(self.capabilities),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_string_mapping(
                self.metadata
            ),
        )

        seen: set[CloudCapability] = set()

        for capability in self.capabilities:
            if capability.name in seen:
                raise ValueError(
                    "duplicate capability: "
                    f"{capability.name.value}"
                )

            seen.add(
                capability.name
            )

    def get(
        self,
        capability: CloudCapability,
    ) -> Capability | None:
        """
        Return a capability declaration if present.
        """

        for item in self.capabilities:
            if item.name == capability:
                return item

        return None

    def supports(
        self,
        capability: CloudCapability,
    ) -> bool:
        """
        Return whether the adapter implements the capability.
        """

        item = self.get(capability)

        return bool(
            item is not None
            and item.supported
        )

    def enabled(
        self,
        capability: CloudCapability,
    ) -> bool:
        """
        Return whether the capability is enabled.
        """

        item = self.get(capability)

        return bool(
            item is not None
            and item.enabled
        )

    def available(
        self,
        capability: CloudCapability,
    ) -> bool:
        """
        Return whether the capability can currently execute.
        """

        item = self.get(capability)

        return bool(
            item is not None
            and item.usable
        )

    def status(
        self,
        capability: CloudCapability,
    ) -> CapabilityStatus:
        """
        Return current capability status.

        Missing declarations are considered unsupported.
        """

        item = self.get(capability)

        if item is None:
            return CapabilityStatus.UNSUPPORTED

        return item.status

    def available_capabilities(
        self,
    ) -> tuple[Capability, ...]:
        """
        Return all currently usable capabilities.
        """

        return tuple(
            item
            for item in self.capabilities
            if item.usable
        )

    def supported_capabilities(
        self,
    ) -> tuple[Capability, ...]:
        """
        Return every capability implemented by the adapter.
        """

        return tuple(
            item
            for item in self.capabilities
            if item.supported
        )

    def capabilities_for_category(
        self,
        category: CapabilityCategory,
    ) -> tuple[Capability, ...]:
        """
        Return capabilities belonging to a category.
        """

        return tuple(
            item
            for item in self.capabilities
            if item.category == category
        )

    def missing(
        self,
        required: Iterable[CloudCapability],
    ) -> tuple[CloudCapability, ...]:
        """
        Return required capabilities that are not currently usable.
        """

        return tuple(
            capability
            for capability in required
            if not self.available(capability)
        )

    def require(
        self,
        *required: CloudCapability,
    ) -> None:
        """
        Verify that required capabilities are currently usable.

        Raises RuntimeError when one or more capabilities cannot run.
        """

        missing = self.missing(
            required
        )

        if not missing:
            return

        names = ", ".join(
            capability.value
            for capability in missing
        )

        raise RuntimeError(
            f"{self.adapter_name} cannot provide "
            f"required capabilities: {names}"
        )

    def as_dict(
        self,
    ) -> dict[str, object]:
        """
        Return a JSON-friendly representation suitable for APIs,
        diagnostics, health endpoints, and the OSHA console.
        """

        return {
            "provider": self.provider.value,
            "adapter_name": self.adapter_name,
            "adapter_version": self.adapter_version,
            "capabilities": [
                {
                    "name": item.name.value,
                    "category": item.category.value,
                    "supported": item.supported,
                    "enabled": item.enabled,
                    "usable": item.usable,
                    "status": item.status.value,
                    "mode": item.mode.value,
                    "support_level": (
                        item.support_level.value
                    ),
                    "reason": item.reason,
                    "minimum_interval_seconds": (
                        item.minimum_interval_seconds
                    ),
                    "metadata": dict(
                        item.metadata
                    ),
                }
                for item in self.capabilities
            ],
            "metadata": dict(
                self.metadata
            ),
        }


# ---------------------------------------------------------------------------
# Capability builder
# ---------------------------------------------------------------------------

class CapabilityBuilder:
    """
    Convenience builder for provider adapters.

    Providers can progressively register capabilities while initializing
    SDK clients and checking APIs, configuration, and permissions.
    """

    __slots__ = (
        "_provider",
        "_adapter_name",
        "_adapter_version",
        "_capabilities",
        "_metadata",
    )

    def __init__(
        self,
        *,
        provider: CloudProvider,
        adapter_name: str,
        adapter_version: str = "1.0.0",
        metadata: Mapping[str, str] | None = None,
    ) -> None:
        self._provider = provider

        self._adapter_name = _require_text(
            "adapter_name",
            adapter_name,
        )

        self._adapter_version = _require_text(
            "adapter_version",
            adapter_version,
        )

        self._capabilities: dict[
            CloudCapability,
            Capability,
        ] = {}

        self._metadata = dict(
            metadata or {}
        )

    def add(
        self,
        capability: CloudCapability,
        category: CapabilityCategory,
        *,
        supported: bool = True,
        enabled: bool = True,
        status: CapabilityStatus = (
            CapabilityStatus.AVAILABLE
        ),
        mode: CollectionMode = (
            CollectionMode.POLL
        ),
        support_level: SupportLevel = (
            SupportLevel.STABLE
        ),
        reason: str | None = None,
        minimum_interval_seconds: float | None = None,
        metadata: Mapping[str, str] | None = None,
    ) -> CapabilityBuilder:
        """
        Register or replace one capability.
        """

        self._capabilities[
            capability
        ] = Capability(
            name=capability,
            category=category,
            supported=supported,
            enabled=enabled,
            status=status,
            mode=mode,
            support_level=support_level,
            reason=reason,
            minimum_interval_seconds=(
                minimum_interval_seconds
            ),
            metadata=metadata or {},
        )

        return self

    def unsupported(
        self,
        capability: CloudCapability,
        category: CapabilityCategory,
        *,
        reason: str | None = None,
    ) -> CapabilityBuilder:
        """Register an unsupported capability."""

        return self.add(
            capability,
            category,
            supported=False,
            enabled=False,
            status=CapabilityStatus.UNSUPPORTED,
            reason=reason,
        )

    def disabled(
        self,
        capability: CloudCapability,
        category: CapabilityCategory,
        *,
        reason: str | None = None,
    ) -> CapabilityBuilder:
        """Register a capability disabled by configuration."""

        return self.add(
            capability,
            category,
            supported=True,
            enabled=False,
            status=CapabilityStatus.DISABLED,
            reason=reason,
        )

    def denied(
        self,
        capability: CloudCapability,
        category: CapabilityCategory,
        *,
        reason: str | None = None,
    ) -> CapabilityBuilder:
        """Register a capability blocked by permissions."""

        return self.add(
            capability,
            category,
            supported=True,
            enabled=True,
            status=(
                CapabilityStatus.PERMISSION_DENIED
            ),
            reason=reason,
        )

    def degraded(
        self,
        capability: CloudCapability,
        category: CapabilityCategory,
        *,
        reason: str | None = None,
        mode: CollectionMode = CollectionMode.POLL,
    ) -> CapabilityBuilder:
        """Register a partially available capability."""

        return self.add(
            capability,
            category,
            supported=True,
            enabled=True,
            status=CapabilityStatus.DEGRADED,
            mode=mode,
            support_level=SupportLevel.PARTIAL,
            reason=reason,
        )

    def build(
        self,
    ) -> ProviderCapabilities:
        """Build the immutable capability declaration."""

        return ProviderCapabilities(
            provider=self._provider,
            adapter_name=self._adapter_name,
            adapter_version=self._adapter_version,
            capabilities=tuple(
                self._capabilities.values()
            ),
            metadata=self._metadata,
        )


# ---------------------------------------------------------------------------
# Common capability groups
# ---------------------------------------------------------------------------

CORE_DISCOVERY_CAPABILITIES: tuple[
    CloudCapability,
    ...,
] = (
    CloudCapability.ENVIRONMENT_DETECTION,
    CloudCapability.ENVIRONMENT_METADATA,
    CloudCapability.RESOURCE_DISCOVERY,
    CloudCapability.RESOURCE_CONFIGURATION,
)


CORE_TELEMETRY_CAPABILITIES: tuple[
    CloudCapability,
    ...,
] = (
    CloudCapability.METRICS,
    CloudCapability.LOGS,
    CloudCapability.TRACES,
    CloudCapability.EVENTS,
)


CORE_TOPOLOGY_CAPABILITIES: tuple[
    CloudCapability,
    ...,
] = (
    CloudCapability.TOPOLOGY,
    CloudCapability.RELATIONSHIPS,
)


CORE_INFRASTRUCTURE_CAPABILITIES: tuple[
    CloudCapability,
    ...,
] = (
    CloudCapability.COMPUTE_INVENTORY,
    CloudCapability.NETWORK_INVENTORY,
    CloudCapability.STORAGE_INVENTORY,
    CloudCapability.DATABASE_DISCOVERY,
)


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CORE_DISCOVERY_CAPABILITIES",
    "CORE_INFRASTRUCTURE_CAPABILITIES",
    "CORE_TELEMETRY_CAPABILITIES",
    "CORE_TOPOLOGY_CAPABILITIES",
    "Capability",
    "CapabilityBuilder",
    "CapabilityCategory",
    "CapabilityStatus",
    "CloudCapability",
    "CollectionMode",
    "ProviderCapabilities",
    "SupportLevel",
]
