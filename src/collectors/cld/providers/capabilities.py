"""
Provider capability modelling for the OSHA cloud collector.

This module describes what a provider adapter can collect globally and what
individual provider services support.

Examples:

An AWS adapter may support:

    inventory
    relationships
    metrics
    logs
    traces
    events
    identity

but support those capabilities differently across services:

    EC2
        inventory
        relationships
        metrics
        events

    CloudWatch Logs
        logs

    X-Ray
        traces

    IAM
        inventory
        relationships
        identity
        events

Likewise, Microsoft Azure, Google Cloud, IBM Cloud, and OpenStack adapters
may expose different combinations.

The purpose of this layer is to let runtime ask:

    Can this adapter collect metrics?
    Can this service collect logs?
    Does this provider expose traces for this service?
    Which services can satisfy a given capability set?

without writing provider-specific conditionals such as:

    if provider == AWS:
        ...

Capability declarations describe collector support, not necessarily every
feature available from the underlying cloud provider.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import (
    Iterable,
    Mapping,
)
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudProvider,
)
from ..normalization.context import (
    NormalizationDomain,
)
from .base import (
    ProviderCapability,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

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


def _optional_text(
    value: str | None,
) -> str | None:
    """Normalise optional text."""

    if value is None:
        return None

    value = value.strip()

    return (
        value
        if value
        else None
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
# Capability support level
# ---------------------------------------------------------------------------

from enum import StrEnum


class CapabilitySupportLevel(StrEnum):
    """Degree of collector support for one capability."""

    FULL = "full"

    PARTIAL = "partial"

    EXPERIMENTAL = "experimental"

    UNSUPPORTED = "unsupported"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Capability availability
# ---------------------------------------------------------------------------

class CapabilityAvailability(StrEnum):
    """Conditions under which a capability is available."""

    ALWAYS = "always"

    REGION_DEPENDENT = "region_dependent"

    SERVICE_DEPENDENT = "service_dependent"

    ACCOUNT_DEPENDENT = "account_dependent"

    CONFIGURATION_DEPENDENT = (
        "configuration_dependent"
    )

    PERMISSION_DEPENDENT = (
        "permission_dependent"
    )

    OPTIONAL = "optional"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Collection mode
# ---------------------------------------------------------------------------

class CapabilityCollectionMode(StrEnum):
    """How provider data is normally collected."""

    SNAPSHOT = "snapshot"

    POLLING = "polling"

    WINDOWED = "windowed"

    STREAMING = "streaming"

    EVENT_DRIVEN = "event_driven"

    HYBRID = "hybrid"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Capability descriptor
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCapabilityDescriptor:
    """Detailed declaration of one provider capability."""

    capability: ProviderCapability

    support: CapabilitySupportLevel = (
        CapabilitySupportLevel.FULL
    )

    availability: CapabilityAvailability = (
        CapabilityAvailability.ALWAYS
    )

    collection_mode: CapabilityCollectionMode = (
        CapabilityCollectionMode.SNAPSHOT
    )

    requires_window: bool = False

    required_permissions: tuple[
        str,
        ...
    ] = ()

    optional_permissions: tuple[
        str,
        ...
    ] = ()

    minimum_interval_seconds: float | None = None

    recommended_interval_seconds: float | None = None

    maximum_window_seconds: float | None = None

    notes: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "required_permissions",
            tuple(
                dict.fromkeys(
                    _require_text(
                        "required_permission",
                        permission,
                    )
                    for permission
                    in self.required_permissions
                )
            ),
        )

        object.__setattr__(
            self,
            "optional_permissions",
            tuple(
                dict.fromkeys(
                    _require_text(
                        "optional_permission",
                        permission,
                    )
                    for permission
                    in self.optional_permissions
                )
            ),
        )

        object.__setattr__(
            self,
            "notes",
            _optional_text(
                self.notes
            ),
        )

        for name in (
            "minimum_interval_seconds",
            "recommended_interval_seconds",
            "maximum_window_seconds",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value <= 0
            ):
                raise ValueError(
                    f"{name} must be greater "
                    "than zero"
                )

        if (
            self.minimum_interval_seconds
            is not None
            and self.recommended_interval_seconds
            is not None
            and self.recommended_interval_seconds
            < self.minimum_interval_seconds
        ):
            raise ValueError(
                "recommended_interval_seconds "
                "must not be below minimum"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def supported(
        self,
    ) -> bool:
        """Return whether collection support exists."""

        return self.support in {
            CapabilitySupportLevel.FULL,
            CapabilitySupportLevel.PARTIAL,
            CapabilitySupportLevel.EXPERIMENTAL,
        }


# ---------------------------------------------------------------------------
# Service capability profile
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderServiceCapabilities:
    """Capabilities exposed for one provider-native service."""

    service: str

    domains: frozenset[
        NormalizationDomain
    ] = field(
        default_factory=frozenset
    )

    capabilities: tuple[
        ProviderCapabilityDescriptor,
        ...
    ] = ()

    aliases: tuple[
        str,
        ...
    ] = ()

    global_service: bool = False

    enabled_by_default: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "service",
            _require_text(
                "service",
                self.service,
            ).lower(),
        )

        object.__setattr__(
            self,
            "domains",
            frozenset(
                self.domains
            ),
        )

        object.__setattr__(
            self,
            "capabilities",
            tuple(
                self.capabilities
            ),
        )

        object.__setattr__(
            self,
            "aliases",
            tuple(
                dict.fromkeys(
                    _require_text(
                        "service alias",
                        alias,
                    ).lower()
                    for alias
                    in self.aliases
                )
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

        seen: set[
            ProviderCapability
        ] = set()

        for descriptor in (
            self.capabilities
        ):
            if (
                descriptor.capability
                in seen
            ):
                raise ValueError(
                    "duplicate capability "
                    f"{descriptor.capability.value} "
                    f"for service {self.service}"
                )

            seen.add(
                descriptor.capability
            )

    @property
    def supported_capabilities(
        self,
    ) -> frozenset[
        ProviderCapability
    ]:
        """Return supported capability set."""

        return frozenset(
            descriptor.capability
            for descriptor
            in self.capabilities
            if descriptor.supported
        )

    def descriptor(
        self,
        capability: ProviderCapability,
    ) -> ProviderCapabilityDescriptor | None:
        """Return descriptor for capability."""

        for descriptor in (
            self.capabilities
        ):
            if (
                descriptor.capability
                == capability
            ):
                return descriptor

        return None

    def supports(
        self,
        capability: ProviderCapability,
    ) -> bool:
        """Return whether service supports capability."""

        descriptor = self.descriptor(
            capability
        )

        return (
            descriptor is not None
            and descriptor.supported
        )

    def supports_all(
        self,
        capabilities: Iterable[
            ProviderCapability
        ],
    ) -> bool:
        """Return whether all capabilities are supported."""

        return all(
            self.supports(
                capability
            )
            for capability
            in capabilities
        )

    def supports_any(
        self,
        capabilities: Iterable[
            ProviderCapability
        ],
    ) -> bool:
        """Return whether any requested capability is supported."""

        return any(
            self.supports(
                capability
            )
            for capability
            in capabilities
        )


# ---------------------------------------------------------------------------
# Provider capability profile
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCapabilities:
    """Complete capability profile for one provider adapter."""

    provider: CloudProvider

    platform: str

    adapter_version: str | None = None

    capabilities: tuple[
        ProviderCapabilityDescriptor,
        ...
    ] = ()

    services: tuple[
        ProviderServiceCapabilities,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "platform",
            _require_text(
                "platform",
                self.platform,
            ),
        )

        object.__setattr__(
            self,
            "adapter_version",
            _optional_text(
                self.adapter_version
            ),
        )

        object.__setattr__(
            self,
            "capabilities",
            tuple(
                self.capabilities
            ),
        )

        object.__setattr__(
            self,
            "services",
            tuple(
                self.services
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

        capability_seen: set[
            ProviderCapability
        ] = set()

        for descriptor in (
            self.capabilities
        ):
            if (
                descriptor.capability
                in capability_seen
            ):
                raise ValueError(
                    "duplicate provider capability: "
                    f"{descriptor.capability.value}"
                )

            capability_seen.add(
                descriptor.capability
            )

        service_seen: set[
            str
        ] = set()

        alias_seen: set[
            str
        ] = set()

        for service in (
            self.services
        ):
            if service.service in service_seen:
                raise ValueError(
                    "duplicate provider service: "
                    f"{service.service}"
                )

            service_seen.add(
                service.service
            )

            for alias in (
                service.aliases
            ):
                if alias in alias_seen:
                    raise ValueError(
                        "duplicate provider service "
                        f"alias: {alias}"
                    )

                alias_seen.add(
                    alias
                )

    # ------------------------------------------------------------------
    # Provider-wide capability
    # ------------------------------------------------------------------

    @property
    def supported_capabilities(
        self,
    ) -> frozenset[
        ProviderCapability
    ]:
        """Return provider-level supported capabilities."""

        explicit = {
            descriptor.capability
            for descriptor
            in self.capabilities
            if descriptor.supported
        }

        service_supported = {
            capability
            for service
            in self.services
            for capability
            in service.supported_capabilities
        }

        return frozenset(
            explicit
            | service_supported
        )

    def descriptor(
        self,
        capability: ProviderCapability,
    ) -> ProviderCapabilityDescriptor | None:
        """Return provider-wide descriptor."""

        for descriptor in (
            self.capabilities
        ):
            if (
                descriptor.capability
                == capability
            ):
                return descriptor

        return None

    def supports(
        self,
        capability: ProviderCapability,
    ) -> bool:
        """Return whether provider supports capability anywhere."""

        return (
            capability
            in self.supported_capabilities
        )

    # ------------------------------------------------------------------
    # Service lookup
    # ------------------------------------------------------------------

    def service(
        self,
        service: str,
    ) -> ProviderServiceCapabilities | None:
        """Resolve provider service by canonical name or alias."""

        value = _require_text(
            "service",
            service,
        ).lower()

        for profile in (
            self.services
        ):
            if (
                value
                == profile.service
                or value
                in profile.aliases
            ):
                return profile

        return None

    def supports_service(
        self,
        service: str,
        capability: ProviderCapability | None = None,
    ) -> bool:
        """Return whether service/capability is supported."""

        profile = self.service(
            service
        )

        if profile is None:
            return False

        if capability is None:
            return bool(
                profile.supported_capabilities
            )

        return profile.supports(
            capability
        )

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def services_for_capability(
        self,
        capability: ProviderCapability,
        *,
        enabled_only: bool = True,
    ) -> tuple[
        ProviderServiceCapabilities,
        ...
    ]:
        """Return services supporting a capability."""

        return tuple(
            service
            for service
            in self.services
            if (
                service.supports(
                    capability
                )
                and (
                    not enabled_only
                    or service.enabled_by_default
                )
            )
        )

    def services_for_domain(
        self,
        domain: NormalizationDomain,
        *,
        enabled_only: bool = True,
    ) -> tuple[
        ProviderServiceCapabilities,
        ...
    ]:
        """Return services participating in a domain."""

        return tuple(
            service
            for service
            in self.services
            if (
                domain
                in service.domains
                and (
                    not enabled_only
                    or service.enabled_by_default
                )
            )
        )

    def services_supporting_all(
        self,
        capabilities: Iterable[
            ProviderCapability
        ],
        *,
        enabled_only: bool = True,
    ) -> tuple[
        ProviderServiceCapabilities,
        ...
    ]:
        """Return services supporting every requested capability."""

        requested = tuple(
            capabilities
        )

        return tuple(
            service
            for service
            in self.services
            if (
                service.supports_all(
                    requested
                )
                and (
                    not enabled_only
                    or service.enabled_by_default
                )
            )
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return capability-profile summary."""

        support_levels = Counter(
            descriptor.support.value
            for descriptor
            in (
                *self.capabilities,
                *(
                    item
                    for service
                    in self.services
                    for item
                    in service.capabilities
                ),
            )
        )

        domains = Counter(
            domain.value
            for service
            in self.services
            for domain
            in service.domains
        )

        capabilities = Counter(
            capability.value
            for service
            in self.services
            for capability
            in service.supported_capabilities
        )

        return {
            "provider": (
                self.provider.value
            ),
            "platform": (
                self.platform
            ),
            "adapter_version": (
                self.adapter_version
            ),
            "service_count": (
                len(
                    self.services
                )
            ),
            "enabled_service_count": sum(
                1
                for service
                in self.services
                if service.enabled_by_default
            ),
            "supported_capabilities": sorted(
                capability.value
                for capability
                in self.supported_capabilities
            ),
            "by_support_level": dict(
                sorted(
                    support_levels.items()
                )
            ),
            "service_capabilities": dict(
                sorted(
                    capabilities.items()
                )
            ),
            "by_domain": dict(
                sorted(
                    domains.items()
                )
            ),
        }


# ---------------------------------------------------------------------------
# Builder
# ---------------------------------------------------------------------------

class ProviderCapabilitiesBuilder:
    """Incremental provider capability-profile builder."""

    __slots__ = (
        "_provider",
        "_platform",
        "_adapter_version",
        "_capabilities",
        "_services",
        "_attributes",
    )

    def __init__(
        self,
        *,
        provider: CloudProvider,
        platform: str,
        adapter_version: str | None = None,
        attributes: Mapping[str, Any] | None = None,
    ) -> None:
        self._provider = provider

        self._platform = (
            _require_text(
                "platform",
                platform,
            )
        )

        self._adapter_version = (
            _optional_text(
                adapter_version
            )
        )

        self._capabilities: dict[
            ProviderCapability,
            ProviderCapabilityDescriptor,
        ] = {}

        self._services: dict[
            str,
            ProviderServiceCapabilities,
        ] = {}

        self._attributes = dict(
            attributes
            or {}
        )

    def capability(
        self,
        capability: ProviderCapability,
        *,
        support: CapabilitySupportLevel = (
            CapabilitySupportLevel.FULL
        ),
        availability: CapabilityAvailability = (
            CapabilityAvailability.ALWAYS
        ),
        collection_mode: CapabilityCollectionMode = (
            CapabilityCollectionMode.SNAPSHOT
        ),
        requires_window: bool = False,
        required_permissions: Iterable[
            str
        ] = (),
        optional_permissions: Iterable[
            str
        ] = (),
        minimum_interval_seconds: float | None = None,
        recommended_interval_seconds: float | None = None,
        maximum_window_seconds: float | None = None,
        notes: str | None = None,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> ProviderCapabilitiesBuilder:
        """Add or replace provider-wide capability."""

        self._capabilities[
            capability
        ] = ProviderCapabilityDescriptor(
            capability=capability,
            support=support,
            availability=availability,
            collection_mode=(
                collection_mode
            ),
            requires_window=(
                requires_window
            ),
            required_permissions=tuple(
                required_permissions
            ),
            optional_permissions=tuple(
                optional_permissions
            ),
            minimum_interval_seconds=(
                minimum_interval_seconds
            ),
            recommended_interval_seconds=(
                recommended_interval_seconds
            ),
            maximum_window_seconds=(
                maximum_window_seconds
            ),
            notes=notes,
            attributes=(
                attributes
                or {}
            ),
        )

        return self

    def service(
        self,
        service: str,
        *,
        domains: Iterable[
            NormalizationDomain
        ] = (),
        capabilities: Iterable[
            ProviderCapabilityDescriptor
        ] = (),
        aliases: Iterable[str] = (),
        global_service: bool = False,
        enabled_by_default: bool = True,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> ProviderCapabilitiesBuilder:
        """Add or replace provider service capability profile."""

        profile = (
            ProviderServiceCapabilities(
                service=service,
                domains=frozenset(
                    domains
                ),
                capabilities=tuple(
                    capabilities
                ),
                aliases=tuple(
                    aliases
                ),
                global_service=(
                    global_service
                ),
                enabled_by_default=(
                    enabled_by_default
                ),
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

        self._services[
            profile.service
        ] = profile

        return self

    def build(
        self,
    ) -> ProviderCapabilities:
        """Build immutable capability profile."""

        return ProviderCapabilities(
            provider=self._provider,
            platform=self._platform,
            adapter_version=(
                self._adapter_version
            ),
            capabilities=tuple(
                sorted(
                    self._capabilities.values(),
                    key=lambda item: (
                        item.capability.value
                    ),
                )
            ),
            services=tuple(
                sorted(
                    self._services.values(),
                    key=lambda item: (
                        item.service
                    ),
                )
            ),
            attributes=(
                self._attributes
            ),
        )


# ---------------------------------------------------------------------------
# Convenience descriptor builders
# ---------------------------------------------------------------------------

def full_capability(
    capability: ProviderCapability,
    *,
    collection_mode: CapabilityCollectionMode = (
        CapabilityCollectionMode.SNAPSHOT
    ),
    availability: CapabilityAvailability = (
        CapabilityAvailability.ALWAYS
    ),
    requires_window: bool = False,
    required_permissions: Iterable[
        str
    ] = (),
    optional_permissions: Iterable[
        str
    ] = (),
    recommended_interval_seconds: float | None = None,
    maximum_window_seconds: float | None = None,
    notes: str | None = None,
) -> ProviderCapabilityDescriptor:
    """Construct fully-supported capability descriptor."""

    return ProviderCapabilityDescriptor(
        capability=capability,
        support=(
            CapabilitySupportLevel.FULL
        ),
        collection_mode=(
            collection_mode
        ),
        availability=availability,
        requires_window=(
            requires_window
        ),
        required_permissions=tuple(
            required_permissions
        ),
        optional_permissions=tuple(
            optional_permissions
        ),
        recommended_interval_seconds=(
            recommended_interval_seconds
        ),
        maximum_window_seconds=(
            maximum_window_seconds
        ),
        notes=notes,
    )


def partial_capability(
    capability: ProviderCapability,
    *,
    collection_mode: CapabilityCollectionMode = (
        CapabilityCollectionMode.SNAPSHOT
    ),
    availability: CapabilityAvailability = (
        CapabilityAvailability.SERVICE_DEPENDENT
    ),
    requires_window: bool = False,
    required_permissions: Iterable[
        str
    ] = (),
    optional_permissions: Iterable[
        str
    ] = (),
    notes: str | None = None,
) -> ProviderCapabilityDescriptor:
    """Construct partially-supported capability descriptor."""

    return ProviderCapabilityDescriptor(
        capability=capability,
        support=(
            CapabilitySupportLevel.PARTIAL
        ),
        collection_mode=(
            collection_mode
        ),
        availability=availability,
        requires_window=(
            requires_window
        ),
        required_permissions=tuple(
            required_permissions
        ),
        optional_permissions=tuple(
            optional_permissions
        ),
        notes=notes,
    )


def unsupported_capability(
    capability: ProviderCapability,
    *,
    notes: str | None = None,
) -> ProviderCapabilityDescriptor:
    """Construct unsupported capability descriptor."""

    return ProviderCapabilityDescriptor(
        capability=capability,
        support=(
            CapabilitySupportLevel.UNSUPPORTED
        ),
        availability=(
            CapabilityAvailability.UNKNOWN
        ),
        collection_mode=(
            CapabilityCollectionMode.UNKNOWN
        ),
        notes=notes,
    )


# ---------------------------------------------------------------------------
# Capability selection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCapabilitySelection:
    """Resolved provider capability request."""

    requested: frozenset[
        ProviderCapability
    ]

    supported: frozenset[
        ProviderCapability
    ]

    unsupported: frozenset[
        ProviderCapability
    ]

    services: tuple[
        ProviderServiceCapabilities,
        ...
    ]

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "requested",
            frozenset(
                self.requested
            ),
        )

        object.__setattr__(
            self,
            "supported",
            frozenset(
                self.supported
            ),
        )

        object.__setattr__(
            self,
            "unsupported",
            frozenset(
                self.unsupported
            ),
        )

        object.__setattr__(
            self,
            "services",
            tuple(
                self.services
            ),
        )

    @property
    def complete(
        self,
    ) -> bool:
        """Return whether every requested capability is supported."""

        return not self.unsupported


def select_capabilities(
    profile: ProviderCapabilities,
    requested: Iterable[
        ProviderCapability
    ],
    *,
    enabled_services_only: bool = True,
) -> ProviderCapabilitySelection:
    """Resolve requested capabilities against provider profile."""

    requested_set = frozenset(
        requested
    )

    supported = (
        requested_set
        & profile.supported_capabilities
    )

    unsupported = (
        requested_set
        - supported
    )

    services = tuple(
        service
        for service
        in profile.services
        if (
            service.supports_any(
                supported
            )
            and (
                not enabled_services_only
                or service.enabled_by_default
            )
        )
    )

    return ProviderCapabilitySelection(
        requested=requested_set,
        supported=supported,
        unsupported=unsupported,
        services=services,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CapabilityAvailability",
    "CapabilityCollectionMode",
    "CapabilitySupportLevel",
    "ProviderCapabilities",
    "ProviderCapabilitiesBuilder",
    "ProviderCapabilityDescriptor",
    "ProviderCapabilitySelection",
    "ProviderServiceCapabilities",
    "full_capability",
    "partial_capability",
    "select_capabilities",
    "unsupported_capability",
]
