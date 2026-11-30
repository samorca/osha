"""
Provider-adapter registry for the OSHA cloud collector.

The registry maps:

    CloudProvider + platform
        ->
    adapter factory + capability profile

This lets runtime construct provider adapters without hard-coding concrete
AWS, Azure, Google Cloud, IBM Cloud, or OpenStack implementations.

Example:

    registry.register(
        ProviderRegistration(
            provider=CloudProvider.AWS,
            platform="aws",
            factory=AWSProviderAdapter,
            capabilities=AWS_CAPABILITIES,
        )
    )

    adapter = registry.create(
        CloudProvider.AWS,
        platform="aws",
        credentials=credential_chain,
    )

Design goals:

- deterministic provider selection
- no provider-specific imports in runtime
- duplicate-registration protection
- aliases
- default platform selection
- capability-profile lookup
- adapter factory validation
- test-friendly local registries
- optional global registry

This module does not load provider SDKs itself. Concrete provider packages
remain responsible for their own SDK dependencies.
"""

from __future__ import annotations

import inspect
from collections.abc import (
    Callable,
    Iterable,
    Mapping,
)
from dataclasses import dataclass, field
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudProvider,
)
from .base import (
    CloudProviderAdapter,
    ProviderCapability,
)
from .capabilities import (
    ProviderCapabilities,
    ProviderCapabilitySelection,
    select_capabilities,
)


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------

ProviderAdapterFactory = Callable[
    ...,
    CloudProviderAdapter,
]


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
    """Normalize optional text."""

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


def _normalize_platform(
    value: str,
) -> str:
    """Normalize registry platform identifier."""

    return (
        _require_text(
            "platform",
            value,
        )
        .lower()
        .replace(
            " ",
            "-",
        )
    )


# ---------------------------------------------------------------------------
# Registry errors
# ---------------------------------------------------------------------------

class ProviderRegistryError(
    RuntimeError
):
    """Base provider-registry error."""


class ProviderAlreadyRegisteredError(
    ProviderRegistryError
):
    """Provider/platform is already registered."""


class ProviderNotRegisteredError(
    ProviderRegistryError
):
    """Requested provider/platform is not registered."""


class ProviderFactoryError(
    ProviderRegistryError
):
    """Registered factory failed to produce a valid adapter."""


class ProviderAmbiguousError(
    ProviderRegistryError
):
    """Provider has several platforms and no unique default."""


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderRegistration:
    """One concrete provider-adapter registration."""

    provider: CloudProvider

    platform: str

    factory: ProviderAdapterFactory

    capabilities: ProviderCapabilities

    aliases: tuple[
        str,
        ...
    ] = ()

    default: bool = False

    enabled: bool = True

    priority: int = 100

    description: str | None = None

    adapter_version: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        platform = (
            _normalize_platform(
                self.platform
            )
        )

        object.__setattr__(
            self,
            "platform",
            platform,
        )

        object.__setattr__(
            self,
            "aliases",
            tuple(
                dict.fromkeys(
                    _normalize_platform(
                        alias
                    )
                    for alias
                    in self.aliases
                )
            ),
        )

        object.__setattr__(
            self,
            "description",
            _optional_text(
                self.description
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
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

        if (
            self.priority < 0
        ):
            raise ValueError(
                "priority must not be negative"
            )

        if not callable(
            self.factory
        ):
            raise TypeError(
                "factory must be callable"
            )

        if (
            self.capabilities.provider
            != self.provider
        ):
            raise ValueError(
                "capability profile provider "
                "must match registration provider"
            )

        if (
            _normalize_platform(
                self.capabilities.platform
            )
            != platform
        ):
            raise ValueError(
                "capability profile platform "
                "must match registration platform"
            )

        if platform in self.aliases:
            raise ValueError(
                "platform must not also appear "
                "as an alias"
            )

    @property
    def key(
        self,
    ) -> tuple[
        CloudProvider,
        str,
    ]:
        """Return canonical registry key."""

        return (
            self.provider,
            self.platform,
        )

    @property
    def supported_capabilities(
        self,
    ) -> frozenset[
        ProviderCapability
    ]:
        """Return capabilities supported by this adapter."""

        return (
            self.capabilities.supported_capabilities
        )

    def supports(
        self,
        capability: ProviderCapability,
    ) -> bool:
        """Return whether registration supports capability."""

        return self.capabilities.supports(
            capability
        )


# ---------------------------------------------------------------------------
# Registry summary
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderRegistrySummary:
    """Safe registry summary."""

    registration_count: int

    enabled_count: int

    provider_count: int

    default_count: int

    platforms: tuple[
        str,
        ...
    ]

    def __post_init__(self) -> None:
        for name in (
            "registration_count",
            "enabled_count",
            "provider_count",
            "default_count",
        ):
            if getattr(
                self,
                name,
            ) < 0:
                raise ValueError(
                    f"{name} must not be negative"
                )

        object.__setattr__(
            self,
            "platforms",
            tuple(
                self.platforms
            ),
        )


# ---------------------------------------------------------------------------
# Provider registry
# ---------------------------------------------------------------------------

class ProviderRegistry:
    """Registry of concrete provider adapter factories."""

    __slots__ = (
        "_registrations",
        "_aliases",
    )

    def __init__(
        self,
        registrations: Iterable[
            ProviderRegistration
        ] = (),
    ) -> None:
        self._registrations: dict[
            tuple[
                CloudProvider,
                str,
            ],
            ProviderRegistration,
        ] = {}

        self._aliases: dict[
            tuple[
                CloudProvider,
                str,
            ],
            tuple[
                CloudProvider,
                str,
            ],
        ] = {}

        for registration in (
            registrations
        ):
            self.register(
                registration
            )

    # ------------------------------------------------------------------
    # Registration
    # ------------------------------------------------------------------

    def register(
        self,
        registration: ProviderRegistration,
        *,
        replace: bool = False,
    ) -> ProviderRegistration:
        """Register one provider adapter."""

        key = (
            registration.key
        )

        if (
            key in self._registrations
            and not replace
        ):
            raise ProviderAlreadyRegisteredError(
                "provider adapter already "
                "registered: "
                f"{registration.provider.value}/"
                f"{registration.platform}"
            )

        if replace:
            existing = (
                self._registrations.get(
                    key
                )
            )

            if existing is not None:
                self._remove_aliases(
                    existing
                )

        for alias in (
            registration.aliases
        ):
            alias_key = (
                registration.provider,
                alias,
            )

            canonical = (
                self._aliases.get(
                    alias_key
                )
            )

            if (
                canonical is not None
                and canonical != key
            ):
                raise ProviderAlreadyRegisteredError(
                    "provider platform alias "
                    f"already registered: "
                    f"{registration.provider.value}/"
                    f"{alias}"
                )

            if (
                alias_key
                in self._registrations
                and alias_key != key
            ):
                raise ProviderAlreadyRegisteredError(
                    "provider alias conflicts "
                    "with registered platform: "
                    f"{registration.provider.value}/"
                    f"{alias}"
                )

        self._registrations[
            key
        ] = registration

        for alias in (
            registration.aliases
        ):
            self._aliases[
                (
                    registration.provider,
                    alias,
                )
            ] = key

        return registration

    def unregister(
        self,
        provider: CloudProvider,
        *,
        platform: str | None = None,
    ) -> ProviderRegistration:
        """Remove one provider registration."""

        registration = self.resolve(
            provider,
            platform=platform,
            enabled_only=False,
        )

        self._registrations.pop(
            registration.key,
            None,
        )

        self._remove_aliases(
            registration
        )

        return registration

    def _remove_aliases(
        self,
        registration: ProviderRegistration,
    ) -> None:
        """Remove aliases owned by registration."""

        for alias in (
            registration.aliases
        ):
            self._aliases.pop(
                (
                    registration.provider,
                    alias,
                ),
                None,
            )

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def resolve(
        self,
        provider: CloudProvider,
        *,
        platform: str | None = None,
        enabled_only: bool = True,
    ) -> ProviderRegistration:
        """Resolve provider registration."""

        if platform is not None:
            normalized = (
                _normalize_platform(
                    platform
                )
            )

            key = (
                provider,
                normalized,
            )

            canonical = (
                self._aliases.get(
                    key,
                    key,
                )
            )

            registration = (
                self._registrations.get(
                    canonical
                )
            )

            if (
                registration is None
                or (
                    enabled_only
                    and not registration.enabled
                )
            ):
                raise ProviderNotRegisteredError(
                    "provider adapter is not "
                    "registered or enabled: "
                    f"{provider.value}/{normalized}"
                )

            return registration

        candidates = self.for_provider(
            provider,
            enabled_only=enabled_only,
        )

        if not candidates:
            raise ProviderNotRegisteredError(
                "no provider adapter is "
                f"registered for {provider.value}"
            )

        defaults = tuple(
            item
            for item
            in candidates
            if item.default
        )

        if len(defaults) == 1:
            return defaults[0]

        if len(defaults) > 1:
            raise ProviderAmbiguousError(
                "multiple default provider "
                f"adapters registered for "
                f"{provider.value}"
            )

        if len(candidates) == 1:
            return candidates[0]

        minimum_priority = min(
            item.priority
            for item
            in candidates
        )

        preferred = tuple(
            item
            for item
            in candidates
            if (
                item.priority
                == minimum_priority
            )
        )

        if len(preferred) == 1:
            return preferred[0]

        raise ProviderAmbiguousError(
            "multiple provider adapters are "
            f"registered for {provider.value}; "
            "platform must be specified"
        )

    def get(
        self,
        provider: CloudProvider,
        *,
        platform: str | None = None,
        enabled_only: bool = True,
    ) -> ProviderRegistration | None:
        """Resolve registration or return None."""

        try:
            return self.resolve(
                provider,
                platform=platform,
                enabled_only=enabled_only,
            )

        except (
            ProviderNotRegisteredError,
            ProviderAmbiguousError,
        ):
            return None

    def for_provider(
        self,
        provider: CloudProvider,
        *,
        enabled_only: bool = True,
    ) -> tuple[
        ProviderRegistration,
        ...
    ]:
        """Return registrations for provider."""

        return tuple(
            sorted(
                (
                    registration
                    for (
                        registered_provider,
                        _
                    ),
                    registration
                    in self._registrations.items()
                    if (
                        registered_provider
                        == provider
                        and (
                            not enabled_only
                            or registration.enabled
                        )
                    )
                ),
                key=lambda item: (
                    not item.default,
                    item.priority,
                    item.platform,
                ),
            )
        )

    def registrations(
        self,
        *,
        enabled_only: bool = True,
    ) -> tuple[
        ProviderRegistration,
        ...
    ]:
        """Return all registrations."""

        return tuple(
            sorted(
                (
                    registration
                    for registration
                    in self._registrations.values()
                    if (
                        not enabled_only
                        or registration.enabled
                    )
                ),
                key=lambda item: (
                    item.provider.value,
                    not item.default,
                    item.priority,
                    item.platform,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Capability lookup
    # ------------------------------------------------------------------

    def capability_profile(
        self,
        provider: CloudProvider,
        *,
        platform: str | None = None,
    ) -> ProviderCapabilities:
        """Return provider capability profile."""

        return self.resolve(
            provider,
            platform=platform,
        ).capabilities

    def select(
        self,
        provider: CloudProvider,
        requested: Iterable[
            ProviderCapability
        ],
        *,
        platform: str | None = None,
    ) -> ProviderCapabilitySelection:
        """Resolve requested capabilities."""

        registration = (
            self.resolve(
                provider,
                platform=platform,
            )
        )

        return select_capabilities(
            registration.capabilities,
            requested,
        )

    def supporting(
        self,
        capability: ProviderCapability,
        *,
        provider: CloudProvider | None = None,
        enabled_only: bool = True,
    ) -> tuple[
        ProviderRegistration,
        ...
    ]:
        """Return adapters supporting capability."""

        registrations = (
            self.registrations(
                enabled_only=enabled_only,
            )
        )

        return tuple(
            registration
            for registration
            in registrations
            if (
                (
                    provider is None
                    or registration.provider
                    == provider
                )
                and registration.supports(
                    capability
                )
            )
        )

    # ------------------------------------------------------------------
    # Factory
    # ------------------------------------------------------------------

    def create(
        self,
        provider: CloudProvider,
        *,
        platform: str | None = None,
        **kwargs: Any,
    ) -> CloudProviderAdapter:
        """Construct provider adapter."""

        registration = (
            self.resolve(
                provider,
                platform=platform,
            )
        )

        try:
            adapter = (
                registration.factory(
                    **kwargs
                )
            )

        except Exception as exc:
            raise ProviderFactoryError(
                "provider adapter factory "
                "failed for "
                f"{provider.value}/"
                f"{registration.platform}: "
                f"{type(exc).__name__}"
            ) from exc

        if not isinstance(
            adapter,
            CloudProviderAdapter,
        ):
            raise ProviderFactoryError(
                "provider adapter factory "
                "returned invalid object for "
                f"{provider.value}/"
                f"{registration.platform}"
            )

        if (
            adapter.provider
            != registration.provider
        ):
            raise ProviderFactoryError(
                "constructed adapter provider "
                "does not match registration"
            )

        if (
            _normalize_platform(
                adapter.platform
            )
            != registration.platform
        ):
            raise ProviderFactoryError(
                "constructed adapter platform "
                "does not match registration"
            )

        return adapter

    # ------------------------------------------------------------------
    # Factory introspection
    # ------------------------------------------------------------------

    def factory_parameters(
        self,
        provider: CloudProvider,
        *,
        platform: str | None = None,
    ) -> tuple[str, ...]:
        """
        Return named parameters accepted by registered factory.

        This is useful for runtime/config validation. It does not invoke
        the factory.
        """

        registration = (
            self.resolve(
                provider,
                platform=platform,
            )
        )

        try:
            signature = (
                inspect.signature(
                    registration.factory
                )
            )

        except (
            TypeError,
            ValueError,
        ):
            return ()

        return tuple(
            name
            for name, parameter
            in signature.parameters.items()
            if (
                parameter.kind
                in {
                    inspect.Parameter.POSITIONAL_OR_KEYWORD,
                    inspect.Parameter.KEYWORD_ONLY,
                }
                and name != "self"
            )
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> ProviderRegistrySummary:
        """Return safe registry summary."""

        registrations = (
            self.registrations(
                enabled_only=False,
            )
        )

        return ProviderRegistrySummary(
            registration_count=(
                len(
                    registrations
                )
            ),
            enabled_count=sum(
                1
                for registration
                in registrations
                if registration.enabled
            ),
            provider_count=len(
                {
                    registration.provider
                    for registration
                    in registrations
                }
            ),
            default_count=sum(
                1
                for registration
                in registrations
                if registration.default
            ),
            platforms=tuple(
                f"{registration.provider.value}:"
                f"{registration.platform}"
                for registration
                in registrations
            ),
        )

    def __len__(
        self,
    ) -> int:
        return len(
            self._registrations
        )

    def __contains__(
        self,
        value: tuple[
            CloudProvider,
            str,
        ],
    ) -> bool:
        provider, platform = value

        return (
            self.get(
                provider,
                platform=platform,
                enabled_only=False,
            )
            is not None
        )


# ---------------------------------------------------------------------------
# Global registry
# ---------------------------------------------------------------------------

GLOBAL_PROVIDER_REGISTRY = (
    ProviderRegistry()
)


# ---------------------------------------------------------------------------
# Global convenience functions
# ---------------------------------------------------------------------------

def register_provider(
    registration: ProviderRegistration,
    *,
    replace: bool = False,
) -> ProviderRegistration:
    """Register provider in global registry."""

    return (
        GLOBAL_PROVIDER_REGISTRY.register(
            registration,
            replace=replace,
        )
    )


def unregister_provider(
    provider: CloudProvider,
    *,
    platform: str | None = None,
) -> ProviderRegistration:
    """Remove provider from global registry."""

    return (
        GLOBAL_PROVIDER_REGISTRY.unregister(
            provider,
            platform=platform,
        )
    )


def get_provider(
    provider: CloudProvider,
    *,
    platform: str | None = None,
) -> ProviderRegistration:
    """Resolve provider from global registry."""

    return (
        GLOBAL_PROVIDER_REGISTRY.resolve(
            provider,
            platform=platform,
        )
    )


def create_provider(
    provider: CloudProvider,
    *,
    platform: str | None = None,
    **kwargs: Any,
) -> CloudProviderAdapter:
    """Create adapter through global registry."""

    return (
        GLOBAL_PROVIDER_REGISTRY.create(
            provider,
            platform=platform,
            **kwargs,
        )
    )


# ---------------------------------------------------------------------------
# Decorator registration
# ---------------------------------------------------------------------------

def provider_adapter(
    *,
    provider: CloudProvider,
    platform: str,
    capabilities: ProviderCapabilities,
    aliases: Iterable[str] = (),
    default: bool = False,
    enabled: bool = True,
    priority: int = 100,
    description: str | None = None,
    adapter_version: str | None = None,
    registry: ProviderRegistry | None = None,
) -> Callable[
    [
        type[
            CloudProviderAdapter
        ]
    ],
    type[
        CloudProviderAdapter
    ],
]:
    """
    Decorator registering an adapter class.

    Example:

        @provider_adapter(
            provider=CloudProvider.AWS,
            platform="aws",
            capabilities=AWS_CAPABILITIES,
            default=True,
        )
        class AWSProviderAdapter(
            CloudProviderAdapter
        ):
            ...
    """

    selected_registry = (
        registry
        or GLOBAL_PROVIDER_REGISTRY
    )

    def decorate(
        adapter_type: type[
            CloudProviderAdapter
        ],
    ) -> type[
        CloudProviderAdapter
    ]:
        if not issubclass(
            adapter_type,
            CloudProviderAdapter,
        ):
            raise TypeError(
                "provider_adapter may only "
                "decorate CloudProviderAdapter "
                "subclasses"
            )

        selected_registry.register(
            ProviderRegistration(
                provider=provider,
                platform=platform,
                factory=adapter_type,
                capabilities=capabilities,
                aliases=tuple(
                    aliases
                ),
                default=default,
                enabled=enabled,
                priority=priority,
                description=description,
                adapter_version=(
                    adapter_version
                ),
            )
        )

        return adapter_type

    return decorate


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "GLOBAL_PROVIDER_REGISTRY",
    "ProviderAdapterFactory",
    "ProviderAlreadyRegisteredError",
    "ProviderAmbiguousError",
    "ProviderFactoryError",
    "ProviderNotRegisteredError",
    "ProviderRegistration",
    "ProviderRegistry",
    "ProviderRegistryError",
    "ProviderRegistrySummary",
    "create_provider",
    "get_provider",
    "provider_adapter",
    "register_provider",
    "unregister_provider",
]
