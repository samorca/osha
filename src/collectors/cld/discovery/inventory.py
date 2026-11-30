"""
Cloud resource inventory discovery for OSHA.

This module assembles provider-neutral CloudResource records from one or
more resource collectors.

Responsibilities:

- invoke registered resource collectors
- aggregate cloud inventory
- support resource-kind filtering
- handle provider pagination
- isolate collector failures
- deduplicate resources
- detect conflicting observations
- validate resource/environment consistency
- produce inventory indexes
- group resources by type, region, zone, and health
- provide inventory statistics
- support partial inventory results
- preserve collection diagnostics

Provider-specific API logic belongs under providers/*.

This module operates only on normalized CloudResource objects.
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections import Counter, defaultdict
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.errors import (
    CloudCollectionError,
    CloudErrorContext,
    CloudNormalizationError,
    normalize_exception,
)
from ..core.interfaces import (
    CancellationToken,
    CollectionContext,
    ResourceCollector,
)
from ..core.models import (
    CloudEnvironment,
    CloudProvider,
    CloudResource,
    HealthStatus,
    ResourceKind,
)


logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(timezone.utc)


def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate and normalize text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return an immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


# ---------------------------------------------------------------------------
# Source state
# ---------------------------------------------------------------------------

class InventorySourceState(StrEnum):
    """Outcome of one inventory source."""

    SUCCESS = "success"

    PARTIAL = "partial"

    FAILED = "failed"

    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Duplicate handling
# ---------------------------------------------------------------------------

class DuplicateStrategy(StrEnum):
    """
    Strategy used when multiple collectors report the same resource.
    """

    KEEP_FIRST = "keep_first"

    KEEP_LATEST = "keep_latest"

    KEEP_HEALTHIEST = "keep_healthiest"

    ERROR = "error"


# ---------------------------------------------------------------------------
# Inventory configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class InventoryConfig:
    """
    Inventory discovery behavior.
    """

    source_timeout_seconds: float = 120.0

    max_parallel_sources: int = 8

    duplicate_strategy: DuplicateStrategy = (
        DuplicateStrategy.KEEP_LATEST
    )

    strict_provider_match: bool = True

    strict_account_match: bool = False

    allow_partial_results: bool = True

    reject_unknown_kind: bool = False

    def __post_init__(self) -> None:
        if self.source_timeout_seconds <= 0:
            raise ValueError(
                "source_timeout_seconds must be "
                "greater than zero"
            )

        if self.max_parallel_sources <= 0:
            raise ValueError(
                "max_parallel_sources must be "
                "greater than zero"
            )


# ---------------------------------------------------------------------------
# Collector registration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class InventorySource:
    """
    Registered inventory source.

    kinds may describe resource categories preferentially produced by the
    source. An empty tuple means the source may provide any resource kind.
    """

    name: str

    collector: ResourceCollector

    priority: int = 100

    enabled: bool = True

    kinds: tuple[ResourceKind, ...] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        object.__setattr__(
            self,
            "kinds",
            tuple(self.kinds),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Source diagnostic
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class InventorySourceDiagnostic:
    """Result of one registered inventory source."""

    source: str

    state: InventorySourceState

    duration_seconds: float

    resources_collected: int = 0

    pages_collected: int = 0

    error_type: str | None = None

    error_message: str | None = None

    def __post_init__(self) -> None:
        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not "
                "be negative"
            )

        if self.resources_collected < 0:
            raise ValueError(
                "resources_collected must not "
                "be negative"
            )

        if self.pages_collected < 0:
            raise ValueError(
                "pages_collected must not "
                "be negative"
            )


# ---------------------------------------------------------------------------
# Resource conflict
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class InventoryConflict:
    """
    Describes multiple observations sharing the same canonical resource ID.
    """

    resource_id: str

    existing_source: str

    incoming_source: str

    selected_source: str

    reason: str

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )

        object.__setattr__(
            self,
            "existing_source",
            _require_text(
                "existing_source",
                self.existing_source,
            ),
        )

        object.__setattr__(
            self,
            "incoming_source",
            _require_text(
                "incoming_source",
                self.incoming_source,
            ),
        )

        object.__setattr__(
            self,
            "selected_source",
            _require_text(
                "selected_source",
                self.selected_source,
            ),
        )

        object.__setattr__(
            self,
            "reason",
            _require_text(
                "reason",
                self.reason,
            ),
        )


# ---------------------------------------------------------------------------
# Internal observed resource
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
)
class _ObservedResource:
    resource: CloudResource

    source: str

    priority: int


# ---------------------------------------------------------------------------
# Inventory snapshot
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class InventorySnapshot:
    """
    Immutable cloud inventory snapshot.
    """

    environment: CloudEnvironment

    resources: tuple[CloudResource, ...]

    collected_at: datetime

    duration_seconds: float

    diagnostics: tuple[
        InventorySourceDiagnostic,
        ...
    ] = ()

    conflicts: tuple[
        InventoryConflict,
        ...
    ] = ()

    partial: bool = False

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resources",
            tuple(self.resources),
        )

        object.__setattr__(
            self,
            "diagnostics",
            tuple(self.diagnostics),
        )

        object.__setattr__(
            self,
            "conflicts",
            tuple(self.conflicts),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

        if self.duration_seconds < 0:
            raise ValueError(
                "duration_seconds must not "
                "be negative"
            )

    def __len__(self) -> int:
        return len(
            self.resources
        )

    def __bool__(self) -> bool:
        return bool(
            self.resources
        )

    # ------------------------------------------------------------------
    # Lookup
    # ------------------------------------------------------------------

    def get(
        self,
        resource_id: str,
    ) -> CloudResource | None:
        """Return resource by canonical ID."""

        for resource in self.resources:
            if (
                resource.resource_id
                == resource_id
            ):
                return resource

        return None

    def require(
        self,
        resource_id: str,
    ) -> CloudResource:
        """Return resource or raise KeyError."""

        resource = self.get(
            resource_id
        )

        if resource is None:
            raise KeyError(
                resource_id
            )

        return resource

    # ------------------------------------------------------------------
    # Filtering
    # ------------------------------------------------------------------

    def by_kind(
        self,
        kind: ResourceKind,
    ) -> tuple[CloudResource, ...]:
        """Return resources of one kind."""

        return tuple(
            resource
            for resource in self.resources
            if resource.kind == kind
        )

    def by_provider(
        self,
        provider: CloudProvider,
    ) -> tuple[CloudResource, ...]:
        """Return resources for one provider."""

        return tuple(
            resource
            for resource in self.resources
            if resource.provider == provider
        )

    def by_region(
        self,
        region: str,
    ) -> tuple[CloudResource, ...]:
        """Return resources in one region."""

        return tuple(
            resource
            for resource in self.resources
            if resource.region == region
        )

    def by_health(
        self,
        health: HealthStatus,
    ) -> tuple[CloudResource, ...]:
        """Return resources matching health status."""

        return tuple(
            resource
            for resource in self.resources
            if resource.health == health
        )

    # ------------------------------------------------------------------
    # Summary
    # ------------------------------------------------------------------

    def summary(
        self,
    ) -> dict[str, Any]:
        """
        Return JSON-friendly inventory summary.

        This summary can later feed API/dashboard overview components.
        """

        by_kind = Counter(
            resource.kind.value
            for resource in self.resources
        )

        by_region = Counter(
            resource.region or "unknown"
            for resource in self.resources
        )

        by_health = Counter(
            resource.health.value
            for resource in self.resources
        )

        by_state = Counter(
            resource.state.value
            for resource in self.resources
        )

        return {
            "provider": (
                self.environment.provider.value
            ),
            "account_id": (
                self.environment.account_id
            ),
            "region": (
                self.environment.region
            ),
            "total_resources": (
                len(self.resources)
            ),
            "partial": self.partial,
            "conflict_count": (
                len(self.conflicts)
            ),
            "by_kind": dict(
                sorted(
                    by_kind.items()
                )
            ),
            "by_region": dict(
                sorted(
                    by_region.items()
                )
            ),
            "by_health": dict(
                sorted(
                    by_health.items()
                )
            ),
            "by_state": dict(
                sorted(
                    by_state.items()
                )
            ),
            "collected_at": (
                self.collected_at.isoformat()
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
        }


# ---------------------------------------------------------------------------
# Inventory index
# ---------------------------------------------------------------------------

class InventoryIndex:
    """
    Fast lookup/index structure built from an InventorySnapshot.

    This object is useful for topology, correlation, normalization, API,
    and visualization layers that repeatedly query the same inventory.
    """

    __slots__ = (
        "_snapshot",
        "_by_id",
        "_by_native_id",
        "_by_kind",
        "_by_region",
        "_by_health",
    )

    def __init__(
        self,
        snapshot: InventorySnapshot,
    ) -> None:
        self._snapshot = (
            snapshot
        )

        self._by_id: dict[
            str,
            CloudResource,
        ] = {}

        self._by_native_id: dict[
            str,
            list[CloudResource],
        ] = defaultdict(
            list
        )

        self._by_kind: dict[
            ResourceKind,
            list[CloudResource],
        ] = defaultdict(
            list
        )

        self._by_region: dict[
            str,
            list[CloudResource],
        ] = defaultdict(
            list
        )

        self._by_health: dict[
            HealthStatus,
            list[CloudResource],
        ] = defaultdict(
            list
        )

        for resource in snapshot.resources:
            self._by_id[
                resource.resource_id
            ] = resource

            self._by_native_id[
                resource.native_id
            ].append(
                resource
            )

            self._by_kind[
                resource.kind
            ].append(
                resource
            )

            self._by_region[
                resource.region
                or "unknown"
            ].append(
                resource
            )

            self._by_health[
                resource.health
            ].append(
                resource
            )

    @property
    def snapshot(
        self,
    ) -> InventorySnapshot:
        return self._snapshot

    def get(
        self,
        resource_id: str,
    ) -> CloudResource | None:
        """Lookup by canonical OSHA resource ID."""

        return self._by_id.get(
            resource_id
        )

    def native(
        self,
        native_id: str,
    ) -> tuple[CloudResource, ...]:
        """Lookup by provider-native ID."""

        return tuple(
            self._by_native_id.get(
                native_id,
                (),
            )
        )

    def kind(
        self,
        kind: ResourceKind,
    ) -> tuple[CloudResource, ...]:
        """Return resources by kind."""

        return tuple(
            self._by_kind.get(
                kind,
                (),
            )
        )

    def region(
        self,
        region: str,
    ) -> tuple[CloudResource, ...]:
        """Return resources by region."""

        return tuple(
            self._by_region.get(
                region,
                (),
            )
        )

    def health(
        self,
        health: HealthStatus,
    ) -> tuple[CloudResource, ...]:
        """Return resources by health."""

        return tuple(
            self._by_health.get(
                health,
                (),
            )
        )


# ---------------------------------------------------------------------------
# Inventory discovery engine
# ---------------------------------------------------------------------------

class InventoryDiscovery:
    """
    Provider-neutral inventory discovery engine.
    """

    __slots__ = (
        "_config",
        "_sources",
        "_semaphore",
    )

    def __init__(
        self,
        *,
        config: InventoryConfig | None = None,
        sources: Iterable[
            InventorySource
        ] | None = None,
    ) -> None:
        self._config = (
            config
            or InventoryConfig()
        )

        self._sources: dict[
            str,
            InventorySource,
        ] = {}

        self._semaphore = (
            asyncio.Semaphore(
                self._config.max_parallel_sources
            )
        )

        for source in sources or ():
            self.register(
                source
            )

    @property
    def config(
        self,
    ) -> InventoryConfig:
        return self._config

    @property
    def sources(
        self,
    ) -> tuple[InventorySource, ...]:
        """Return registered sources in priority order."""

        return tuple(
            sorted(
                self._sources.values(),
                key=lambda source: (
                    -source.priority,
                    source.name,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Source registration
    # ------------------------------------------------------------------

    def register(
        self,
        source: InventorySource,
    ) -> None:
        """Register one inventory source."""

        if source.name in self._sources:
            raise ValueError(
                "inventory source already "
                f"registered: {source.name}"
            )

        self._sources[
            source.name
        ] = source

    def unregister(
        self,
        name: str,
    ) -> InventorySource | None:
        """Remove a registered inventory source."""

        return self._sources.pop(
            name,
            None,
        )

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    async def discover(
        self,
        environment: CloudEnvironment,
        *,
        run_id: str,
        kinds: Sequence[
            ResourceKind
        ] | None = None,
        cancellation: CancellationToken | None = None,
        page_size: int = 500,
        timeout_seconds: float = 30.0,
        metadata: Mapping[str, Any] | None = None,
    ) -> InventorySnapshot:
        """
        Run inventory discovery across registered eligible sources.
        """

        started = (
            time.monotonic()
        )

        collected_at = (
            utc_now()
        )

        cancellation = (
            cancellation
            or CancellationToken()
        )

        cancellation.raise_if_cancelled()

        context = CollectionContext(
            run_id=run_id,
            provider=(
                environment.provider
            ),
            account_id=(
                environment.account_id
            ),
            region=(
                environment.region
            ),
            availability_zone=(
                environment.availability_zone
            ),
            page_size=page_size,
            timeout_seconds=(
                timeout_seconds
            ),
            metadata=metadata or {},
        )

        requested_kinds = (
            tuple(kinds)
            if kinds is not None
            else None
        )

        sources = (
            self._eligible_sources(
                requested_kinds
            )
        )

        if not sources:
            duration = (
                time.monotonic()
                - started
            )

            return InventorySnapshot(
                environment=environment,
                resources=(),
                collected_at=(
                    collected_at
                ),
                duration_seconds=duration,
                partial=False,
                metadata={
                    "source_count": 0,
                },
            )

        tasks = [
            asyncio.create_task(
                self._collect_source(
                    source,
                    environment,
                    context,
                    cancellation,
                    requested_kinds,
                ),
                name=(
                    "osha-cld-inventory:"
                    f"{source.name}"
                ),
            )
            for source in sources
        ]

        try:
            results = await asyncio.gather(
                *tasks
            )

        except asyncio.CancelledError:
            for task in tasks:
                task.cancel()

            await asyncio.gather(
                *tasks,
                return_exceptions=True,
            )

            raise

        cancellation.raise_if_cancelled()

        observations: list[
            _ObservedResource
        ] = []

        diagnostics: list[
            InventorySourceDiagnostic
        ] = []

        failed_sources = 0

        for (
            source,
            resources,
            diagnostic,
        ) in results:
            diagnostics.append(
                diagnostic
            )

            if diagnostic.state in {
                InventorySourceState.FAILED,
                InventorySourceState.CANCELLED,
            }:
                failed_sources += 1

            observations.extend(
                _ObservedResource(
                    resource=resource,
                    source=source.name,
                    priority=source.priority,
                )
                for resource
                in resources
            )

        if (
            failed_sources
            and not self._config.allow_partial_results
        ):
            raise CloudCollectionError(
                "cloud inventory collection "
                f"failed for {failed_sources} "
                "registered source(s)",
                context=CloudErrorContext(
                    provider=(
                        environment.provider
                    ),
                    account_id=(
                        environment.account_id
                    ),
                    region=(
                        environment.region
                    ),
                    operation=(
                        "discover_inventory"
                    ),
                    collector=(
                        "cloud-inventory-discovery"
                    ),
                ),
            )

        resources, conflicts = (
            self._deduplicate(
                observations
            )
        )

        duration = (
            time.monotonic()
            - started
        )

        partial = (
            failed_sources > 0
        )

        return InventorySnapshot(
            environment=environment,
            resources=tuple(
                sorted(
                    resources,
                    key=lambda resource: (
                        resource.kind.value,
                        resource.region or "",
                        resource.name or "",
                        resource.resource_id,
                    ),
                )
            ),
            collected_at=(
                collected_at
            ),
            duration_seconds=duration,
            diagnostics=tuple(
                diagnostics
            ),
            conflicts=tuple(
                conflicts
            ),
            partial=partial,
            metadata={
                "source_count": (
                    len(sources)
                ),
                "failed_source_count": (
                    failed_sources
                ),
                "raw_observation_count": (
                    len(observations)
                ),
                "resource_count": (
                    len(resources)
                ),
            },
        )

    # ------------------------------------------------------------------
    # Source selection
    # ------------------------------------------------------------------

    def _eligible_sources(
        self,
        kinds: tuple[
            ResourceKind,
            ...
        ] | None,
    ) -> tuple[
        InventorySource,
        ...
    ]:
        """Return enabled sources relevant to requested resource kinds."""

        selected: list[
            InventorySource
        ] = []

        requested = (
            set(kinds)
            if kinds is not None
            else None
        )

        for source in self.sources:
            if not source.enabled:
                continue

            if (
                requested is not None
                and source.kinds
                and not (
                    requested
                    & set(source.kinds)
                )
            ):
                continue

            selected.append(
                source
            )

        return tuple(
            selected
        )

    # ------------------------------------------------------------------
    # Single source execution
    # ------------------------------------------------------------------

    async def _collect_source(
        self,
        source: InventorySource,
        environment: CloudEnvironment,
        context: CollectionContext,
        cancellation: CancellationToken,
        kinds: tuple[
            ResourceKind,
            ...
        ] | None,
    ) -> tuple[
        InventorySource,
        tuple[CloudResource, ...],
        InventorySourceDiagnostic,
    ]:
        """Collect all paginated resources from one source."""

        started = (
            time.monotonic()
        )

        resources: list[
            CloudResource
        ] = []

        pages = 0

        try:
            async with self._semaphore:
                cursor = None

                while True:
                    cancellation.raise_if_cancelled()

                    async with asyncio.timeout(
                        self._config.source_timeout_seconds
                    ):
                        page = (
                            await source.collector.collect_resources(
                                context,
                                cancellation,
                                kinds=kinds,
                                cursor=cursor,
                            )
                        )

                    pages += 1

                    for resource in page.items:
                        cancellation.raise_if_cancelled()

                        self._validate_resource(
                            resource,
                            environment,
                        )

                        if (
                            kinds is not None
                            and resource.kind
                            not in kinds
                        ):
                            continue

                        resources.append(
                            resource
                        )

                    if (
                        page.complete
                        or page.next_cursor
                        is None
                    ):
                        break

                    if (
                        cursor is not None
                        and (
                            page.next_cursor.value
                            == cursor.value
                        )
                    ):
                        raise CloudCollectionError(
                            "inventory source returned "
                            "the same pagination cursor "
                            "repeatedly",
                            context=CloudErrorContext(
                                provider=(
                                    environment.provider
                                ),
                                account_id=(
                                    environment.account_id
                                ),
                                region=(
                                    environment.region
                                ),
                                operation=(
                                    "collect_resources"
                                ),
                                collector=source.name,
                            ),
                        )

                    cursor = (
                        page.next_cursor
                    )

            duration = (
                time.monotonic()
                - started
            )

            diagnostic = (
                InventorySourceDiagnostic(
                    source=source.name,
                    state=(
                        InventorySourceState.SUCCESS
                    ),
                    duration_seconds=duration,
                    resources_collected=(
                        len(resources)
                    ),
                    pages_collected=pages,
                )
            )

            return (
                source,
                tuple(resources),
                diagnostic,
            )

        except asyncio.CancelledError:
            raise

        except Exception as exc:
            duration = (
                time.monotonic()
                - started
            )

            normalized = (
                normalize_exception(
                    exc,
                    context=CloudErrorContext(
                        provider=(
                            environment.provider
                        ),
                        account_id=(
                            environment.account_id
                        ),
                        region=(
                            environment.region
                        ),
                        operation=(
                            "collect_resources"
                        ),
                        collector=source.name,
                    ),
                )
            )

            logger.warning(
                "cloud inventory source failed: "
                "%s: %s",
                source.name,
                normalized,
                exc_info=True,
            )

            diagnostic = (
                InventorySourceDiagnostic(
                    source=source.name,
                    state=(
                        InventorySourceState.FAILED
                    ),
                    duration_seconds=duration,
                    resources_collected=(
                        len(resources)
                    ),
                    pages_collected=pages,
                    error_type=(
                        type(normalized).__name__
                    ),
                    error_message=(
                        str(normalized)
                    ),
                )
            )

            return (
                source,
                tuple(resources),
                diagnostic,
            )

    # ------------------------------------------------------------------
    # Validation
    # ------------------------------------------------------------------

    def _validate_resource(
        self,
        resource: CloudResource,
        environment: CloudEnvironment,
    ) -> None:
        """Validate normalized resource identity."""

        if (
            self._config.reject_unknown_kind
            and resource.kind
            == ResourceKind.UNKNOWN
        ):
            raise CloudNormalizationError(
                "inventory resource has "
                "unknown resource kind",
                context=CloudErrorContext(
                    provider=(
                        resource.provider
                    ),
                    account_id=(
                        resource.account_id
                    ),
                    region=(
                        resource.region
                    ),
                    resource_id=(
                        resource.resource_id
                    ),
                    operation=(
                        "validate_inventory_resource"
                    ),
                ),
            )

        if (
            self._config.strict_provider_match
            and resource.provider
            != environment.provider
        ):
            raise CloudNormalizationError(
                "inventory resource provider "
                "does not match discovered "
                "environment provider",
                context=CloudErrorContext(
                    provider=(
                        resource.provider
                    ),
                    account_id=(
                        resource.account_id
                    ),
                    region=(
                        resource.region
                    ),
                    resource_id=(
                        resource.resource_id
                    ),
                    operation=(
                        "validate_inventory_resource"
                    ),
                    metadata={
                        "expected_provider": (
                            environment.provider.value
                        ),
                        "actual_provider": (
                            resource.provider.value
                        ),
                    },
                ),
            )

        if (
            self._config.strict_account_match
            and environment.account_id
            != "unknown"
            and resource.account_id
            != environment.account_id
        ):
            raise CloudNormalizationError(
                "inventory resource account "
                "does not match discovered "
                "environment account",
                context=CloudErrorContext(
                    provider=(
                        resource.provider
                    ),
                    account_id=(
                        resource.account_id
                    ),
                    region=(
                        resource.region
                    ),
                    resource_id=(
                        resource.resource_id
                    ),
                    operation=(
                        "validate_inventory_resource"
                    ),
                    metadata={
                        "expected_account": (
                            environment.account_id
                        ),
                        "actual_account": (
                            resource.account_id
                        ),
                    },
                ),
            )

    # ------------------------------------------------------------------
    # Deduplication
    # ------------------------------------------------------------------

    def _deduplicate(
        self,
        observations: Sequence[
            _ObservedResource
        ],
    ) -> tuple[
        list[CloudResource],
        list[InventoryConflict],
    ]:
        """Deduplicate observations by canonical resource ID."""

        selected: dict[
            str,
            _ObservedResource,
        ] = {}

        conflicts: list[
            InventoryConflict
        ] = []

        for incoming in observations:
            resource_id = (
                incoming.resource.resource_id
            )

            existing = (
                selected.get(
                    resource_id
                )
            )

            if existing is None:
                selected[
                    resource_id
                ] = incoming

                continue

            winner, reason = (
                self._choose_duplicate(
                    existing,
                    incoming,
                )
            )

            if winner is incoming:
                selected[
                    resource_id
                ] = incoming

            conflicts.append(
                InventoryConflict(
                    resource_id=resource_id,
                    existing_source=(
                        existing.source
                    ),
                    incoming_source=(
                        incoming.source
                    ),
                    selected_source=(
                        winner.source
                    ),
                    reason=reason,
                )
            )

        return (
            [
                observed.resource
                for observed
                in selected.values()
            ],
            conflicts,
        )

    def _choose_duplicate(
        self,
        existing: _ObservedResource,
        incoming: _ObservedResource,
    ) -> tuple[
        _ObservedResource,
        str,
    ]:
        """Choose which duplicate observation to preserve."""

        strategy = (
            self._config.duplicate_strategy
        )

        if (
            strategy
            == DuplicateStrategy.ERROR
        ):
            raise CloudNormalizationError(
                "duplicate canonical resource "
                f"ID: {incoming.resource.resource_id}",
                context=CloudErrorContext(
                    provider=(
                        incoming.resource.provider
                    ),
                    account_id=(
                        incoming.resource.account_id
                    ),
                    region=(
                        incoming.resource.region
                    ),
                    resource_id=(
                        incoming.resource.resource_id
                    ),
                    operation=(
                        "deduplicate_inventory"
                    ),
                ),
            )

        if (
            strategy
            == DuplicateStrategy.KEEP_FIRST
        ):
            return (
                existing,
                "keep_first strategy",
            )

        if (
            strategy
            == DuplicateStrategy.KEEP_HEALTHIEST
        ):
            existing_score = (
                self._health_score(
                    existing.resource.health
                )
            )

            incoming_score = (
                self._health_score(
                    incoming.resource.health
                )
            )

            if (
                incoming_score
                > existing_score
            ):
                return (
                    incoming,
                    "incoming observation has "
                    "stronger health state",
                )

            if (
                incoming_score
                < existing_score
            ):
                return (
                    existing,
                    "existing observation has "
                    "stronger health state",
                )

        # KEEP_LATEST, or tie-break after KEEP_HEALTHIEST.

        existing_time = (
            existing.resource.observed_at
        )

        incoming_time = (
            incoming.resource.observed_at
        )

        if incoming_time > existing_time:
            return (
                incoming,
                "incoming observation is newer",
            )

        if incoming_time < existing_time:
            return (
                existing,
                "existing observation is newer",
            )

        # Equal timestamps: higher source priority wins.

        if (
            incoming.priority
            > existing.priority
        ):
            return (
                incoming,
                "incoming source has higher "
                "priority",
            )

        return (
            existing,
            "existing source has equal or "
            "higher priority",
        )

    @staticmethod
    def _health_score(
        health: HealthStatus,
    ) -> int:
        """
        Rank health states for KEEP_HEALTHIEST.

        This strategy is optional and should only be used when the inventory
        consumer intentionally wants a health-preferred observation.
        """

        scores = {
            HealthStatus.HEALTHY: 5,
            HealthStatus.DEGRADED: 4,
            HealthStatus.UNKNOWN: 3,
            HealthStatus.UNHEALTHY: 2,
            HealthStatus.CRITICAL: 1,
        }

        return scores[
            health
        ]


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DuplicateStrategy",
    "InventoryConfig",
    "InventoryConflict",
    "InventoryDiscovery",
    "InventoryIndex",
    "InventorySnapshot",
    "InventorySource",
    "InventorySourceDiagnostic",
    "InventorySourceState",
]
