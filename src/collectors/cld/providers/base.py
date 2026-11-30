"""
Base provider-adapter contracts for the OSHA cloud collector.

Provider adapters are responsible for retrieving authorised provider-native
cloud data and converting it into inputs accepted by OSHA's normalization
subsystem.

The boundary is:

    provider SDK / API
            |
            v
    CloudProviderAdapter
            |
            v
    ProviderCollection
            |
            v
    normalization/
            |
            +-- CloudResource
            +-- CloudRelationship
            +-- CloudMetric
            +-- CloudLogRecord
            +-- CloudSpan
            +-- CloudEvent

Concrete adapters may support providers such as:

- Amazon Web Services
- Microsoft Azure
- Google Cloud
- IBM Cloud
- OpenStack

Provider adapters should collect data. They should not duplicate canonical
normalization logic.

Security boundary:

Adapters may hold provider SDK clients internally while collecting, but
ProviderCollection objects and normalization inputs must never contain:

- passwords
- secret access keys
- client secrets
- private keys
- bearer tokens
- refresh tokens
- session tokens
- authentication cookies
- MFA seeds
- recovery codes
- raw customer payloads

Secret-bearing authentication objects must remain inside provider-specific
client/session implementations.
"""

from __future__ import annotations

from abc import (
    ABC,
    abstractmethod,
)
from collections import Counter
from collections.abc import (
    AsyncIterator,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import (
    datetime,
    timezone,
)
from enum import StrEnum
from types import MappingProxyType
from typing import (
    Any,
    Generic,
    TypeVar,
)

from ..core.models import (
    CloudProvider,
)
from ..normalization.context import (
    NormalizationContext,
    NormalizationContextBuilder,
    NormalizationDomain,
)
from ..normalization.events import (
    EventNormalizationInput,
)
from ..normalization.logs import (
    LogNormalizationInput,
)
from ..normalization.metrics import (
    MetricNormalizationInput,
)
from ..normalization.pipeline import (
    NormalizationPipelineResult,
    normalize_collection,
)
from ..normalization.relationships import (
    RelationshipNormalizationInput,
)
from ..normalization.resources import (
    ResourceNormalizationInput,
)
from ..normalization.traces import (
    SpanNormalizationInput,
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


def _as_utc(
    name: str,
    value: datetime,
) -> datetime:
    """Normalise timezone-aware datetime to UTC."""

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
# Provider capability
# ---------------------------------------------------------------------------

class ProviderCapability(StrEnum):
    """Capability exposed by a provider adapter."""

    DISCOVERY = "discovery"

    INVENTORY = "inventory"

    RELATIONSHIPS = "relationships"

    METRICS = "metrics"

    LOGS = "logs"

    TRACES = "traces"

    EVENTS = "events"

    IDENTITY = "identity"

    ACTIVITY = "activity"

    HEALTH = "health"

    SECURITY = "security"


# ---------------------------------------------------------------------------
# Collection status
# ---------------------------------------------------------------------------

class ProviderCollectionStatus(StrEnum):
    """Outcome of one provider collection."""

    SUCCESS = "success"

    PARTIAL = "partial"

    FAILED = "failed"

    EMPTY = "empty"

    CANCELLED = "cancelled"


# ---------------------------------------------------------------------------
# Collection phase
# ---------------------------------------------------------------------------

class ProviderCollectionPhase(StrEnum):
    """Provider collection phase."""

    DISCOVERY = "discovery"

    RESOURCES = "resources"

    RELATIONSHIPS = "relationships"

    METRICS = "metrics"

    LOGS = "logs"

    TRACES = "traces"

    EVENTS = "events"

    IDENTITY = "identity"

    ACTIVITY = "activity"

    HEALTH = "health"

    SECURITY = "security"


# ---------------------------------------------------------------------------
# Provider scope
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderScope:
    """
    Provider/account/location collection scope.

    account_id means the provider-native account boundary:

    AWS:
        account ID

    Azure:
        subscription ID

    Google Cloud:
        project ID

    IBM Cloud:
        account identifier

    OpenStack:
        project/tenant identifier
    """

    provider: CloudProvider

    platform: str

    account_id: str

    tenant_id: str | None = None

    organisation_id: str | None = None

    region: str | None = None

    availability_zone: str | None = None

    partition: str | None = None

    endpoint: str | None = None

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
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        for name in (
            "tenant_id",
            "organisation_id",
            "region",
            "availability_zone",
            "partition",
            "endpoint",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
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

    def normalization_context(
        self,
        *,
        domain: NormalizationDomain = (
            NormalizationDomain.GENERAL
        ),
        collector: str | None = None,
        collector_version: str | None = None,
        source_service: str | None = None,
        source_operation: str | None = None,
        source_api_version: str | None = None,
    ) -> NormalizationContext:
        """Build normalization context for this provider scope."""

        return NormalizationContextBuilder(
            provider=self.provider,
            platform=self.platform,
            account_id=self.account_id,
            tenant_id=self.tenant_id,
            organization_id=(
                self.organisation_id
            ),
            region=self.region,
            availability_zone=(
                self.availability_zone
            ),
            partition=self.partition,
            endpoint=self.endpoint,
            domain=domain,
            source_service=source_service,
            source_operation=source_operation,
            source_api_version=(
                source_api_version
            ),
            collector=collector,
            collector_version=(
                collector_version
            ),
            scope_attributes=(
                self.attributes
            ),
        ).build()


# ---------------------------------------------------------------------------
# Collection window
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCollectionWindow:
    """
    Time interval used for telemetry/event collection.

    Inventory collection may ignore this window.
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

        if self.end < self.start:
            raise ValueError(
                "collection window end must "
                "not precede start"
            )

    @property
    def seconds(
        self,
    ) -> float:
        """Return collection-window duration."""

        return (
            self.end
            - self.start
        ).total_seconds()


# ---------------------------------------------------------------------------
# Collection issue
# ---------------------------------------------------------------------------

class ProviderIssueSeverity(StrEnum):
    """Severity of provider-collection issue."""

    INFO = "info"

    WARNING = "warning"

    ERROR = "error"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCollectionIssue:
    """Safe diagnostic issue from a provider adapter."""

    phase: ProviderCollectionPhase

    code: str

    message: str

    severity: ProviderIssueSeverity = (
        ProviderIssueSeverity.WARNING
    )

    service: str | None = None

    operation: str | None = None

    retryable: bool | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "code",
            "message",
        ):
            object.__setattr__(
                self,
                name,
                _require_text(
                    name,
                    getattr(
                        self,
                        name,
                    ),
                ),
            )

        object.__setattr__(
            self,
            "service",
            _optional_text(
                self.service
            ),
        )

        object.__setattr__(
            self,
            "operation",
            _optional_text(
                self.operation
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Provider collection
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCollection:
    """
    Provider-native data transformed into normalization inputs.

    This is the primary output of CloudProviderAdapter.collect().
    """

    scope: ProviderScope

    resources: tuple[
        ResourceNormalizationInput,
        ...
    ] = ()

    relationships: tuple[
        RelationshipNormalizationInput,
        ...
    ] = ()

    metrics: tuple[
        MetricNormalizationInput,
        ...
    ] = ()

    logs: tuple[
        LogNormalizationInput,
        ...
    ] = ()

    spans: tuple[
        SpanNormalizationInput,
        ...
    ] = ()

    events: tuple[
        EventNormalizationInput,
        ...
    ] = ()

    issues: tuple[
        ProviderCollectionIssue,
        ...
    ] = ()

    started_at: datetime = field(
        default_factory=utc_now
    )

    completed_at: datetime = field(
        default_factory=utc_now
    )

    status: ProviderCollectionStatus = (
        ProviderCollectionStatus.SUCCESS
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resources",
            "relationships",
            "metrics",
            "logs",
            "spans",
            "events",
            "issues",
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
            "started_at",
            _as_utc(
                "started_at",
                self.started_at,
            ),
        )

        object.__setattr__(
            self,
            "completed_at",
            _as_utc(
                "completed_at",
                self.completed_at,
            ),
        )

        if (
            self.completed_at
            < self.started_at
        ):
            raise ValueError(
                "completed_at must not precede "
                "started_at"
            )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def record_count(
        self,
    ) -> int:
        """Return total normalizable record count."""

        return sum(
            len(
                getattr(
                    self,
                    name,
                )
            )
            for name in (
                "resources",
                "relationships",
                "metrics",
                "logs",
                "spans",
                "events",
            )
        )

    @property
    def duration_seconds(
        self,
    ) -> float:
        """Return provider collection duration."""

        return (
            self.completed_at
            - self.started_at
        ).total_seconds()

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return safe provider collection summary."""

        severities = Counter(
            issue.severity.value
            for issue
            in self.issues
        )

        phases = Counter(
            issue.phase.value
            for issue
            in self.issues
        )

        return {
            "provider": (
                self.scope.provider.value
            ),
            "platform": (
                self.scope.platform
            ),
            "account_id": (
                self.scope.account_id
            ),
            "region": (
                self.scope.region
            ),
            "status": (
                self.status.value
            ),
            "record_count": (
                self.record_count
            ),
            "resource_count": (
                len(
                    self.resources
                )
            ),
            "relationship_count": (
                len(
                    self.relationships
                )
            ),
            "metric_count": (
                len(
                    self.metrics
                )
            ),
            "log_count": (
                len(
                    self.logs
                )
            ),
            "span_count": (
                len(
                    self.spans
                )
            ),
            "event_count": (
                len(
                    self.events
                )
            ),
            "issue_count": (
                len(
                    self.issues
                )
            ),
            "issues_by_severity": dict(
                sorted(
                    severities.items()
                )
            ),
            "issues_by_phase": dict(
                sorted(
                    phases.items()
                )
            ),
            "duration_seconds": (
                self.duration_seconds
            ),
            "started_at": (
                self.started_at.isoformat()
            ),
            "completed_at": (
                self.completed_at.isoformat()
            ),
        }

    def normalize(
        self,
        *,
        domain: NormalizationDomain = (
            NormalizationDomain.GENERAL
        ),
        collector: str | None = None,
        collector_version: str | None = None,
    ) -> NormalizationPipelineResult:
        """Run OSHA normalization over this provider collection."""

        context = (
            self.scope.normalization_context(
                domain=domain,
                collector=collector,
                collector_version=(
                    collector_version
                ),
            )
        )

        return normalize_collection(
            context,
            resources=self.resources,
            relationships=(
                self.relationships
            ),
            metrics=self.metrics,
            logs=self.logs,
            spans=self.spans,
            events=self.events,
            metadata={
                **dict(
                    self.metadata
                ),
                "provider_collection_status": (
                    self.status.value
                ),
                "provider_issue_count": (
                    len(
                        self.issues
                    )
                ),
            },
        )


# ---------------------------------------------------------------------------
# Mutable collection builder
# ---------------------------------------------------------------------------

@dataclass(
    slots=True,
    kw_only=True,
)
class ProviderCollectionBuilder:
    """Mutable builder used internally by provider adapters."""

    scope: ProviderScope

    started_at: datetime = field(
        default_factory=utc_now
    )

    resources: list[
        ResourceNormalizationInput
    ] = field(
        default_factory=list
    )

    relationships: list[
        RelationshipNormalizationInput
    ] = field(
        default_factory=list
    )

    metrics: list[
        MetricNormalizationInput
    ] = field(
        default_factory=list
    )

    logs: list[
        LogNormalizationInput
    ] = field(
        default_factory=list
    )

    spans: list[
        SpanNormalizationInput
    ] = field(
        default_factory=list
    )

    events: list[
        EventNormalizationInput
    ] = field(
        default_factory=list
    )

    issues: list[
        ProviderCollectionIssue
    ] = field(
        default_factory=list
    )

    metadata: dict[
        str,
        Any,
    ] = field(
        default_factory=dict
    )

    def issue(
        self,
        *,
        phase: ProviderCollectionPhase,
        code: str,
        message: str,
        severity: ProviderIssueSeverity = (
            ProviderIssueSeverity.WARNING
        ),
        service: str | None = None,
        operation: str | None = None,
        retryable: bool | None = None,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> None:
        """Add safe provider collection issue."""

        self.issues.append(
            ProviderCollectionIssue(
                phase=phase,
                code=code,
                message=message,
                severity=severity,
                service=service,
                operation=operation,
                retryable=retryable,
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

    def build(
        self,
        *,
        completed_at: datetime | None = None,
        status: ProviderCollectionStatus | None = None,
    ) -> ProviderCollection:
        """Build immutable provider collection."""

        completed = (
            completed_at
            or utc_now()
        )

        if status is None:
            errors = any(
                issue.severity
                == ProviderIssueSeverity.ERROR
                for issue
                in self.issues
            )

            if (
                not self.resources
                and not self.relationships
                and not self.metrics
                and not self.logs
                and not self.spans
                and not self.events
                and not self.issues
            ):
                status = (
                    ProviderCollectionStatus.EMPTY
                )

            elif errors:
                # Collection may still contain usable partial data.
                status = (
                    ProviderCollectionStatus.PARTIAL
                )

            else:
                status = (
                    ProviderCollectionStatus.SUCCESS
                )

        return ProviderCollection(
            scope=self.scope,
            resources=tuple(
                self.resources
            ),
            relationships=tuple(
                self.relationships
            ),
            metrics=tuple(
                self.metrics
            ),
            logs=tuple(
                self.logs
            ),
            spans=tuple(
                self.spans
            ),
            events=tuple(
                self.events
            ),
            issues=tuple(
                self.issues
            ),
            started_at=(
                self.started_at
            ),
            completed_at=(
                completed
            ),
            status=status,
            metadata=self.metadata,
        )


# ---------------------------------------------------------------------------
# Discovery result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderDiscoveryResult:
    """Provider scopes discovered by an adapter."""

    scopes: tuple[
        ProviderScope,
        ...
    ]

    issues: tuple[
        ProviderCollectionIssue,
        ...
    ] = ()

    discovered_at: datetime = field(
        default_factory=utc_now
    )

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "scopes",
            tuple(
                self.scopes
            ),
        )

        object.__setattr__(
            self,
            "issues",
            tuple(
                self.issues
            ),
        )

        object.__setattr__(
            self,
            "discovered_at",
            _as_utc(
                "discovered_at",
                self.discovered_at,
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Provider request
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ProviderCollectionRequest:
    """Parameters for one provider collection operation."""

    scope: ProviderScope

    capabilities: frozenset[
        ProviderCapability
    ] = field(
        default_factory=frozenset
    )

    window: ProviderCollectionWindow | None = None

    domains: frozenset[
        NormalizationDomain
    ] = field(
        default_factory=frozenset
    )

    service_filters: tuple[
        str,
        ...
    ] = ()

    resource_filters: tuple[
        str,
        ...
    ] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "capabilities",
            frozenset(
                self.capabilities
            ),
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
            "service_filters",
            tuple(
                dict.fromkeys(
                    self.service_filters
                )
            ),
        )

        object.__setattr__(
            self,
            "resource_filters",
            tuple(
                dict.fromkeys(
                    self.resource_filters
                )
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Adapter state
# ---------------------------------------------------------------------------

class ProviderAdapterState(StrEnum):
    """Lifecycle state of a provider adapter."""

    CREATED = "created"

    READY = "ready"

    CLOSED = "closed"


# ---------------------------------------------------------------------------
# Abstract provider adapter
# ---------------------------------------------------------------------------

class CloudProviderAdapter(ABC):
    """
    Base class implemented by every cloud-provider integration.

    Concrete implementations are responsible for:

    - provider authentication/client construction
    - scope discovery
    - provider API pagination
    - API throttling handling
    - provider-specific retry classification
    - collection of authorised raw cloud metadata
    - mapping raw records to normalization inputs

    Concrete implementations should not duplicate canonical normalization.
    """

    __slots__ = (
        "_state",
    )

    def __init__(
        self,
    ) -> None:
        self._state = (
            ProviderAdapterState.CREATED
        )

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------

    @property
    @abstractmethod
    def provider(
        self,
    ) -> CloudProvider:
        """Return provider represented by this adapter."""

        raise NotImplementedError

    @property
    @abstractmethod
    def platform(
        self,
    ) -> str:
        """Return stable adapter/platform identifier."""

        raise NotImplementedError

    @property
    def name(
        self,
    ) -> str:
        """Return human-readable adapter identifier."""

        return (
            f"{self.provider.value}:"
            f"{self.platform}"
        )

    # ------------------------------------------------------------------
    # Capabilities
    # ------------------------------------------------------------------

    @property
    @abstractmethod
    def capabilities(
        self,
    ) -> frozenset[
        ProviderCapability
    ]:
        """Return capabilities implemented by the adapter."""

        raise NotImplementedError

    def supports(
        self,
        capability: ProviderCapability,
    ) -> bool:
        """Return whether adapter supports capability."""

        return (
            capability
            in self.capabilities
        )

    def supports_all(
        self,
        capabilities: Iterable[
            ProviderCapability
        ],
    ) -> bool:
        """Return whether all requested capabilities are supported."""

        return all(
            self.supports(
                capability
            )
            for capability
            in capabilities
        )

    # ------------------------------------------------------------------
    # State
    # ------------------------------------------------------------------

    @property
    def state(
        self,
    ) -> ProviderAdapterState:
        """Return adapter lifecycle state."""

        return self._state

    @property
    def ready(
        self,
    ) -> bool:
        """Return whether adapter is ready for collection."""

        return (
            self._state
            == ProviderAdapterState.READY
        )

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def open(
        self,
    ) -> None:
        """
        Initialise provider clients.

        Concrete adapters may override this method, but should call
        super().open() after successful client initialisation.
        """

        if (
            self._state
            == ProviderAdapterState.CLOSED
        ):
            raise RuntimeError(
                "closed provider adapter cannot "
                "be reopened"
            )

        self._state = (
            ProviderAdapterState.READY
        )

    async def close(
        self,
    ) -> None:
        """
        Close provider clients and release local resources.

        Concrete adapters overriding this method should close their SDK
        clients before calling super().close().
        """

        self._state = (
            ProviderAdapterState.CLOSED
        )

    async def __aenter__(
        self,
    ) -> CloudProviderAdapter:
        await self.open()

        return self

    async def __aexit__(
        self,
        exc_type: Any,
        exc: Any,
        tb: Any,
    ) -> None:
        await self.close()

    def _require_ready(
        self,
    ) -> None:
        """Ensure adapter is ready."""

        if not self.ready:
            raise RuntimeError(
                "provider adapter is not ready"
            )

    # ------------------------------------------------------------------
    # Scope discovery
    # ------------------------------------------------------------------

    @abstractmethod
    async def discover(
        self,
    ) -> ProviderDiscoveryResult:
        """
        Discover provider collection scopes.

        Examples:

        AWS:
            accounts / regions

        Azure:
            subscriptions / regions

        Google Cloud:
            projects / regions

        IBM Cloud:
            account/resource groups/regions

        OpenStack:
            projects/regions
        """

        raise NotImplementedError

    # ------------------------------------------------------------------
    # High-level collection
    # ------------------------------------------------------------------

    async def collect(
        self,
        request: ProviderCollectionRequest,
    ) -> ProviderCollection:
        """
        Collect requested provider capabilities.

        Default implementation invokes the granular collection methods
        implemented by the concrete adapter.

        This provides one predictable orchestration contract while allowing
        each provider to optimise individual methods.
        """

        self._require_ready()

        requested = (
            request.capabilities
            or self.capabilities
        )

        unsupported = (
            requested
            - self.capabilities
        )

        if unsupported:
            names = ", ".join(
                sorted(
                    item.value
                    for item
                    in unsupported
                )
            )

            raise ValueError(
                "provider adapter does not support "
                f"requested capabilities: {names}"
            )

        builder = (
            ProviderCollectionBuilder(
                scope=(
                    request.scope
                )
            )
        )

        if (
            ProviderCapability.INVENTORY
            in requested
        ):
            builder.resources.extend(
                await self.collect_resources(
                    request
                )
            )

        if (
            ProviderCapability.RELATIONSHIPS
            in requested
        ):
            builder.relationships.extend(
                await self.collect_relationships(
                    request
                )
            )

        if (
            ProviderCapability.METRICS
            in requested
        ):
            builder.metrics.extend(
                await self.collect_metrics(
                    request
                )
            )

        if (
            ProviderCapability.LOGS
            in requested
        ):
            builder.logs.extend(
                await self.collect_logs(
                    request
                )
            )

        if (
            ProviderCapability.TRACES
            in requested
        ):
            builder.spans.extend(
                await self.collect_spans(
                    request
                )
            )

        if (
            ProviderCapability.EVENTS
            in requested
        ):
            builder.events.extend(
                await self.collect_events(
                    request
                )
            )

        await self.enrich_collection(
            request,
            builder,
        )

        return builder.build()

    # ------------------------------------------------------------------
    # Granular collectors
    # ------------------------------------------------------------------

    async def collect_resources(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        ResourceNormalizationInput
    ]:
        """Collect provider resources."""

        return ()

    async def collect_relationships(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        RelationshipNormalizationInput
    ]:
        """Collect resource relationships."""

        return ()

    async def collect_metrics(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        MetricNormalizationInput
    ]:
        """Collect provider telemetry metrics."""

        return ()

    async def collect_logs(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        LogNormalizationInput
    ]:
        """Collect provider log records."""

        return ()

    async def collect_spans(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        SpanNormalizationInput
    ]:
        """Collect provider distributed trace spans."""

        return ()

    async def collect_events(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        EventNormalizationInput
    ]:
        """Collect provider audit/lifecycle events."""

        return ()

    async def enrich_collection(
        self,
        request: ProviderCollectionRequest,
        builder: ProviderCollectionBuilder,
    ) -> None:
        """
        Provider-specific enrichment hook.

        Typical uses include:

        - additional safe metadata
        - provider API version information
        - issues from optional collection paths
        - capability-specific details

        The default implementation performs no action.
        """

        return None


# ---------------------------------------------------------------------------
# Streaming adapter extension
# ---------------------------------------------------------------------------

CollectionItemT = TypeVar(
    "CollectionItemT"
)


class StreamingProviderAdapter(
    CloudProviderAdapter,
    Generic[
        CollectionItemT
    ],
    ABC,
):
    """
    Optional extension for providers that expose streaming/paginated data.

    Runtime code can consume iter_items() without forcing the adapter to
    materialise every provider record in memory.
    """

    @abstractmethod
    async def iter_items(
        self,
        request: ProviderCollectionRequest,
    ) -> AsyncIterator[
        CollectionItemT
    ]:
        """Yield provider-specific collection items."""

        raise NotImplementedError


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CloudProviderAdapter",
    "ProviderAdapterState",
    "ProviderCapability",
    "ProviderCollection",
    "ProviderCollectionBuilder",
    "ProviderCollectionIssue",
    "ProviderCollectionPhase",
    "ProviderCollectionRequest",
    "ProviderCollectionStatus",
    "ProviderCollectionWindow",
    "ProviderDiscoveryResult",
    "ProviderIssueSeverity",
    "ProviderScope",
    "StreamingProviderAdapter",
    "utc_now",
]
