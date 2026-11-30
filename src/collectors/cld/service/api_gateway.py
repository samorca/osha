"""
API gateway modeling and analysis for the OSHA cloud collector.

This module provides provider-neutral API gateway intelligence for services
such as:

- AWS API Gateway
- Azure API Management
- Google API Gateway
- Google Apigee
- IBM API Connect
- Kong-based managed gateways
- other managed HTTP/WebSocket gateways

It models:

- APIs
- stages / environments
- deployments
- routes
- HTTP methods
- integrations
- authorizers
- authentication requirements
- throttling configuration
- custom domains
- public/private exposure
- request latency
- backend/integration latency
- client errors
- server errors
- throttling
- availability
- gateway-to-backend topology

This module is observational. It does not invoke APIs, retrieve credentials,
change routes, modify authentication, deploy APIs, or update gateway
configuration.

Request/response bodies, Authorization headers, API keys, JWTs, OAuth
tokens, cookies, credentials, and customer payloads must never be stored.
"""

from __future__ import annotations

from collections import defaultdict
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudRelationship,
    HealthStatus,
    RelationshipType,
    ResourceRef,
)
from .inventory import (
    ManagedService,
    ServiceClass,
)
from .metrics import (
    ServiceMetricBatch,
    ServiceMetricIndex,
    ServiceMetricName,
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
# HTTP method
# ---------------------------------------------------------------------------

class APIHTTPMethod(StrEnum):
    """Normalized API HTTP method."""

    GET = "GET"

    POST = "POST"

    PUT = "PUT"

    PATCH = "PATCH"

    DELETE = "DELETE"

    HEAD = "HEAD"

    OPTIONS = "OPTIONS"

    CONNECT = "CONNECT"

    TRACE = "TRACE"

    ANY = "ANY"


# ---------------------------------------------------------------------------
# API protocol
# ---------------------------------------------------------------------------

class APIProtocol(StrEnum):
    """API gateway protocol."""

    HTTP = "http"

    REST = "rest"

    WEBSOCKET = "websocket"

    GRAPHQL = "graphql"

    GRPC = "grpc"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Exposure
# ---------------------------------------------------------------------------

class APIExposure(StrEnum):
    """API network exposure."""

    PUBLIC = "public"

    PRIVATE = "private"

    INTERNAL = "internal"

    MIXED = "mixed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Authentication type
# ---------------------------------------------------------------------------

class APIAuthenticationType(StrEnum):
    """Normalized gateway authentication type."""

    NONE = "none"

    API_KEY = "api_key"

    BASIC = "basic"

    JWT = "jwt"

    OAUTH2 = "oauth2"

    OIDC = "oidc"

    IAM = "iam"

    MUTUAL_TLS = "mutual_tls"

    CUSTOM = "custom"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Integration type
# ---------------------------------------------------------------------------

class APIIntegrationType(StrEnum):
    """Normalized gateway backend integration."""

    HTTP = "http"

    HTTP_PROXY = "http_proxy"

    FUNCTION = "function"

    SERVERLESS = "serverless"

    CONTAINER = "container"

    LOAD_BALANCER = "load_balancer"

    QUEUE = "queue"

    TOPIC = "topic"

    EVENT_BUS = "event_bus"

    WORKFLOW = "workflow"

    CLOUD_SERVICE = "cloud_service"

    MOCK = "mock"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Health state
# ---------------------------------------------------------------------------

class APIPerformanceState(StrEnum):
    """Gateway-specific performance state."""

    HEALTHY = "healthy"

    DEGRADED = "degraded"

    CRITICAL = "critical"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Authorizer
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIAuthorizer:
    """Normalized API gateway authorizer."""

    authorizer_id: str

    name: str | None = None

    authentication_type: APIAuthenticationType = (
        APIAuthenticationType.UNKNOWN
    )

    resource: ResourceRef | None = None

    issuer: str | None = None

    audiences: tuple[
        str,
        ...
    ] = ()

    enabled: bool = True

    cache_ttl_seconds: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "authorizer_id",
            _require_text(
                "authorizer_id",
                self.authorizer_id,
            ),
        )

        object.__setattr__(
            self,
            "audiences",
            tuple(
                dict.fromkeys(
                    self.audiences
                )
            ),
        )

        if (
            self.cache_ttl_seconds is not None
            and self.cache_ttl_seconds < 0
        ):
            raise ValueError(
                "cache_ttl_seconds must not "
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
# Integration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIIntegration:
    """Backend integration for an API gateway route."""

    integration_id: str

    integration_type: APIIntegrationType

    target: ResourceRef | None = None

    target_uri: str | None = None

    timeout_seconds: float | None = None

    connection_type: str | None = None

    enabled: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "integration_id",
            _require_text(
                "integration_id",
                self.integration_id,
            ),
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
# Route
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIRoute:
    """Normalized API route."""

    route_id: str

    path: str

    methods: tuple[
        APIHTTPMethod,
        ...
    ]

    integration: APIIntegration | None = None

    authentication_required: bool | None = None

    authentication_type: APIAuthenticationType = (
        APIAuthenticationType.UNKNOWN
    )

    authorizer_id: str | None = None

    api_key_required: bool | None = None

    throttling_rate_limit: float | None = None

    throttling_burst_limit: int | None = None

    enabled: bool = True

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "route_id",
            _require_text(
                "route_id",
                self.route_id,
            ),
        )

        object.__setattr__(
            self,
            "path",
            _require_text(
                "path",
                self.path,
            ),
        )

        object.__setattr__(
            self,
            "methods",
            tuple(
                dict.fromkeys(
                    self.methods
                )
            ),
        )

        if not self.methods:
            raise ValueError(
                "API route must contain "
                "at least one HTTP method"
            )

        if (
            self.throttling_rate_limit
            is not None
            and self.throttling_rate_limit < 0
        ):
            raise ValueError(
                "throttling_rate_limit must "
                "not be negative"
            )

        if (
            self.throttling_burst_limit
            is not None
            and self.throttling_burst_limit < 0
        ):
            raise ValueError(
                "throttling_burst_limit must "
                "not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Stage
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIStage:
    """API deployment stage/environment."""

    stage_id: str

    name: str

    deployment_id: str | None = None

    base_url: str | None = None

    active: bool = True

    auto_deploy: bool | None = None

    logging_enabled: bool | None = None

    tracing_enabled: bool | None = None

    cache_enabled: bool | None = None

    throttling_rate_limit: float | None = None

    throttling_burst_limit: int | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "stage_id",
            _require_text(
                "stage_id",
                self.stage_id,
            ),
        )

        object.__setattr__(
            self,
            "name",
            _require_text(
                "name",
                self.name,
            ),
        )

        if (
            self.throttling_rate_limit is not None
            and self.throttling_rate_limit < 0
        ):
            raise ValueError(
                "throttling_rate_limit must "
                "not be negative"
            )

        if (
            self.throttling_burst_limit is not None
            and self.throttling_burst_limit < 0
        ):
            raise ValueError(
                "throttling_burst_limit must "
                "not be negative"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Deployment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIDeployment:
    """Published API deployment metadata."""

    deployment_id: str

    version: str | None = None

    description: str | None = None

    deployed_at: datetime | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "deployment_id",
            _require_text(
                "deployment_id",
                self.deployment_id,
            ),
        )

        if self.deployed_at is not None:
            object.__setattr__(
                self,
                "deployed_at",
                _as_utc(
                    "deployed_at",
                    self.deployed_at,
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
# Domain
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIDomain:
    """Custom/default API gateway domain."""

    domain_name: str

    public: bool | None = None

    mutual_tls_enabled: bool | None = None

    certificate_id: str | None = None

    tls_policy: str | None = None

    base_path: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "domain_name",
            _require_text(
                "domain_name",
                self.domain_name,
            ).lower(),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Gateway
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIGateway:
    """Detailed provider-neutral API gateway."""

    service: ManagedService

    protocol: APIProtocol

    exposure: APIExposure = (
        APIExposure.UNKNOWN
    )

    routes: tuple[
        APIRoute,
        ...
    ] = ()

    stages: tuple[
        APIStage,
        ...
    ] = ()

    deployments: tuple[
        APIDeployment,
        ...
    ] = ()

    authorizers: tuple[
        APIAuthorizer,
        ...
    ] = ()

    domains: tuple[
        APIDomain,
        ...
    ] = ()

    default_authentication_type: APIAuthenticationType = (
        APIAuthenticationType.UNKNOWN
    )

    access_logging_enabled: bool | None = None

    execution_logging_enabled: bool | None = None

    tracing_enabled: bool | None = None

    waf_resource_id: str | None = None

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        if (
            self.service.service_class
            != ServiceClass.API_GATEWAY
        ):
            raise ValueError(
                "APIGateway requires "
                "ServiceClass.API_GATEWAY"
            )

        for name in (
            "routes",
            "stages",
            "deployments",
            "authorizers",
            "domains",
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
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )

    @property
    def resource(
        self,
    ) -> ResourceRef:
        """Return gateway resource reference."""

        return self.service.resource.ref

    @property
    def public(
        self,
    ) -> bool | None:
        """Return inferred public exposure."""

        if (
            self.exposure
            == APIExposure.PUBLIC
        ):
            return True

        if self.exposure in {
            APIExposure.PRIVATE,
            APIExposure.INTERNAL,
        }:
            return False

        explicit = [
            domain.public
            for domain
            in self.domains
            if domain.public
            is not None
        ]

        if explicit:
            return any(
                explicit
            )

        return self.service.public


# ---------------------------------------------------------------------------
# Telemetry
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIGatewayTelemetry:
    """Latest normalized API gateway telemetry."""

    requests: float | None = None

    request_rate: float | None = None

    latency_ms: float | None = None

    backend_latency_ms: float | None = None

    integration_latency_ms: float | None = None

    error_rate: float | None = None

    client_error_rate: float | None = None

    server_error_rate: float | None = None

    throttle_rate: float | None = None

    availability: float | None = None

    timeout_delta: float | None = None

    observed_at: datetime | None = None

    def __post_init__(self) -> None:
        for name in (
            "requests",
            "request_rate",
            "latency_ms",
            "backend_latency_ms",
            "integration_latency_ms",
            "error_rate",
            "client_error_rate",
            "server_error_rate",
            "throttle_rate",
            "availability",
            "timeout_delta",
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

        for name in (
            "error_rate",
            "client_error_rate",
            "server_error_rate",
            "throttle_rate",
            "availability",
        ):
            value = getattr(
                self,
                name,
            )

            if (
                value is not None
                and value > 100
            ):
                raise ValueError(
                    f"{name} must not "
                    "exceed 100"
                )

        if self.observed_at is not None:
            object.__setattr__(
                self,
                "observed_at",
                _as_utc(
                    "observed_at",
                    self.observed_at,
                ),
            )


# ---------------------------------------------------------------------------
# Policy
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIGatewayPolicy:
    """Operational and configuration policy for API gateways."""

    latency_warning_ms: float = 500.0

    latency_critical_ms: float = 2000.0

    backend_latency_warning_ms: float = 400.0

    backend_latency_critical_ms: float = 1500.0

    server_error_warning_percent: float = 1.0

    server_error_critical_percent: float = 5.0

    client_error_warning_percent: float = 10.0

    client_error_critical_percent: float = 25.0

    throttle_warning_percent: float = 1.0

    throttle_critical_percent: float = 10.0

    availability_warning_percent: float = 99.0

    availability_critical_percent: float = 95.0

    timeout_warning_delta: float = 1.0

    timeout_critical_delta: float = 20.0

    require_authentication: bool = False

    require_access_logging: bool = False

    require_tracing: bool = False

    public_api_requires_authentication: bool = True

    def __post_init__(self) -> None:
        high_pairs = (
            (
                self.latency_warning_ms,
                self.latency_critical_ms,
            ),
            (
                self.backend_latency_warning_ms,
                self.backend_latency_critical_ms,
            ),
            (
                self.server_error_warning_percent,
                self.server_error_critical_percent,
            ),
            (
                self.client_error_warning_percent,
                self.client_error_critical_percent,
            ),
            (
                self.throttle_warning_percent,
                self.throttle_critical_percent,
            ),
            (
                self.timeout_warning_delta,
                self.timeout_critical_delta,
            ),
        )

        for warning, critical in (
            high_pairs
        ):
            if (
                warning < 0
                or critical <= warning
            ):
                raise ValueError(
                    "critical threshold must "
                    "exceed non-negative warning"
                )

        if not (
            0.0
            <= self.availability_critical_percent
            < self.availability_warning_percent
            <= 100.0
        ):
            raise ValueError(
                "availability thresholds must "
                "satisfy critical < warning"
            )


# ---------------------------------------------------------------------------
# Assessment
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class APIGatewayAssessment:
    """API gateway operational/configuration assessment."""

    resource: ResourceRef

    state: APIPerformanceState

    health: HealthStatus

    telemetry: APIGatewayTelemetry

    exposed_route_count: int

    unauthenticated_route_count: int

    reasons: tuple[str, ...]

    evaluated_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "reasons",
            tuple(
                self.reasons
            ),
        )

        object.__setattr__(
            self,
            "evaluated_at",
            _as_utc(
                "evaluated_at",
                self.evaluated_at,
            ),
        )


# ---------------------------------------------------------------------------
# Analyzer
# ---------------------------------------------------------------------------

class APIGatewayAnalyzer:
    """Analyze normalized API gateway configuration and telemetry."""

    __slots__ = (
        "_gateway",
        "_metrics",
        "_policy",
    )

    def __init__(
        self,
        gateway: APIGateway,
        metrics: (
            ServiceMetricBatch
            | ServiceMetricIndex
        ),
        *,
        policy: APIGatewayPolicy | None = None,
    ) -> None:
        self._gateway = gateway

        self._metrics = (
            metrics
            if isinstance(
                metrics,
                ServiceMetricIndex,
            )
            else ServiceMetricIndex(
                metrics
            )
        )

        self._policy = (
            policy
            or APIGatewayPolicy()
        )

    @property
    def gateway(
        self,
    ) -> APIGateway:
        """Return analyzed API gateway."""

        return self._gateway

    # ------------------------------------------------------------------
    # Metrics
    # ------------------------------------------------------------------

    def _latest(
        self,
        name: ServiceMetricName,
    ) -> float | None:
        """Return latest normalized gateway metric."""

        point = (
            self._metrics.latest(
                resource_id=(
                    self._gateway.service.resource.resource_id
                ),
                name=name,
            )
        )

        if point is None:
            return None

        return float(
            point.value
        )

    def _counter_delta(
        self,
        name: ServiceMetricName,
    ) -> float | None:
        """Calculate aggregate latest counter growth."""

        points = tuple(
            point
            for point
            in self._metrics.resource(
                self._gateway.service.resource.resource_id
            )
            if point.name
            == name
        )

        groups: dict[
            tuple[
                tuple[str, str],
                ...
            ],
            list[Any],
        ] = defaultdict(
            list
        )

        for point in points:
            key = tuple(
                sorted(
                    point.dimensions.items()
                )
            )

            groups[
                key
            ].append(
                point
            )

        total = 0.0
        usable = False

        for series in groups.values():
            ordered = sorted(
                series,
                key=lambda item: (
                    item.timestamp
                ),
            )

            if len(ordered) < 2:
                continue

            usable = True

            previous = float(
                ordered[-2].value
            )

            current = float(
                ordered[-1].value
            )

            delta = (
                current - previous
            )

            if delta < 0:
                delta = max(
                    0.0,
                    current,
                )

            total += delta

        return (
            total
            if usable
            else None
        )

    def telemetry(
        self,
    ) -> APIGatewayTelemetry:
        """Return current gateway telemetry."""

        points = self._metrics.resource(
            self._gateway.service.resource.resource_id
        )

        observed_at = max(
            (
                point.timestamp
                for point
                in points
            ),
            default=None,
        )

        return APIGatewayTelemetry(
            requests=self._latest(
                ServiceMetricName.REQUESTS
            ),
            request_rate=self._latest(
                ServiceMetricName.REQUEST_RATE
            ),
            latency_ms=self._latest(
                ServiceMetricName.LATENCY
            ),
            backend_latency_ms=self._latest(
                ServiceMetricName.BACKEND_LATENCY
            ),
            integration_latency_ms=self._latest(
                ServiceMetricName.INTEGRATION_LATENCY
            ),
            error_rate=self._latest(
                ServiceMetricName.ERROR_RATE
            ),
            client_error_rate=self._latest(
                ServiceMetricName.HTTP_CLIENT_ERROR_RATE
            ),
            server_error_rate=self._latest(
                ServiceMetricName.HTTP_SERVER_ERROR_RATE
            ),
            throttle_rate=self._latest(
                ServiceMetricName.THROTTLE_RATE
            ),
            availability=self._latest(
                ServiceMetricName.AVAILABILITY
            ),
            timeout_delta=self._counter_delta(
                ServiceMetricName.TIMEOUTS
            ),
            observed_at=observed_at,
        )

    # ------------------------------------------------------------------
    # Configuration analysis
    # ------------------------------------------------------------------

    def unauthenticated_routes(
        self,
    ) -> tuple[
        APIRoute,
        ...
    ]:
        """Return enabled routes without normalized authentication."""

        routes: list[
            APIRoute
        ] = []

        for route in (
            self._gateway.routes
        ):
            if not route.enabled:
                continue

            if (
                route.authentication_required
                is False
                or route.authentication_type
                == APIAuthenticationType.NONE
            ):
                routes.append(
                    route
                )

        return tuple(
            routes
        )

    def integrations(
        self,
    ) -> tuple[
        APIIntegration,
        ...
    ]:
        """Return all configured backend integrations."""

        return tuple(
            route.integration
            for route
            in self._gateway.routes
            if route.integration
            is not None
        )

    # ------------------------------------------------------------------
    # Assessment
    # ------------------------------------------------------------------

    def assess(
        self,
        *,
        now: datetime | None = None,
    ) -> APIGatewayAssessment:
        """Evaluate API gateway operational state."""

        evaluated_at = (
            _as_utc(
                "now",
                now,
            )
            if now is not None
            else utc_now()
        )

        telemetry = (
            self.telemetry()
        )

        reasons: list[
            str
        ] = []

        state = (
            APIPerformanceState.HEALTHY
        )

        health = (
            HealthStatus.HEALTHY
        )

        def degrade(
            reason: str,
        ) -> None:
            nonlocal state
            nonlocal health

            if (
                health
                != HealthStatus.CRITICAL
            ):
                state = (
                    APIPerformanceState.DEGRADED
                )

                health = (
                    HealthStatus.DEGRADED
                )

            reasons.append(
                reason
            )

        def critical(
            reason: str,
        ) -> None:
            nonlocal state
            nonlocal health

            state = (
                APIPerformanceState.CRITICAL
            )

            health = (
                HealthStatus.CRITICAL
            )

            reasons.append(
                reason
            )

        # Gateway latency.
        if telemetry.latency_ms is not None:
            if (
                telemetry.latency_ms
                >= self._policy.latency_critical_ms
            ):
                critical(
                    "API latency exceeds critical "
                    "policy threshold"
                )

            elif (
                telemetry.latency_ms
                >= self._policy.latency_warning_ms
            ):
                degrade(
                    "API latency exceeds warning "
                    "policy threshold"
                )

        # Backend latency.
        backend_latency = (
            telemetry.backend_latency_ms
            if (
                telemetry.backend_latency_ms
                is not None
            )
            else telemetry.integration_latency_ms
        )

        if backend_latency is not None:
            if (
                backend_latency
                >= self._policy.backend_latency_critical_ms
            ):
                critical(
                    "API backend latency exceeds "
                    "critical policy threshold"
                )

            elif (
                backend_latency
                >= self._policy.backend_latency_warning_ms
            ):
                degrade(
                    "API backend latency exceeds "
                    "warning policy threshold"
                )

        # HTTP 5xx.
        if (
            telemetry.server_error_rate
            is not None
        ):
            if (
                telemetry.server_error_rate
                >= self._policy.server_error_critical_percent
            ):
                critical(
                    "HTTP server-error rate exceeds "
                    "critical policy threshold"
                )

            elif (
                telemetry.server_error_rate
                >= self._policy.server_error_warning_percent
            ):
                degrade(
                    "HTTP server-error rate exceeds "
                    "warning policy threshold"
                )

        # HTTP 4xx. Often client-side, so warning thresholds are higher.
        if (
            telemetry.client_error_rate
            is not None
        ):
            if (
                telemetry.client_error_rate
                >= self._policy.client_error_critical_percent
            ):
                critical(
                    "HTTP client-error rate exceeds "
                    "critical policy threshold"
                )

            elif (
                telemetry.client_error_rate
                >= self._policy.client_error_warning_percent
            ):
                degrade(
                    "HTTP client-error rate exceeds "
                    "warning policy threshold"
                )

        # Throttling.
        if telemetry.throttle_rate is not None:
            if (
                telemetry.throttle_rate
                >= self._policy.throttle_critical_percent
            ):
                critical(
                    "API throttling exceeds critical "
                    "policy threshold"
                )

            elif (
                telemetry.throttle_rate
                >= self._policy.throttle_warning_percent
            ):
                degrade(
                    "API throttling exceeds warning "
                    "policy threshold"
                )

        # Timeouts.
        if telemetry.timeout_delta is not None:
            if (
                telemetry.timeout_delta
                >= self._policy.timeout_critical_delta
            ):
                critical(
                    "API timeout growth exceeds "
                    "critical policy threshold"
                )

            elif (
                telemetry.timeout_delta
                >= self._policy.timeout_warning_delta
            ):
                degrade(
                    "API timeout growth exceeds "
                    "warning policy threshold"
                )

        # Availability.
        if telemetry.availability is not None:
            if (
                telemetry.availability
                <= self._policy.availability_critical_percent
            ):
                critical(
                    "API availability is below "
                    "critical policy threshold"
                )

            elif (
                telemetry.availability
                <= self._policy.availability_warning_percent
            ):
                degrade(
                    "API availability is below "
                    "warning policy threshold"
                )

        unauthenticated = (
            self.unauthenticated_routes()
        )

        gateway_is_public = (
            self._gateway.public is True
        )

        if (
            self._policy.public_api_requires_authentication
            and gateway_is_public
            and unauthenticated
        ):
            degrade(
                "public API contains routes without "
                "normalized authentication"
            )

        elif (
            self._policy.require_authentication
            and unauthenticated
        ):
            degrade(
                "API contains routes without "
                "normalized authentication"
            )

        if (
            self._policy.require_access_logging
            and self._gateway.access_logging_enabled
            is not True
        ):
            degrade(
                "API access logging is required "
                "by policy"
            )

        if (
            self._policy.require_tracing
            and self._gateway.tracing_enabled
            is not True
        ):
            degrade(
                "API tracing is required by policy"
            )

        if (
            telemetry.observed_at is None
            and not reasons
        ):
            state = (
                APIPerformanceState.UNKNOWN
            )

            health = (
                HealthStatus.UNKNOWN
            )

            reasons.append(
                "no API gateway telemetry "
                "is available"
            )

        elif not reasons:
            reasons.append(
                "API gateway is within "
                "configured operational policy"
            )

        return APIGatewayAssessment(
            resource=(
                self._gateway.service.resource.ref
            ),
            state=state,
            health=health,
            telemetry=telemetry,
            exposed_route_count=(
                len(
                    self._gateway.routes
                )
                if gateway_is_public
                else 0
            ),
            unauthenticated_route_count=(
                len(
                    unauthenticated
                )
            ),
            reasons=tuple(
                reasons
            ),
            evaluated_at=(
                evaluated_at
            ),
        )

    # ------------------------------------------------------------------
    # Topology
    # ------------------------------------------------------------------

    def relationships(
        self,
    ) -> tuple[
        CloudRelationship,
        ...
    ]:
        """Build gateway-to-integration and authorizer relationships."""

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

        gateway_ref = (
            self._gateway.service.resource.ref
        )

        def add(
            source: ResourceRef,
            target: ResourceRef,
            relationship: RelationshipType,
            evidence: str,
            *,
            attributes: Mapping[str, Any] | None = None,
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
                    relationship=(
                        relationship
                    ),
                    confidence=1.0,
                    evidence=(
                        evidence,
                    ),
                    attributes=(
                        attributes
                        or {}
                    ),
                )
            )

        for route in (
            self._gateway.routes
        ):
            integration = (
                route.integration
            )

            if (
                integration is None
                or integration.target
                is None
            ):
                continue

            add(
                gateway_ref,
                integration.target,
                RelationshipType.ROUTES_TO,
                (
                    "API gateway route targets "
                    "normalized backend resource"
                ),
                attributes={
                    "api.route.id": (
                        route.route_id
                    ),
                    "api.route.path": (
                        route.path
                    ),
                    "api.route.methods": [
                        method.value
                        for method
                        in route.methods
                    ],
                    "api.integration.type": (
                        integration.integration_type.value
                    ),
                },
            )

        for authorizer in (
            self._gateway.authorizers
        ):
            if authorizer.resource is None:
                continue

            add(
                gateway_ref,
                authorizer.resource,
                RelationshipType.DEPENDS_ON,
                (
                    "API gateway references "
                    "normalized authorizer resource"
                ),
                attributes={
                    "api.authorizer.id": (
                        authorizer.authorizer_id
                    ),
                    "api.authentication.type": (
                        authorizer.authentication_type.value
                    ),
                },
            )

        return tuple(
            relationships
        )

    # ------------------------------------------------------------------
    # Dashboard
    # ------------------------------------------------------------------

    def dashboard_data(
        self,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        """Return API gateway intelligence for OSHA's console."""

        assessment = (
            self.assess(
                now=now
            )
        )

        telemetry = (
            assessment.telemetry
        )

        return {
            "resource_id": (
                assessment.resource.resource_id
            ),
            "protocol": (
                self._gateway.protocol.value
            ),
            "exposure": (
                self._gateway.exposure.value
            ),
            "public": (
                self._gateway.public
            ),
            "state": (
                assessment.state.value
            ),
            "health": (
                assessment.health.value
            ),
            "reasons": list(
                assessment.reasons
            ),
            "route_count": (
                len(
                    self._gateway.routes
                )
            ),
            "unauthenticated_route_count": (
                assessment.unauthenticated_route_count
            ),
            "stage_count": (
                len(
                    self._gateway.stages
                )
            ),
            "deployment_count": (
                len(
                    self._gateway.deployments
                )
            ),
            "authorizer_count": (
                len(
                    self._gateway.authorizers
                )
            ),
            "domains": [
                {
                    "domain_name": (
                        domain.domain_name
                    ),
                    "public": (
                        domain.public
                    ),
                    "mutual_tls_enabled": (
                        domain.mutual_tls_enabled
                    ),
                    "tls_policy": (
                        domain.tls_policy
                    ),
                    "base_path": (
                        domain.base_path
                    ),
                }
                for domain
                in self._gateway.domains
            ],
            "telemetry": {
                "requests": (
                    telemetry.requests
                ),
                "request_rate": (
                    telemetry.request_rate
                ),
                "latency_ms": (
                    telemetry.latency_ms
                ),
                "backend_latency_ms": (
                    telemetry.backend_latency_ms
                ),
                "integration_latency_ms": (
                    telemetry.integration_latency_ms
                ),
                "error_rate": (
                    telemetry.error_rate
                ),
                "client_error_rate": (
                    telemetry.client_error_rate
                ),
                "server_error_rate": (
                    telemetry.server_error_rate
                ),
                "throttle_rate": (
                    telemetry.throttle_rate
                ),
                "availability": (
                    telemetry.availability
                ),
                "timeout_delta": (
                    telemetry.timeout_delta
                ),
                "observed_at": (
                    telemetry.observed_at.isoformat()
                    if telemetry.observed_at
                    else None
                ),
            },
            "routes": [
                {
                    "route_id": (
                        route.route_id
                    ),
                    "path": (
                        route.path
                    ),
                    "methods": [
                        method.value
                        for method
                        in route.methods
                    ],
                    "enabled": (
                        route.enabled
                    ),
                    "authentication_required": (
                        route.authentication_required
                    ),
                    "authentication_type": (
                        route.authentication_type.value
                    ),
                    "api_key_required": (
                        route.api_key_required
                    ),
                    "authorizer_id": (
                        route.authorizer_id
                    ),
                    "integration": (
                        {
                            "integration_id": (
                                route.integration.integration_id
                            ),
                            "type": (
                                route.integration.integration_type.value
                            ),
                            "target_resource_id": (
                                route.integration.target.resource_id
                                if route.integration.target
                                else None
                            ),
                            "timeout_seconds": (
                                route.integration.timeout_seconds
                            ),
                        }
                        if route.integration
                        else None
                    ),
                }
                for route
                in self._gateway.routes
            ],
            "stages": [
                {
                    "stage_id": (
                        stage.stage_id
                    ),
                    "name": (
                        stage.name
                    ),
                    "deployment_id": (
                        stage.deployment_id
                    ),
                    "active": (
                        stage.active
                    ),
                    "auto_deploy": (
                        stage.auto_deploy
                    ),
                    "logging_enabled": (
                        stage.logging_enabled
                    ),
                    "tracing_enabled": (
                        stage.tracing_enabled
                    ),
                    "cache_enabled": (
                        stage.cache_enabled
                    ),
                }
                for stage
                in self._gateway.stages
            ],
        }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "APIAuthenticationType",
    "APIDeployment",
    "APIDomain",
    "APIExposure",
    "APIGateway",
    "APIGatewayAnalyzer",
    "APIGatewayAssessment",
    "APIGatewayPolicy",
    "APIGatewayTelemetry",
    "APIHTTPMethod",
    "APIIntegration",
    "APIIntegrationType",
    "APIPerformanceState",
    "APIProtocol",
    "APIRoute",
    "APIStage",
    "APIAuthorizer",
]
