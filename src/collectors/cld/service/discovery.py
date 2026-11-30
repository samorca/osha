"""
Managed cloud-service discovery for the OSHA cloud collector.

This module identifies provider-native managed services from already
collected cloud resource metadata and maps them into provider-neutral
ServiceClass categories.

Discovery is intentionally passive.

It may use:

- canonical resource kind
- provider/platform identity
- provider resource type
- normalized resource attributes
- provider metadata
- service names
- tags
- labels
- explicit provider-adapter hints

It must not:

- probe arbitrary network endpoints
- invoke discovered services
- retrieve secrets
- authenticate to applications
- consume queue messages
- call APIs merely to identify them
- execute serverless functions

Provider adapters remain responsible for collecting authorized native cloud
inventory. This module only classifies already-collected metadata.

Examples:

AWS Lambda               -> serverless
AWS API Gateway          -> api_gateway
AWS ECS service          -> container
AWS SQS                  -> queue
AWS SNS                  -> topic
AWS EventBridge          -> event_bus
AWS Kinesis              -> stream
AWS CloudFront           -> cdn

Azure Functions          -> serverless
Azure App Service        -> application
Azure Container Apps     -> container
Azure API Management     -> api_gateway
Azure Service Bus        -> messaging
Azure Event Grid         -> event_bus
Azure Event Hubs         -> stream
Azure Front Door         -> cdn

Google Cloud Functions   -> serverless
Google Cloud Run         -> application/container
Google API Gateway       -> api_gateway
Google Pub/Sub           -> messaging
Google Eventarc          -> event_bus
Google Cloud CDN         -> cdn

Credentials, tokens, connection strings, private keys, message contents,
request payloads, and customer data must never be stored here.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any

from ..core.models import (
    CloudResource,
    ResourceRef,
)
from .inventory import (
    ServiceClass,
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


def _validate_confidence(
    value: float,
) -> float:
    """Validate confidence score."""

    if not (
        0.0
        <= value
        <= 1.0
    ):
        raise ValueError(
            "confidence must be between "
            "0.0 and 1.0"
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


def _token(
    value: Any,
) -> str:
    """Normalize arbitrary metadata into a matchable token."""

    if value is None:
        return ""

    if isinstance(
        value,
        Mapping,
    ):
        value = " ".join(
            f"{key} {item}"
            for key, item
            in value.items()
        )

    elif isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        value = " ".join(
            str(item)
            for item
            in value
        )

    return re.sub(
        r"[^a-z0-9]+",
        " ",
        str(
            value
        ).lower(),
    ).strip()


# ---------------------------------------------------------------------------
# Discovery source
# ---------------------------------------------------------------------------

class ServiceDiscoverySource(StrEnum):
    """Evidence source used to classify a managed service."""

    RESOURCE_KIND = "resource_kind"

    RESOURCE_NAME = "resource_name"

    RESOURCE_PLATFORM = "resource_platform"

    PROVIDER_METADATA = "provider_metadata"

    RESOURCE_ATTRIBUTES = "resource_attributes"

    TAG = "tag"

    LABEL = "label"

    EXPLICIT_HINT = "explicit_hint"


# ---------------------------------------------------------------------------
# Service definition
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDefinition:
    """Known managed-service classification definition."""

    service_type: str

    service_class: ServiceClass

    aliases: tuple[
        str,
        ...
    ]

    provider_tokens: tuple[
        str,
        ...
    ] = ()

    confidence: float = 0.90

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "service_type",
            _require_text(
                "service_type",
                self.service_type,
            ),
        )

        _validate_confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "aliases",
            tuple(
                _token(
                    alias
                )
                for alias
                in self.aliases
            ),
        )

        object.__setattr__(
            self,
            "provider_tokens",
            tuple(
                _token(
                    token
                )
                for token
                in self.provider_tokens
            ),
        )


# ---------------------------------------------------------------------------
# Registry
# ---------------------------------------------------------------------------

SERVICE_DEFINITIONS: tuple[
    ServiceDefinition,
    ...
] = (
    # ------------------------------------------------------------------
    # AWS
    # ------------------------------------------------------------------

    ServiceDefinition(
        service_type="aws.lambda",
        service_class=(
            ServiceClass.SERVERLESS
        ),
        aliases=(
            "aws lambda",
            "lambda function",
            "lambda",
        ),
        provider_tokens=(
            "aws lambda function",
            "amazon lambda",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="aws.api_gateway",
        service_class=(
            ServiceClass.API_GATEWAY
        ),
        aliases=(
            "api gateway",
            "apigateway",
            "aws api gateway",
        ),
        provider_tokens=(
            "amazon api gateway",
            "aws apigateway",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="aws.ecs.service",
        service_class=(
            ServiceClass.CONTAINER
        ),
        aliases=(
            "ecs service",
            "amazon ecs",
            "elastic container service",
        ),
        confidence=0.96,
    ),

    ServiceDefinition(
        service_type="aws.app_runner",
        service_class=(
            ServiceClass.APPLICATION
        ),
        aliases=(
            "app runner",
            "apprunner",
            "aws app runner",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="aws.sqs",
        service_class=(
            ServiceClass.QUEUE
        ),
        aliases=(
            "sqs",
            "simple queue service",
            "amazon sqs",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="aws.sns",
        service_class=(
            ServiceClass.TOPIC
        ),
        aliases=(
            "sns",
            "simple notification service",
            "amazon sns",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="aws.eventbridge",
        service_class=(
            ServiceClass.EVENT_BUS
        ),
        aliases=(
            "eventbridge",
            "event bridge",
            "amazon eventbridge",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="aws.kinesis",
        service_class=(
            ServiceClass.STREAM
        ),
        aliases=(
            "kinesis",
            "kinesis stream",
            "amazon kinesis",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="aws.cloudfront",
        service_class=(
            ServiceClass.CDN
        ),
        aliases=(
            "cloudfront",
            "cloud front",
            "amazon cloudfront",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="aws.step_functions",
        service_class=(
            ServiceClass.WORKFLOW
        ),
        aliases=(
            "step functions",
            "stepfunctions",
            "aws step functions",
        ),
        confidence=0.99,
    ),

    # ------------------------------------------------------------------
    # Azure
    # ------------------------------------------------------------------

    ServiceDefinition(
        service_type="azure.functions",
        service_class=(
            ServiceClass.SERVERLESS
        ),
        aliases=(
            "azure functions",
            "function app",
            "microsoft web sites functions",
        ),
        provider_tokens=(
            "microsoft web sites",
            "azure function app",
        ),
        confidence=0.97,
    ),

    ServiceDefinition(
        service_type="azure.app_service",
        service_class=(
            ServiceClass.APPLICATION
        ),
        aliases=(
            "azure app service",
            "app service",
            "web app",
        ),
        confidence=0.95,
    ),

    ServiceDefinition(
        service_type="azure.container_apps",
        service_class=(
            ServiceClass.CONTAINER
        ),
        aliases=(
            "container apps",
            "container app",
            "azure container apps",
        ),
        provider_tokens=(
            "microsoft app containerapps",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="azure.api_management",
        service_class=(
            ServiceClass.API_GATEWAY
        ),
        aliases=(
            "api management",
            "azure api management",
            "apim",
        ),
        provider_tokens=(
            "microsoft apimanagement",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="azure.service_bus",
        service_class=(
            ServiceClass.MESSAGING
        ),
        aliases=(
            "service bus",
            "azure service bus",
        ),
        provider_tokens=(
            "microsoft servicebus",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="azure.event_grid",
        service_class=(
            ServiceClass.EVENT_BUS
        ),
        aliases=(
            "event grid",
            "azure event grid",
        ),
        provider_tokens=(
            "microsoft eventgrid",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="azure.event_hubs",
        service_class=(
            ServiceClass.STREAM
        ),
        aliases=(
            "event hubs",
            "event hub",
            "azure event hubs",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="azure.front_door",
        service_class=(
            ServiceClass.CDN
        ),
        aliases=(
            "front door",
            "azure front door",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="azure.logic_apps",
        service_class=(
            ServiceClass.WORKFLOW
        ),
        aliases=(
            "logic apps",
            "logic app",
            "azure logic apps",
        ),
        confidence=0.98,
    ),

    # ------------------------------------------------------------------
    # Google Cloud
    # ------------------------------------------------------------------

    ServiceDefinition(
        service_type="gcp.cloud_functions",
        service_class=(
            ServiceClass.SERVERLESS
        ),
        aliases=(
            "cloud functions",
            "google cloud functions",
            "cloud function",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.cloud_run",
        service_class=(
            ServiceClass.APPLICATION
        ),
        aliases=(
            "cloud run",
            "google cloud run",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="gcp.api_gateway",
        service_class=(
            ServiceClass.API_GATEWAY
        ),
        aliases=(
            "google api gateway",
            "gcp api gateway",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.apigee",
        service_class=(
            ServiceClass.API_GATEWAY
        ),
        aliases=(
            "apigee",
            "google apigee",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.pubsub",
        service_class=(
            ServiceClass.MESSAGING
        ),
        aliases=(
            "pub sub",
            "pubsub",
            "google pub sub",
            "cloud pub sub",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.eventarc",
        service_class=(
            ServiceClass.EVENT_BUS
        ),
        aliases=(
            "eventarc",
            "google eventarc",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.cloud_tasks",
        service_class=(
            ServiceClass.QUEUE
        ),
        aliases=(
            "cloud tasks",
            "google cloud tasks",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.cloud_cdn",
        service_class=(
            ServiceClass.CDN
        ),
        aliases=(
            "cloud cdn",
            "google cloud cdn",
        ),
        confidence=0.99,
    ),

    ServiceDefinition(
        service_type="gcp.workflows",
        service_class=(
            ServiceClass.WORKFLOW
        ),
        aliases=(
            "google workflows",
            "cloud workflows",
            "gcp workflows",
        ),
        confidence=0.98,
    ),

    # ------------------------------------------------------------------
    # IBM Cloud
    # ------------------------------------------------------------------

    ServiceDefinition(
        service_type="ibm.code_engine",
        service_class=(
            ServiceClass.APPLICATION
        ),
        aliases=(
            "code engine",
            "ibm code engine",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="ibm.cloud_functions",
        service_class=(
            ServiceClass.SERVERLESS
        ),
        aliases=(
            "ibm cloud functions",
            "cloud functions",
            "openwhisk",
        ),
        confidence=0.94,
    ),

    ServiceDefinition(
        service_type="ibm.event_streams",
        service_class=(
            ServiceClass.STREAM
        ),
        aliases=(
            "event streams",
            "ibm event streams",
        ),
        confidence=0.98,
    ),

    ServiceDefinition(
        service_type="ibm.api_connect",
        service_class=(
            ServiceClass.API_GATEWAY
        ),
        aliases=(
            "api connect",
            "ibm api connect",
        ),
        confidence=0.99,
    ),

    # ------------------------------------------------------------------
    # Generic technologies
    # ------------------------------------------------------------------

    ServiceDefinition(
        service_type="generic.kafka",
        service_class=(
            ServiceClass.STREAM
        ),
        aliases=(
            "apache kafka",
            "kafka cluster",
            "managed kafka",
        ),
        confidence=0.90,
    ),

    ServiceDefinition(
        service_type="generic.rabbitmq",
        service_class=(
            ServiceClass.MESSAGING
        ),
        aliases=(
            "rabbitmq",
            "rabbit mq",
            "managed rabbitmq",
        ),
        confidence=0.92,
    ),

    ServiceDefinition(
        service_type="generic.cdn",
        service_class=(
            ServiceClass.CDN
        ),
        aliases=(
            "content delivery network",
            "cdn distribution",
        ),
        confidence=0.80,
    ),
)


# ---------------------------------------------------------------------------
# Evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDiscoveryEvidence:
    """One piece of service-discovery evidence."""

    source: ServiceDiscoverySource

    description: str

    confidence: float

    value: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "description",
            _require_text(
                "description",
                self.description,
            ),
        )

        _validate_confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Explicit hint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDiscoveryHint:
    """Explicit normalized service classification hint."""

    service_class: ServiceClass

    service_type: str

    confidence: float = 1.0

    version: str | None = None

    public: bool | None = None

    encrypted: bool | None = None

    attributes: Mapping[str, Any] = field(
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

        _validate_confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDiscoveryResult:
    """Normalized managed-service discovery result."""

    resource: ResourceRef

    service_class: ServiceClass

    service_type: str

    confidence: float

    version: str | None = None

    public: bool | None = None

    encrypted: bool | None = None

    evidence: tuple[
        ServiceDiscoveryEvidence,
        ...
    ] = ()

    discovered_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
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

        _validate_confidence(
            self.confidence
        )

        object.__setattr__(
            self,
            "evidence",
            tuple(
                self.evidence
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
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDiscoveryConfig:
    """Managed-service discovery configuration."""

    minimum_confidence: float = 0.60

    allow_name_detection: bool = True

    allow_tag_detection: bool = True

    allow_label_detection: bool = True

    allow_unknown: bool = False

    def __post_init__(self) -> None:
        _validate_confidence(
            self.minimum_confidence
        )


# ---------------------------------------------------------------------------
# Detector
# ---------------------------------------------------------------------------

class ServiceDetector:
    """Passive managed cloud-service detector."""

    __slots__ = (
        "_config",
    )

    def __init__(
        self,
        *,
        config: ServiceDiscoveryConfig | None = None,
    ) -> None:
        self._config = (
            config
            or ServiceDiscoveryConfig()
        )

    @property
    def config(
        self,
    ) -> ServiceDiscoveryConfig:
        """Return discovery configuration."""

        return self._config

    # ------------------------------------------------------------------
    # Detect one resource
    # ------------------------------------------------------------------

    def detect(
        self,
        resource: CloudResource,
        *,
        hint: ServiceDiscoveryHint | None = None,
    ) -> ServiceDiscoveryResult | None:
        """Classify one already-normalized CloudResource."""

        candidates: dict[
            str,
            tuple[
                ServiceDefinition | None,
                list[
                    ServiceDiscoveryEvidence
                ],
            ],
        ] = {}

        # Explicit adapter hint is strongest.
        if hint is not None:
            candidates[
                hint.service_type
            ] = (
                None,
                [
                    ServiceDiscoveryEvidence(
                        source=(
                            ServiceDiscoverySource.EXPLICIT_HINT
                        ),
                        description=(
                            "service classification "
                            "supplied by normalized "
                            "provider hint"
                        ),
                        confidence=(
                            hint.confidence
                        ),
                        value=(
                            hint.service_type
                        ),
                    )
                ],
            )

        # Platform identity is strong evidence.
        self._detect_text(
            candidates,
            resource.platform,
            source=(
                ServiceDiscoverySource.RESOURCE_PLATFORM
            ),
            base_confidence=0.92,
        )

        # Provider metadata is strongest passive metadata source.
        self._detect_mapping(
            candidates,
            resource.provider_data,
            source=(
                ServiceDiscoverySource.PROVIDER_METADATA
            ),
            base_confidence=0.95,
        )

        # Normalized resource attributes.
        self._detect_mapping(
            candidates,
            resource.attributes,
            source=(
                ServiceDiscoverySource.RESOURCE_ATTRIBUTES
            ),
            base_confidence=0.90,
        )

        # Human-readable resource names are intentionally weaker.
        if (
            self._config.allow_name_detection
            and resource.name
        ):
            self._detect_text(
                candidates,
                resource.name,
                source=(
                    ServiceDiscoverySource.RESOURCE_NAME
                ),
                base_confidence=0.62,
            )

        if self._config.allow_tag_detection:
            self._detect_mapping(
                candidates,
                resource.tags,
                source=(
                    ServiceDiscoverySource.TAG
                ),
                base_confidence=0.65,
            )

        if self._config.allow_label_detection:
            self._detect_mapping(
                candidates,
                resource.labels,
                source=(
                    ServiceDiscoverySource.LABEL
                ),
                base_confidence=0.65,
            )

        if not candidates:
            if not self._config.allow_unknown:
                return None

            return ServiceDiscoveryResult(
                resource=resource.ref,
                service_class=(
                    ServiceClass.UNKNOWN
                ),
                service_type="unknown",
                confidence=0.50,
                evidence=(
                    ServiceDiscoveryEvidence(
                        source=(
                            ServiceDiscoverySource.RESOURCE_KIND
                        ),
                        description=(
                            "resource could not be "
                            "classified into a known "
                            "managed-service type"
                        ),
                        confidence=0.50,
                        value=(
                            resource.kind.value
                        ),
                    ),
                ),
            )

        (
            service_type,
            definition,
            evidence,
        ) = self._select_candidate(
            candidates
        )

        confidence = max(
            item.confidence
            for item
            in evidence
        )

        if (
            confidence
            < self._config.minimum_confidence
        ):
            return None

        if hint is not None and (
            service_type
            == hint.service_type
        ):
            service_class = (
                hint.service_class
            )

        elif definition is not None:
            service_class = (
                definition.service_class
            )

        else:
            service_class = (
                hint.service_class
                if hint is not None
                else ServiceClass.UNKNOWN
            )

        attributes: dict[
            str,
            Any,
        ] = {}

        if hint is not None:
            attributes.update(
                hint.attributes
            )

        return ServiceDiscoveryResult(
            resource=resource.ref,
            service_class=service_class,
            service_type=service_type,
            confidence=confidence,
            version=(
                hint.version
                if (
                    hint is not None
                    and hint.version
                )
                else self._metadata_value(
                    resource,
                    (
                        "service.version",
                        "service_version",
                        "version",
                        "runtime.version",
                    ),
                )
            ),
            public=(
                hint.public
                if hint is not None
                else self._metadata_bool(
                    resource,
                    (
                        "public",
                        "service.public",
                        "internet_accessible",
                        "publicly_accessible",
                    ),
                )
            ),
            encrypted=(
                hint.encrypted
                if hint is not None
                else self._metadata_bool(
                    resource,
                    (
                        "encrypted",
                        "encryption.enabled",
                        "service.encrypted",
                    ),
                )
            ),
            evidence=tuple(
                sorted(
                    evidence,
                    key=lambda item: (
                        -item.confidence,
                        item.source.value,
                    ),
                )
            ),
            attributes=attributes,
        )

    # ------------------------------------------------------------------
    # Many resources
    # ------------------------------------------------------------------

    def detect_many(
        self,
        resources: Iterable[
            CloudResource
        ],
        *,
        hints: Mapping[
            str,
            ServiceDiscoveryHint,
        ] | None = None,
    ) -> tuple[
        ServiceDiscoveryResult,
        ...
    ]:
        """Detect managed services across normalized cloud inventory."""

        hints = (
            hints
            or {}
        )

        results: list[
            ServiceDiscoveryResult
        ] = []

        for resource in resources:
            result = self.detect(
                resource,
                hint=hints.get(
                    resource.resource_id
                ),
            )

            if result is not None:
                results.append(
                    result
                )

        return tuple(
            sorted(
                results,
                key=lambda item: (
                    item.service_class.value,
                    item.service_type,
                    item.resource.resource_id,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Text classification
    # ------------------------------------------------------------------

    def _detect_text(
        self,
        candidates: dict[
            str,
            tuple[
                ServiceDefinition | None,
                list[
                    ServiceDiscoveryEvidence
                ],
            ],
        ],
        text: Any,
        *,
        source: ServiceDiscoverySource,
        base_confidence: float,
    ) -> None:
        """Classify normalized text against the service registry."""

        normalized = _token(
            text
        )

        if not normalized:
            return

        padded = (
            f" {normalized} "
        )

        for definition in (
            SERVICE_DEFINITIONS
        ):
            matched: str | None = None

            provider_match = False

            for provider_token in (
                definition.provider_tokens
            ):
                if not provider_token:
                    continue

                if (
                    normalized
                    == provider_token
                    or (
                        f" {provider_token} "
                        in padded
                    )
                ):
                    matched = (
                        provider_token
                    )

                    provider_match = True

                    break

            if matched is None:
                for alias in (
                    definition.aliases
                ):
                    if not alias:
                        continue

                    if (
                        normalized == alias
                        or (
                            f" {alias} "
                            in padded
                        )
                    ):
                        matched = alias

                        break

            if matched is None:
                continue

            confidence = min(
                1.0,
                max(
                    base_confidence,
                    definition.confidence
                    if provider_match
                    else base_confidence,
                ),
            )

            evidence = (
                ServiceDiscoveryEvidence(
                    source=source,
                    description=(
                        "managed-service token "
                        "matched normalized metadata"
                    ),
                    confidence=confidence,
                    value=matched,
                    attributes={
                        "service_type": (
                            definition.service_type
                        ),
                        "service_class": (
                            definition.service_class.value
                        ),
                    },
                )
            )

            self._add_candidate(
                candidates,
                definition,
                evidence,
            )

    # ------------------------------------------------------------------
    # Mapping classification
    # ------------------------------------------------------------------

    def _detect_mapping(
        self,
        candidates: dict[
            str,
            tuple[
                ServiceDefinition | None,
                list[
                    ServiceDiscoveryEvidence
                ],
            ],
        ],
        values: Mapping[str, Any],
        *,
        source: ServiceDiscoverySource,
        base_confidence: float,
    ) -> None:
        """Inspect metadata keys and values for service identity."""

        explicit_keys = {
            "service",
            "service name",
            "service type",
            "resource type",
            "resource provider",
            "product",
            "platform",
            "kind",
            "type",
        }

        for key, value in (
            values.items()
        ):
            key_token = _token(
                key
            )

            confidence = (
                min(
                    1.0,
                    base_confidence + 0.03,
                )
                if key_token
                in explicit_keys
                else base_confidence
            )

            self._detect_text(
                candidates,
                f"{key} {value}",
                source=source,
                base_confidence=confidence,
            )

    # ------------------------------------------------------------------
    # Candidate handling
    # ------------------------------------------------------------------

    @staticmethod
    def _add_candidate(
        candidates: dict[
            str,
            tuple[
                ServiceDefinition | None,
                list[
                    ServiceDiscoveryEvidence
                ],
            ],
        ],
        definition: ServiceDefinition,
        evidence: ServiceDiscoveryEvidence,
    ) -> None:
        """Add unique evidence for a service candidate."""

        current = candidates.get(
            definition.service_type
        )

        if current is None:
            candidates[
                definition.service_type
            ] = (
                definition,
                [
                    evidence
                ],
            )

            return

        existing_definition, items = (
            current
        )

        signature = (
            evidence.source,
            evidence.value,
            evidence.description,
        )

        if any(
            (
                item.source,
                item.value,
                item.description,
            )
            == signature
            for item
            in items
        ):
            return

        items.append(
            evidence
        )

        if existing_definition is None:
            existing_definition = (
                definition
            )

        candidates[
            definition.service_type
        ] = (
            existing_definition,
            items,
        )

    @staticmethod
    def _select_candidate(
        candidates: Mapping[
            str,
            tuple[
                ServiceDefinition | None,
                Sequence[
                    ServiceDiscoveryEvidence
                ],
            ],
        ],
    ) -> tuple[
        str,
        ServiceDefinition | None,
        tuple[
            ServiceDiscoveryEvidence,
            ...
        ],
    ]:
        """
        Select strongest service classification.

        Highest individual confidence wins, then evidence count.
        """

        def score(
            item: tuple[
                str,
                tuple[
                    ServiceDefinition | None,
                    Sequence[
                        ServiceDiscoveryEvidence
                    ],
                ],
            ]
        ) -> tuple[
            float,
            int,
            str,
        ]:
            service_type, (
                _,
                evidence,
            ) = item

            return (
                max(
                    point.confidence
                    for point
                    in evidence
                ),
                len(
                    evidence
                ),
                service_type,
            )

        service_type, (
            definition,
            evidence,
        ) = max(
            candidates.items(),
            key=score,
        )

        return (
            service_type,
            definition,
            tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Metadata extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _metadata_value(
        resource: CloudResource,
        keys: Sequence[str],
    ) -> str | None:
        """Extract first primitive metadata value matching known keys."""

        normalized_keys = {
            _token(
                key
            )
            for key
            in keys
        }

        for mapping in (
            resource.attributes,
            resource.provider_data,
            resource.labels,
            resource.tags,
        ):
            for key, value in (
                mapping.items()
            ):
                if (
                    _token(
                        key
                    )
                    not in normalized_keys
                ):
                    continue

                if value is None:
                    continue

                if isinstance(
                    value,
                    (
                        str,
                        int,
                        float,
                        bool,
                    ),
                ):
                    result = str(
                        value
                    ).strip()

                    if result:
                        return result

        return None

    @staticmethod
    def _metadata_bool(
        resource: CloudResource,
        keys: Sequence[str],
    ) -> bool | None:
        """Extract normalized boolean metadata."""

        normalized_keys = {
            _token(
                key
            )
            for key
            in keys
        }

        for mapping in (
            resource.attributes,
            resource.provider_data,
            resource.labels,
            resource.tags,
        ):
            for key, value in (
                mapping.items()
            ):
                if (
                    _token(
                        key
                    )
                    not in normalized_keys
                ):
                    continue

                if isinstance(
                    value,
                    bool,
                ):
                    return value

                if isinstance(
                    value,
                    str,
                ):
                    normalized = (
                        value.strip().lower()
                    )

                    if normalized in {
                        "true",
                        "yes",
                        "1",
                        "enabled",
                        "public",
                    }:
                        return True

                    if normalized in {
                        "false",
                        "no",
                        "0",
                        "disabled",
                        "private",
                    }:
                        return False

        return None


# ---------------------------------------------------------------------------
# Discovery inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ServiceDiscoveryInventory:
    """Immutable collection of discovered managed services."""

    services: tuple[
        ServiceDiscoveryResult,
        ...
    ]

    discovered_at: datetime = field(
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

        seen: set[str] = set()

        for service in (
            self.services
        ):
            resource_id = (
                service.resource.resource_id
            )

            if resource_id in seen:
                raise ValueError(
                    "duplicate discovered "
                    "service resource: "
                    f"{resource_id}"
                )

            seen.add(
                resource_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.services
        )

    def by_class(
        self,
        service_class: ServiceClass,
    ) -> tuple[
        ServiceDiscoveryResult,
        ...
    ]:
        """Return discovered services by normalized class."""

        return tuple(
            service
            for service
            in self.services
            if (
                service.service_class
                == service_class
            )
        )

    def by_type(
        self,
        service_type: str,
    ) -> tuple[
        ServiceDiscoveryResult,
        ...
    ]:
        """Return discovered services by normalized service type."""

        return tuple(
            service
            for service
            in self.services
            if (
                service.service_type
                == service_type
            )
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return discovery summary."""

        classes = Counter(
            service.service_class.value
            for service
            in self.services
        )

        types = Counter(
            service.service_type
            for service
            in self.services
        )

        providers = Counter(
            service.resource.provider.value
            for service
            in self.services
        )

        public = sum(
            1
            for service
            in self.services
            if service.public is True
        )

        encrypted = sum(
            1
            for service
            in self.services
            if service.encrypted is True
        )

        return {
            "service_count": (
                len(
                    self.services
                )
            ),
            "public_service_count": (
                public
            ),
            "encrypted_service_count": (
                encrypted
            ),
            "by_class": dict(
                sorted(
                    classes.items()
                )
            ),
            "by_type": dict(
                sorted(
                    types.items()
                )
            ),
            "by_provider": dict(
                sorted(
                    providers.items()
                )
            ),
            "discovered_at": (
                self.discovered_at.isoformat()
            ),
        }


# ---------------------------------------------------------------------------
# High-level discovery service
# ---------------------------------------------------------------------------

class ServiceDiscovery:
    """High-level passive managed-service discovery service."""

    __slots__ = (
        "_detector",
    )

    def __init__(
        self,
        *,
        detector: ServiceDetector | None = None,
        config: ServiceDiscoveryConfig | None = None,
    ) -> None:
        if (
            detector is not None
            and config is not None
        ):
            raise ValueError(
                "provide detector or config, "
                "not both"
            )

        self._detector = (
            detector
            or ServiceDetector(
                config=config
            )
        )

    @property
    def detector(
        self,
    ) -> ServiceDetector:
        """Return underlying service detector."""

        return self._detector

    def discover(
        self,
        resources: Iterable[
            CloudResource
        ],
        *,
        hints: Mapping[
            str,
            ServiceDiscoveryHint,
        ] | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> ServiceDiscoveryInventory:
        """Discover managed services from normalized cloud resources."""

        return ServiceDiscoveryInventory(
            services=(
                self._detector.detect_many(
                    resources,
                    hints=hints,
                )
            ),
            metadata=(
                metadata
                or {}
            ),
        )


# ---------------------------------------------------------------------------
# Dashboard representation
# ---------------------------------------------------------------------------

def service_discovery_dashboard_data(
    inventory: ServiceDiscoveryInventory,
) -> dict[str, Any]:
    """Return discovery data suitable for OSHA's API/console."""

    return {
        "summary": (
            inventory.summary()
        ),
        "services": [
            {
                "resource_id": (
                    service.resource.resource_id
                ),
                "provider": (
                    service.resource.provider.value
                ),
                "service_class": (
                    service.service_class.value
                ),
                "service_type": (
                    service.service_type
                ),
                "confidence": (
                    service.confidence
                ),
                "version": (
                    service.version
                ),
                "public": (
                    service.public
                ),
                "encrypted": (
                    service.encrypted
                ),
                "evidence": [
                    {
                        "source": (
                            item.source.value
                        ),
                        "description": (
                            item.description
                        ),
                        "confidence": (
                            item.confidence
                        ),
                        "value": (
                            item.value
                        ),
                    }
                    for item
                    in service.evidence
                ],
            }
            for service
            in inventory.services
        ],
    }


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "SERVICE_DEFINITIONS",
    "ServiceDefinition",
    "ServiceDetector",
    "ServiceDiscovery",
    "ServiceDiscoveryConfig",
    "ServiceDiscoveryEvidence",
    "ServiceDiscoveryHint",
    "ServiceDiscoveryInventory",
    "ServiceDiscoveryResult",
    "ServiceDiscoverySource",
    "service_discovery_dashboard_data",
]
