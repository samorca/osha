"""
AWS provider adapter for the OSHA cloud collector.

This module provides the AWS orchestration adapter. Service-specific
collection logic belongs in focused AWS modules.

Planned AWS modules include:

    discovery.py
        AWS account and region discovery.

    compute.py
        EC2, Auto Scaling, ECS/EKS compute inventory.

    network.py
        VPC, subnet, route table, security group, NAT, ELB/ALB/NLB,
        public IP, DNS, and related topology.

    storage.py
        EBS, EFS, S3 and snapshot inventory.

    database.py
        RDS, Aurora, DynamoDB, ElastiCache and related services.

    service.py
        Lambda, API Gateway, SQS, SNS, EventBridge and other managed
        services.

    identity.py
        IAM and IAM Identity Center metadata.

    metrics.py
        CloudWatch metric collection.

    logs.py
        CloudWatch Logs collection.

    traces.py
        AWS X-Ray trace collection.

    events.py
        CloudTrail, EventBridge and AWS Health event collection.

The adapter itself is responsible for:

- credential-source selection
- boto3/botocore session construction
- STS identity validation
- client creation
- region scoping
- service collector registration
- capability orchestration
- translation of AWS SDK exceptions into provider-neutral errors
- safe client/session shutdown

Provider-native records must be converted into normalization inputs before
leaving the providers layer.

Security boundary:

AWS access keys, secret access keys, session tokens, web identity token
contents and AssumeRole credentials must remain inside boto3/botocore
credential/session objects.

They must never appear in:

- ProviderCollection
- normalization inputs
- attributes
- logs
- error diagnostics
- persisted configuration
"""

from __future__ import annotations

import asyncio
import importlib
from collections.abc import (
    Awaitable,
    Callable,
    Iterable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any

from ...core.models import (
    CloudProvider,
)
from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.events import (
    EventNormalizationInput,
)
from ...normalization.logs import (
    LogNormalizationInput,
)
from ...normalization.metrics import (
    MetricNormalizationInput,
)
from ...normalization.relationships import (
    RelationshipNormalizationInput,
)
from ...normalization.resources import (
    ResourceNormalizationInput,
)
from ...normalization.traces import (
    SpanNormalizationInput,
)
from ..base import (
    CloudProviderAdapter,
    ProviderCapability,
    ProviderCollectionBuilder,
    ProviderCollectionPhase,
    ProviderCollectionRequest,
    ProviderDiscoveryResult,
    ProviderIssueSeverity,
    ProviderScope,
    utc_now,
)
from ..capabilities import (
    CapabilityAvailability,
    CapabilityCollectionMode,
    CapabilitySupportLevel,
    ProviderCapabilities,
    ProviderCapabilitiesBuilder,
    ProviderCapabilityDescriptor,
    full_capability,
    partial_capability,
)
from ..credentials import (
    CredentialChain,
    CredentialSource,
    CredentialSourceType,
)
from ..errors import (
    CloudProviderError,
    ProviderErrorContext,
    ProviderSDKError,
    classify_provider_error,
    provider_error_info,
    provider_exception,
)


# ---------------------------------------------------------------------------
# AWS constants
# ---------------------------------------------------------------------------

AWS_PLATFORM = "aws"

AWS_ADAPTER_VERSION = "1.0.0"

AWS_GLOBAL_REGION = "aws-global"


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
        dict(
            values
        )
    )


# ---------------------------------------------------------------------------
# AWS capability profile
# ---------------------------------------------------------------------------

AWS_CAPABILITIES: ProviderCapabilities = (
    ProviderCapabilitiesBuilder(
        provider=CloudProvider.AWS,
        platform=AWS_PLATFORM,
        adapter_version=(
            AWS_ADAPTER_VERSION
        ),
    )

    # Adapter-wide capabilities.
    .capability(
        ProviderCapability.DISCOVERY,
        collection_mode=(
            CapabilityCollectionMode.SNAPSHOT
        ),
    )
    .capability(
        ProviderCapability.INVENTORY,
        collection_mode=(
            CapabilityCollectionMode.SNAPSHOT
        ),
    )
    .capability(
        ProviderCapability.RELATIONSHIPS,
        collection_mode=(
            CapabilityCollectionMode.SNAPSHOT
        ),
    )
    .capability(
        ProviderCapability.METRICS,
        collection_mode=(
            CapabilityCollectionMode.WINDOWED
        ),
        availability=(
            CapabilityAvailability.SERVICE_DEPENDENT
        ),
        requires_window=True,
    )
    .capability(
        ProviderCapability.LOGS,
        collection_mode=(
            CapabilityCollectionMode.WINDOWED
        ),
        availability=(
            CapabilityAvailability.CONFIGURATION_DEPENDENT
        ),
        requires_window=True,
    )
    .capability(
        ProviderCapability.TRACES,
        collection_mode=(
            CapabilityCollectionMode.WINDOWED
        ),
        availability=(
            CapabilityAvailability.CONFIGURATION_DEPENDENT
        ),
        requires_window=True,
    )
    .capability(
        ProviderCapability.EVENTS,
        collection_mode=(
            CapabilityCollectionMode.WINDOWED
        ),
        availability=(
            CapabilityAvailability.PERMISSION_DEPENDENT
        ),
        requires_window=True,
    )
    .capability(
        ProviderCapability.IDENTITY,
        collection_mode=(
            CapabilityCollectionMode.SNAPSHOT
        ),
    )

    # EC2
    .service(
        "ec2",
        domains=(
            NormalizationDomain.COMPUTE,
            NormalizationDomain.NETWORK,
            NormalizationDomain.STORAGE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # Auto Scaling
    .service(
        "autoscaling",
        aliases=(
            "auto-scaling",
            "asg",
        ),
        domains=(
            NormalizationDomain.COMPUTE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # Elastic Load Balancing
    .service(
        "elbv2",
        aliases=(
            "elb",
            "elastic-load-balancing",
        ),
        domains=(
            NormalizationDomain.NETWORK,
            NormalizationDomain.SERVICE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # RDS / Aurora
    .service(
        "rds",
        domains=(
            NormalizationDomain.DATABASE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.LOGS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                availability=(
                    CapabilityAvailability.CONFIGURATION_DEPENDENT
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # DynamoDB
    .service(
        "dynamodb",
        domains=(
            NormalizationDomain.DATABASE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # S3
    .service(
        "s3",
        domains=(
            NormalizationDomain.STORAGE,
        ),
        global_service=True,
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            partial_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                availability=(
                    CapabilityAvailability.CONFIGURATION_DEPENDENT
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # Lambda
    .service(
        "lambda",
        aliases=(
            "aws-lambda",
        ),
        domains=(
            NormalizationDomain.SERVICE,
            NormalizationDomain.COMPUTE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.LOGS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                availability=(
                    CapabilityAvailability.CONFIGURATION_DEPENDENT
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.TRACES,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                availability=(
                    CapabilityAvailability.CONFIGURATION_DEPENDENT
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # API Gateway
    .service(
        "apigateway",
        aliases=(
            "api-gateway",
            "apigatewayv2",
        ),
        domains=(
            NormalizationDomain.SERVICE,
            NormalizationDomain.NETWORK,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.LOGS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                availability=(
                    CapabilityAvailability.CONFIGURATION_DEPENDENT
                ),
                requires_window=True,
            ),
            partial_capability(
                ProviderCapability.TRACES,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                availability=(
                    CapabilityAvailability.CONFIGURATION_DEPENDENT
                ),
                requires_window=True,
            ),
        ),
    )

    # SQS
    .service(
        "sqs",
        domains=(
            NormalizationDomain.SERVICE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # SNS
    .service(
        "sns",
        domains=(
            NormalizationDomain.SERVICE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # EventBridge
    .service(
        "events",
        aliases=(
            "eventbridge",
        ),
        domains=(
            NormalizationDomain.SERVICE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.EVENT_DRIVEN
                ),
            ),
        ),
    )

    # IAM
    .service(
        "iam",
        domains=(
            NormalizationDomain.IDENTITY,
            NormalizationDomain.SECURITY,
        ),
        global_service=True,
        capabilities=(
            full_capability(
                ProviderCapability.INVENTORY,
            ),
            full_capability(
                ProviderCapability.RELATIONSHIPS,
            ),
            full_capability(
                ProviderCapability.IDENTITY,
            ),
            partial_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # CloudWatch
    .service(
        "cloudwatch",
        aliases=(
            "cw",
        ),
        domains=(
            NormalizationDomain.TELEMETRY,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.METRICS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # CloudWatch Logs
    .service(
        "logs",
        aliases=(
            "cloudwatch-logs",
        ),
        domains=(
            NormalizationDomain.TELEMETRY,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.LOGS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # X-Ray
    .service(
        "xray",
        aliases=(
            "x-ray",
        ),
        domains=(
            NormalizationDomain.TELEMETRY,
            NormalizationDomain.SERVICE,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.TRACES,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )

    # CloudTrail
    .service(
        "cloudtrail",
        aliases=(
            "cloud-trail",
        ),
        domains=(
            NormalizationDomain.SECURITY,
            NormalizationDomain.IDENTITY,
            NormalizationDomain.TELEMETRY,
        ),
        capabilities=(
            full_capability(
                ProviderCapability.EVENTS,
                collection_mode=(
                    CapabilityCollectionMode.WINDOWED
                ),
                requires_window=True,
            ),
        ),
    )
    .build()
)


# ---------------------------------------------------------------------------
# AWS configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSProviderConfig:
    """Safe AWS adapter configuration."""

    regions: tuple[
        str,
        ...
    ] = ()

    services: tuple[
        str,
        ...
    ] = ()

    excluded_services: tuple[
        str,
        ...
    ] = ()

    include_disabled_regions: bool = False

    validate_identity_on_open: bool = True

    max_concurrency: int = 8

    connect_timeout_seconds: float = 10.0

    read_timeout_seconds: float = 60.0

    max_attempts: int = 5

    user_agent_extra: str = (
        "osha-cloud-collector"
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "regions",
            "services",
            "excluded_services",
        ):
            values = tuple(
                dict.fromkeys(
                    _require_text(
                        name,
                        value,
                    )
                    for value
                    in getattr(
                        self,
                        name,
                    )
                )
            )

            object.__setattr__(
                self,
                name,
                values,
            )

        for name in (
            "max_concurrency",
            "max_attempts",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be greater "
                    "than zero"
                )

        for name in (
            "connect_timeout_seconds",
            "read_timeout_seconds",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be greater "
                    "than zero"
                )

        object.__setattr__(
            self,
            "user_agent_extra",
            _require_text(
                "user_agent_extra",
                self.user_agent_extra,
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
# AWS identity
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSCallerIdentity:
    """Safe result of STS GetCallerIdentity."""

    account_id: str

    arn: str

    user_id: str

    partition: str = "aws"

    def __post_init__(self) -> None:
        for name in (
            "account_id",
            "arn",
            "user_id",
            "partition",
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


# ---------------------------------------------------------------------------
# Collector plugin protocol
# ---------------------------------------------------------------------------

AWSCollectorFunction = Callable[
    [
        "AWSProviderAdapter",
        ProviderCollectionRequest,
    ],
    Awaitable[
        Sequence[Any]
    ],
]


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSCollectorRegistration:
    """One service/phase AWS collector plugin."""

    service: str

    phase: ProviderCollectionPhase

    collector: AWSCollectorFunction

    domains: frozenset[
        NormalizationDomain
    ] = field(
        default_factory=frozenset
    )

    enabled: bool = True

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

        if not callable(
            self.collector
        ):
            raise TypeError(
                "collector must be callable"
            )


# ---------------------------------------------------------------------------
# AWS adapter
# ---------------------------------------------------------------------------

class AWSProviderAdapter(
    CloudProviderAdapter
):
    """
    AWS cloud-provider adapter orchestration shell.

    Service-specific collection functions register with this adapter and
    return normalization inputs.

    boto3/botocore imports are deliberately lazy so importing the generic
    OSHA package does not require AWS dependencies unless AWS is used.
    """

    __slots__ = (
        "_config",
        "_credentials",
        "_session",
        "_clients",
        "_caller_identity",
        "_collectors",
        "_client_lock",
    )

    def __init__(
        self,
        *,
        config: AWSProviderConfig | None = None,
        credentials: CredentialChain | CredentialSource | None = None,
        session: Any = None,
    ) -> None:
        super().__init__()

        self._config = (
            config
            or AWSProviderConfig()
        )

        self._credentials = credentials

        # Allows dependency injection in tests.
        self._session = session

        self._clients: dict[
            tuple[
                str,
                str | None,
            ],
            Any,
        ] = {}

        self._caller_identity: (
            AWSCallerIdentity
            | None
        ) = None

        self._collectors: list[
            AWSCollectorRegistration
        ] = []

        self._client_lock = (
            asyncio.Lock()
        )

    # ------------------------------------------------------------------
    # Identity
    # ------------------------------------------------------------------

    @property
    def provider(
        self,
    ) -> CloudProvider:
        """Return AWS provider."""

        return CloudProvider.AWS

    @property
    def platform(
        self,
    ) -> str:
        """Return AWS adapter platform."""

        return AWS_PLATFORM

    @property
    def capabilities(
        self,
    ) -> frozenset[
        ProviderCapability
    ]:
        """Return supported AWS capabilities."""

        return (
            AWS_CAPABILITIES.supported_capabilities
        )

    @property
    def capability_profile(
        self,
    ) -> ProviderCapabilities:
        """Return detailed AWS capability profile."""

        return AWS_CAPABILITIES

    @property
    def config(
        self,
    ) -> AWSProviderConfig:
        """Return AWS configuration."""

        return self._config

    @property
    def caller_identity(
        self,
    ) -> AWSCallerIdentity | None:
        """Return validated caller identity."""

        return self._caller_identity

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    async def open(
        self,
    ) -> None:
        """Construct AWS session and optionally validate STS identity."""

        if self._session is None:
            self._session = (
                self._build_session()
            )

        if (
            self._config.validate_identity_on_open
        ):
            self._caller_identity = (
                await self._get_caller_identity()
            )

        await super().open()

    async def close(
        self,
    ) -> None:
        """
        Release cached clients.

        boto3 clients do not universally require explicit shutdown, but
        injected/alternative clients may expose close().
        """

        clients = tuple(
            self._clients.values()
        )

        self._clients.clear()

        for client in clients:
            close = getattr(
                client,
                "close",
                None,
            )

            if not callable(
                close
            ):
                continue

            result = close()

            if asyncio.iscoroutine(
                result
            ):
                await result

        await super().close()

    # ------------------------------------------------------------------
    # boto3 / botocore loading
    # ------------------------------------------------------------------

    @staticmethod
    def _load_boto3() -> Any:
        """Load boto3 lazily."""

        try:
            return importlib.import_module(
                "boto3"
            )

        except ImportError as exc:
            raise RuntimeError(
                "AWS provider requires the "
                "'boto3' package."
            ) from exc

    @staticmethod
    def _load_botocore_config() -> Any:
        """Load botocore.config.Config lazily."""

        try:
            module = importlib.import_module(
                "botocore.config"
            )

            return module.Config

        except ImportError as exc:
            raise RuntimeError(
                "AWS provider requires the "
                "'botocore' package."
            ) from exc

    # ------------------------------------------------------------------
    # Session construction
    # ------------------------------------------------------------------

    def _build_session(
        self,
    ) -> Any:
        """Create boto3 Session without exposing secret-bearing values."""

        boto3 = self._load_boto3()

        source = (
            self._preferred_credential_source()
        )

        kwargs: dict[
            str,
            Any,
        ] = {}

        if (
            source is not None
            and source.source_type
            == CredentialSourceType.PROFILE
        ):
            profile_name = (
                source.attributes.get(
                    "profile_name"
                )
            )

            if profile_name:
                kwargs[
                    "profile_name"
                ] = profile_name

        if self._config.regions:
            kwargs[
                "region_name"
            ] = (
                self._config.regions[0]
            )

        # Default-chain, workload identity, environment credentials and
        # metadata identity are intentionally left to boto3/botocore's
        # credential chain.
        return boto3.Session(
            **kwargs
        )

    def _preferred_credential_source(
        self,
    ) -> CredentialSource | None:
        """Resolve safe configured credential source."""

        if self._credentials is None:
            return None

        if isinstance(
            self._credentials,
            CredentialSource,
        ):
            return self._credentials

        return (
            self._credentials.preferred()
        )

    # ------------------------------------------------------------------
    # Client factory
    # ------------------------------------------------------------------

    async def client(
        self,
        service: str,
        *,
        region: str | None = None,
    ) -> Any:
        """Return cached boto3 client."""

        self._require_ready_or_opening()

        service = _require_text(
            "service",
            service,
        ).lower()

        region = (
            _optional_text(
                region
            )
        )

        key = (
            service,
            region,
        )

        existing = (
            self._clients.get(
                key
            )
        )

        if existing is not None:
            return existing

        async with self._client_lock:
            existing = (
                self._clients.get(
                    key
                )
            )

            if existing is not None:
                return existing

            config_type = (
                self._load_botocore_config()
            )

            sdk_config = config_type(
                connect_timeout=(
                    self._config.connect_timeout_seconds
                ),
                read_timeout=(
                    self._config.read_timeout_seconds
                ),
                retries={
                    "max_attempts": (
                        self._config.max_attempts
                    ),
                    "mode": "standard",
                },
                user_agent_extra=(
                    self._config.user_agent_extra
                ),
            )

            client = self._session.client(
                service,
                region_name=region,
                config=sdk_config,
            )

            self._clients[
                key
            ] = client

            return client

    def _require_ready_or_opening(
        self,
    ) -> None:
        """Allow client creation during open() before READY is set."""

        if self._session is None:
            raise RuntimeError(
                "AWS provider session has not "
                "been initialised"
            )

    # ------------------------------------------------------------------
    # AWS API invocation
    # ------------------------------------------------------------------

    async def invoke(
        self,
        service: str,
        operation: str,
        *,
        region: str | None = None,
        phase: ProviderCollectionPhase = (
            ProviderCollectionPhase.RESOURCES
        ),
        account_id: str | None = None,
        **kwargs: Any,
    ) -> Any:
        """
        Invoke boto3 operation without blocking the event loop.

        boto3 is synchronous. Provider runtime therefore runs the SDK call
        in a worker thread.
        """

        client = await self.client(
            service,
            region=region,
        )

        method = getattr(
            client,
            operation,
            None,
        )

        if not callable(
            method
        ):
            raise AttributeError(
                f"AWS {service} client has no "
                f"operation {operation}"
            )

        try:
            return await asyncio.to_thread(
                method,
                **kwargs,
            )

        except Exception as exc:
            raise self._translate_exception(
                exc,
                service=service,
                operation=operation,
                region=region,
                phase=phase,
                account_id=account_id,
            ) from exc

    # ------------------------------------------------------------------
    # Exception translation
    # ------------------------------------------------------------------

    def _translate_exception(
        self,
        exc: BaseException,
        *,
        service: str,
        operation: str,
        region: str | None,
        phase: ProviderCollectionPhase,
        account_id: str | None,
    ) -> CloudProviderError:
        """Translate botocore-style exception into provider-neutral error."""

        response = getattr(
            exc,
            "response",
            None,
        )

        provider_code: str | None = None

        request_id: str | None = None

        http_status: int | None = None

        retry_after: float | None = None

        if isinstance(
            response,
            Mapping,
        ):
            error = response.get(
                "Error"
            )

            if isinstance(
                error,
                Mapping,
            ):
                raw_code = error.get(
                    "Code"
                )

                if raw_code is not None:
                    provider_code = str(
                        raw_code
                    )

            metadata = response.get(
                "ResponseMetadata"
            )

            if isinstance(
                metadata,
                Mapping,
            ):
                raw_request_id = (
                    metadata.get(
                        "RequestId"
                    )
                )

                if raw_request_id is not None:
                    request_id = str(
                        raw_request_id
                    )

                raw_status = (
                    metadata.get(
                        "HTTPStatusCode"
                    )
                )

                if isinstance(
                    raw_status,
                    int,
                ):
                    http_status = (
                        raw_status
                    )

                headers = metadata.get(
                    "HTTPHeaders"
                )

                if isinstance(
                    headers,
                    Mapping,
                ):
                    raw_retry = (
                        headers.get(
                            "retry-after"
                        )
                    )

                    if raw_retry is not None:
                        try:
                            retry_after = float(
                                raw_retry
                            )

                        except (
                            TypeError,
                            ValueError,
                        ):
                            pass

        classification = (
            classify_provider_error(
                http_status=http_status,
                provider_code=(
                    provider_code
                ),
            )
        )

        context = (
            ProviderErrorContext(
                phase=phase,
                provider=(
                    self.provider.value
                ),
                platform=(
                    self.platform
                ),
                account_id=(
                    account_id
                    or (
                        self._caller_identity.account_id
                        if self._caller_identity
                        else None
                    )
                ),
                region=region,
                service=service,
                operation=operation,
                request_id=request_id,
            )
        )

        info = provider_error_info(
            context=context,
            message=(
                "AWS provider request failed."
            ),
            provider_code=provider_code,
            http_status=http_status,
            retry_after_seconds=(
                retry_after
            ),
            classification=classification,
        )

        return provider_exception(
            info,
            cause=exc,
        )

    # ------------------------------------------------------------------
    # STS caller identity
    # ------------------------------------------------------------------

    async def _get_caller_identity(
        self,
    ) -> AWSCallerIdentity:
        """Validate AWS credentials with STS GetCallerIdentity."""

        response = await self.invoke(
            "sts",
            "get_caller_identity",
            region=(
                self._config.regions[0]
                if self._config.regions
                else None
            ),
            phase=(
                ProviderCollectionPhase.DISCOVERY
            ),
        )

        account_id = str(
            response.get(
                "Account",
                "",
            )
        ).strip()

        arn = str(
            response.get(
                "Arn",
                "",
            )
        ).strip()

        user_id = str(
            response.get(
                "UserId",
                "",
            )
        ).strip()

        if (
            not account_id
            or not arn
            or not user_id
        ):
            raise RuntimeError(
                "AWS STS GetCallerIdentity "
                "returned incomplete identity."
            )

        partition = (
            arn.split(
                ":",
                2,
            )[1]
            if arn.startswith(
                "arn:"
            )
            else "aws"
        )

        return AWSCallerIdentity(
            account_id=account_id,
            arn=arn,
            user_id=user_id,
            partition=partition,
        )

    # ------------------------------------------------------------------
    # Discovery
    # ------------------------------------------------------------------

    async def discover(
        self,
    ) -> ProviderDiscoveryResult:
        """
        Discover AWS collection scopes.

        The first implementation discovers the caller's AWS account and
        enabled regions. AWS Organizations account discovery can be added
        later without changing the provider contract.
        """

        self._require_ready()

        identity = (
            self._caller_identity
            or await self._get_caller_identity()
        )

        regions = await self._discover_regions(
            identity.account_id
        )

        scopes = tuple(
            ProviderScope(
                provider=(
                    CloudProvider.AWS
                ),
                platform=(
                    self.platform
                ),
                account_id=(
                    identity.account_id
                ),
                region=region,
                partition=(
                    identity.partition
                ),
                attributes={
                    "caller_arn": (
                        identity.arn
                    ),
                },
            )
            for region
            in regions
        )

        return ProviderDiscoveryResult(
            scopes=scopes,
            metadata={
                "account_id": (
                    identity.account_id
                ),
                "partition": (
                    identity.partition
                ),
                "region_count": (
                    len(
                        regions
                    )
                ),
            },
        )

    async def _discover_regions(
        self,
        account_id: str,
    ) -> tuple[str, ...]:
        """Return configured or AWS enabled regions."""

        if self._config.regions:
            return tuple(
                self._config.regions
            )

        response = await self.invoke(
            "ec2",
            "describe_regions",
            region=None,
            phase=(
                ProviderCollectionPhase.DISCOVERY
            ),
            account_id=account_id,
            AllRegions=(
                self._config.include_disabled_regions
            ),
        )

        regions: list[str] = []

        for item in response.get(
            "Regions",
            (),
        ):
            name = item.get(
                "RegionName"
            )

            if not name:
                continue

            status = item.get(
                "OptInStatus"
            )

            if (
                not self._config.include_disabled_regions
                and status
                not in {
                    None,
                    "opt-in-not-required",
                    "opted-in",
                }
            ):
                continue

            regions.append(
                str(
                    name
                )
            )

        return tuple(
            sorted(
                dict.fromkeys(
                    regions
                )
            )
        )

    # ------------------------------------------------------------------
    # Collector registration
    # ------------------------------------------------------------------

    def register_collector(
        self,
        registration: AWSCollectorRegistration,
    ) -> None:
        """Register one AWS service collector."""

        for existing in (
            self._collectors
        ):
            if (
                existing.service
                == registration.service
                and existing.phase
                == registration.phase
            ):
                raise ValueError(
                    "AWS collector already registered "
                    f"for {registration.service}/"
                    f"{registration.phase.value}"
                )

        self._collectors.append(
            registration
        )

    def collectors(
        self,
        *,
        phase: ProviderCollectionPhase | None = None,
        request: ProviderCollectionRequest | None = None,
    ) -> tuple[
        AWSCollectorRegistration,
        ...
    ]:
        """Return collectors matching phase/request."""

        selected: list[
            AWSCollectorRegistration
        ] = []

        requested_services = (
            {
                service.lower()
                for service
                in request.service_filters
            }
            if (
                request is not None
                and request.service_filters
            )
            else None
        )

        requested_domains = (
            request.domains
            if request is not None
            else frozenset()
        )

        configured_services = (
            {
                service.lower()
                for service
                in self._config.services
            }
            if self._config.services
            else None
        )

        excluded_services = {
            service.lower()
            for service
            in self._config.excluded_services
        }

        for registration in (
            self._collectors
        ):
            if not registration.enabled:
                continue

            if (
                phase is not None
                and registration.phase
                != phase
            ):
                continue

            if (
                registration.service
                in excluded_services
            ):
                continue

            if (
                configured_services is not None
                and registration.service
                not in configured_services
            ):
                continue

            if (
                requested_services is not None
                and registration.service
                not in requested_services
            ):
                continue

            if (
                requested_domains
                and registration.domains
                and not (
                    requested_domains
                    & registration.domains
                )
            ):
                continue

            selected.append(
                registration
            )

        return tuple(
            sorted(
                selected,
                key=lambda item: (
                    item.service,
                    item.phase.value,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Phase collection
    # ------------------------------------------------------------------

    async def _collect_phase(
        self,
        phase: ProviderCollectionPhase,
        request: ProviderCollectionRequest,
    ) -> tuple[Any, ...]:
        """Execute registered collectors for one phase."""

        registrations = (
            self.collectors(
                phase=phase,
                request=request,
            )
        )

        if not registrations:
            return ()

        semaphore = asyncio.Semaphore(
            self._config.max_concurrency
        )

        async def execute(
            registration: AWSCollectorRegistration,
        ) -> tuple[Any, ...]:
            async with semaphore:
                result = await registration.collector(
                    self,
                    request,
                )

                return tuple(
                    result
                )

        results = await asyncio.gather(
            *(
                execute(
                    registration
                )
                for registration
                in registrations
            )
        )

        return tuple(
            item
            for group
            in results
            for item
            in group
        )

    # ------------------------------------------------------------------
    # Provider capability collectors
    # ------------------------------------------------------------------

    async def collect_resources(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        ResourceNormalizationInput
    ]:
        """Collect AWS resource inventory."""

        return await self._collect_phase(
            ProviderCollectionPhase.RESOURCES,
            request,
        )

    async def collect_relationships(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        RelationshipNormalizationInput
    ]:
        """Collect AWS resource relationships."""

        return await self._collect_phase(
            ProviderCollectionPhase.RELATIONSHIPS,
            request,
        )

    async def collect_metrics(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        MetricNormalizationInput
    ]:
        """Collect AWS CloudWatch-style metrics."""

        if request.window is None:
            raise ValueError(
                "AWS metric collection requires "
                "a collection window"
            )

        return await self._collect_phase(
            ProviderCollectionPhase.METRICS,
            request,
        )

    async def collect_logs(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        LogNormalizationInput
    ]:
        """Collect AWS log records."""

        if request.window is None:
            raise ValueError(
                "AWS log collection requires "
                "a collection window"
            )

        return await self._collect_phase(
            ProviderCollectionPhase.LOGS,
            request,
        )

    async def collect_spans(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        SpanNormalizationInput
    ]:
        """Collect AWS X-Ray-style trace spans."""

        if request.window is None:
            raise ValueError(
                "AWS trace collection requires "
                "a collection window"
            )

        return await self._collect_phase(
            ProviderCollectionPhase.TRACES,
            request,
        )

    async def collect_events(
        self,
        request: ProviderCollectionRequest,
    ) -> Sequence[
        EventNormalizationInput
    ]:
        """Collect AWS audit/lifecycle events."""

        if request.window is None:
            raise ValueError(
                "AWS event collection requires "
                "a collection window"
            )

        return await self._collect_phase(
            ProviderCollectionPhase.EVENTS,
            request,
        )

    # ------------------------------------------------------------------
    # Collection enrichment
    # ------------------------------------------------------------------

    async def enrich_collection(
        self,
        request: ProviderCollectionRequest,
        builder: ProviderCollectionBuilder,
    ) -> None:
        """Attach safe AWS collection metadata."""

        builder.metadata.update(
            {
                "provider": "aws",
                "adapter_version": (
                    AWS_ADAPTER_VERSION
                ),
                "region": (
                    request.scope.region
                ),
                "partition": (
                    request.scope.partition
                ),
            }
        )

        if self._caller_identity is not None:
            builder.metadata[
                "caller_arn"
            ] = (
                self._caller_identity.arn
            )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWS_ADAPTER_VERSION",
    "AWS_CAPABILITIES",
    "AWS_GLOBAL_REGION",
    "AWS_PLATFORM",
    "AWSCallerIdentity",
    "AWSCollectorFunction",
    "AWSCollectorRegistration",
    "AWSProviderAdapter",
    "AWSProviderConfig",
]
