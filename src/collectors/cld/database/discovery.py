"""
Database discovery for the OSHA cloud collector.

This module identifies database technologies and managed database services
from normalized cloud resource metadata.

Database discovery is intentionally passive.

It may use:

- cloud provider resource type
- managed-service identity
- provider metadata
- normalized resource attributes
- service names
- engine metadata
- endpoint metadata
- explicitly supplied discovery hints

It must not:

- brute-force credentials
- attempt arbitrary database authentication
- scan unrelated Internet hosts
- retrieve secret values
- execute database queries merely to identify a database

Provider-specific database APIs belong under providers/*.

Detected databases are represented using provider-neutral discovery records
that will later feed database/inventory.py.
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
    CloudProvider,
    CloudResource,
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


def _normalized_token(
    value: Any,
) -> str:
    """
    Convert provider metadata into a normalized matching token.
    """

    if value is None:
        return ""

    return re.sub(
        r"[^a-z0-9]+",
        " ",
        str(value).lower(),
    ).strip()


# ---------------------------------------------------------------------------
# Database family
# ---------------------------------------------------------------------------

class DatabaseFamily(StrEnum):
    """High-level database technology family."""

    RELATIONAL = "relational"

    DOCUMENT = "document"

    KEY_VALUE = "key_value"

    WIDE_COLUMN = "wide_column"

    CACHE = "cache"

    SEARCH = "search"

    GRAPH = "graph"

    TIME_SERIES = "time_series"

    DATA_WAREHOUSE = "data_warehouse"

    OTHER = "other"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Database engine
# ---------------------------------------------------------------------------

class DatabaseEngine(StrEnum):
    """Normalized database engine identifier."""

    POSTGRESQL = "postgresql"

    MYSQL = "mysql"

    MARIADB = "mariadb"

    SQL_SERVER = "sql_server"

    ORACLE = "oracle"

    SQLITE = "sqlite"

    MONGODB = "mongodb"

    REDIS = "redis"

    MEMCACHED = "memcached"

    CASSANDRA = "cassandra"

    COUCHDB = "couchdb"

    ELASTICSEARCH = "elasticsearch"

    OPENSEARCH = "opensearch"

    DYNAMODB = "dynamodb"

    COSMOS_DB = "cosmos_db"

    BIGTABLE = "bigtable"

    SPANNER = "spanner"

    FIRESTORE = "firestore"

    NEO4J = "neo4j"

    INFLUXDB = "influxdb"

    CLICKHOUSE = "clickhouse"

    SNOWFLAKE = "snowflake"

    REDSHIFT = "redshift"

    BIGQUERY = "bigquery"

    DB2 = "db2"

    COCKROACHDB = "cockroachdb"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Deployment model
# ---------------------------------------------------------------------------

class DatabaseDeploymentModel(StrEnum):
    """How the database is deployed."""

    MANAGED = "managed"

    SELF_MANAGED = "self_managed"

    SERVERLESS = "serverless"

    CLUSTERED = "clustered"

    SINGLE_INSTANCE = "single_instance"

    DISTRIBUTED = "distributed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Discovery source
# ---------------------------------------------------------------------------

class DatabaseDiscoverySource(StrEnum):
    """Evidence source used for database detection."""

    RESOURCE_KIND = "resource_kind"

    RESOURCE_NAME = "resource_name"

    RESOURCE_PLATFORM = "resource_platform"

    PROVIDER_METADATA = "provider_metadata"

    RESOURCE_ATTRIBUTES = "resource_attributes"

    TAG = "tag"

    LABEL = "label"

    SERVICE_NAME = "service_name"

    EXPLICIT_HINT = "explicit_hint"


# ---------------------------------------------------------------------------
# Endpoint transport
# ---------------------------------------------------------------------------

class DatabaseTransport(StrEnum):
    """Common database transport."""

    TCP = "tcp"

    UDP = "udp"

    HTTP = "http"

    HTTPS = "https"

    UNIX = "unix"

    PROVIDER = "provider"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Database endpoint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseEndpoint:
    """
    Database endpoint metadata.

    Credentials and secret values must never be stored here.
    """

    host: str

    port: int | None = None

    transport: DatabaseTransport = (
        DatabaseTransport.TCP
    )

    private: bool | None = None

    read_only: bool | None = None

    role: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "host",
            _require_text(
                "host",
                self.host,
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
# Discovery evidence
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseDiscoveryEvidence:
    """One piece of database detection evidence."""

    source: DatabaseDiscoverySource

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
# Discovery result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseDiscoveryResult:
    """Normalized discovered database service."""

    resource: ResourceRef

    engine: DatabaseEngine

    family: DatabaseFamily

    deployment: DatabaseDeploymentModel

    confidence: float

    version: str | None = None

    edition: str | None = None

    service_name: str | None = None

    database_name: str | None = None

    cluster_id: str | None = None

    endpoints: tuple[
        DatabaseEndpoint,
        ...
    ] = ()

    evidence: tuple[
        DatabaseDiscoveryEvidence,
        ...
    ] = ()

    discovered_at: datetime = field(
        default_factory=utc_now
    )

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        _validate_confidence(
            self.confidence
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
# Engine definition
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseEngineDefinition:
    """Detection metadata describing one database engine."""

    engine: DatabaseEngine

    family: DatabaseFamily

    default_ports: tuple[int, ...]

    aliases: tuple[str, ...]

    managed_service_tokens: tuple[
        str,
        ...
    ] = ()

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "default_ports",
            tuple(
                self.default_ports
            ),
        )

        object.__setattr__(
            self,
            "aliases",
            tuple(
                alias.lower()
                for alias
                in self.aliases
            ),
        )

        object.__setattr__(
            self,
            "managed_service_tokens",
            tuple(
                token.lower()
                for token
                in self.managed_service_tokens
            ),
        )


# ---------------------------------------------------------------------------
# Engine registry
# ---------------------------------------------------------------------------

DATABASE_ENGINES: Mapping[
    DatabaseEngine,
    DatabaseEngineDefinition,
] = MappingProxyType(
    {
        DatabaseEngine.POSTGRESQL:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.POSTGRESQL
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(5432,),
                aliases=(
                    "postgres",
                    "postgresql",
                ),
                managed_service_tokens=(
                    "rds postgres",
                    "rds postgresql",
                    "aurora postgresql",
                    "azure database for postgresql",
                    "cloud sql postgresql",
                    "ibm databases for postgresql",
                    "postgresql flexible server",
                ),
            ),

        DatabaseEngine.MYSQL:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.MYSQL
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(3306,),
                aliases=(
                    "mysql",
                ),
                managed_service_tokens=(
                    "rds mysql",
                    "aurora mysql",
                    "azure database for mysql",
                    "cloud sql mysql",
                    "mysql flexible server",
                ),
            ),

        DatabaseEngine.MARIADB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.MARIADB
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(3306,),
                aliases=(
                    "mariadb",
                    "maria db",
                ),
                managed_service_tokens=(
                    "rds mariadb",
                ),
            ),

        DatabaseEngine.SQL_SERVER:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.SQL_SERVER
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(1433,),
                aliases=(
                    "sql server",
                    "mssql",
                    "microsoft sql server",
                ),
                managed_service_tokens=(
                    "rds sql server",
                    "azure sql",
                    "cloud sql sql server",
                    "sql managed instance",
                ),
            ),

        DatabaseEngine.ORACLE:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.ORACLE
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(1521,),
                aliases=(
                    "oracle",
                    "oracle database",
                ),
                managed_service_tokens=(
                    "rds oracle",
                    "autonomous database",
                ),
            ),

        DatabaseEngine.MONGODB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.MONGODB
                ),
                family=(
                    DatabaseFamily.DOCUMENT
                ),
                default_ports=(27017,),
                aliases=(
                    "mongodb",
                    "mongo db",
                    "mongo",
                ),
                managed_service_tokens=(
                    "documentdb",
                    "mongodb atlas",
                    "ibm databases for mongodb",
                ),
            ),

        DatabaseEngine.REDIS:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.REDIS
                ),
                family=(
                    DatabaseFamily.CACHE
                ),
                default_ports=(6379,),
                aliases=(
                    "redis",
                    "valkey",
                ),
                managed_service_tokens=(
                    "elasticache redis",
                    "memorydb",
                    "azure cache for redis",
                    "memorystore redis",
                    "ibm databases for redis",
                ),
            ),

        DatabaseEngine.MEMCACHED:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.MEMCACHED
                ),
                family=(
                    DatabaseFamily.CACHE
                ),
                default_ports=(11211,),
                aliases=(
                    "memcached",
                ),
                managed_service_tokens=(
                    "elasticache memcached",
                ),
            ),

        DatabaseEngine.CASSANDRA:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.CASSANDRA
                ),
                family=(
                    DatabaseFamily.WIDE_COLUMN
                ),
                default_ports=(9042,),
                aliases=(
                    "cassandra",
                    "apache cassandra",
                ),
                managed_service_tokens=(
                    "keyspaces",
                    "managed cassandra",
                ),
            ),

        DatabaseEngine.COUCHDB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.COUCHDB
                ),
                family=(
                    DatabaseFamily.DOCUMENT
                ),
                default_ports=(5984,),
                aliases=(
                    "couchdb",
                    "couch db",
                ),
                managed_service_tokens=(
                    "cloudant",
                ),
            ),

        DatabaseEngine.ELASTICSEARCH:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.ELASTICSEARCH
                ),
                family=(
                    DatabaseFamily.SEARCH
                ),
                default_ports=(
                    9200,
                    9300,
                ),
                aliases=(
                    "elasticsearch",
                    "elastic search",
                ),
            ),

        DatabaseEngine.OPENSEARCH:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.OPENSEARCH
                ),
                family=(
                    DatabaseFamily.SEARCH
                ),
                default_ports=(
                    9200,
                    9300,
                ),
                aliases=(
                    "opensearch",
                    "open search",
                ),
                managed_service_tokens=(
                    "amazon opensearch",
                    "opensearch service",
                ),
            ),

        DatabaseEngine.DYNAMODB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.DYNAMODB
                ),
                family=(
                    DatabaseFamily.KEY_VALUE
                ),
                default_ports=(),
                aliases=(
                    "dynamodb",
                    "dynamo db",
                ),
                managed_service_tokens=(
                    "aws dynamodb",
                ),
            ),

        DatabaseEngine.COSMOS_DB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.COSMOS_DB
                ),
                family=(
                    DatabaseFamily.DOCUMENT
                ),
                default_ports=(),
                aliases=(
                    "cosmosdb",
                    "cosmos db",
                ),
                managed_service_tokens=(
                    "azure cosmos db",
                ),
            ),

        DatabaseEngine.BIGTABLE:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.BIGTABLE
                ),
                family=(
                    DatabaseFamily.WIDE_COLUMN
                ),
                default_ports=(),
                aliases=(
                    "bigtable",
                    "cloud bigtable",
                ),
            ),

        DatabaseEngine.SPANNER:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.SPANNER
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(),
                aliases=(
                    "spanner",
                    "cloud spanner",
                ),
            ),

        DatabaseEngine.FIRESTORE:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.FIRESTORE
                ),
                family=(
                    DatabaseFamily.DOCUMENT
                ),
                default_ports=(),
                aliases=(
                    "firestore",
                ),
            ),

        DatabaseEngine.NEO4J:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.NEO4J
                ),
                family=(
                    DatabaseFamily.GRAPH
                ),
                default_ports=(
                    7474,
                    7687,
                ),
                aliases=(
                    "neo4j",
                ),
            ),

        DatabaseEngine.INFLUXDB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.INFLUXDB
                ),
                family=(
                    DatabaseFamily.TIME_SERIES
                ),
                default_ports=(8086,),
                aliases=(
                    "influxdb",
                    "influx db",
                ),
            ),

        DatabaseEngine.CLICKHOUSE:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.CLICKHOUSE
                ),
                family=(
                    DatabaseFamily.DATA_WAREHOUSE
                ),
                default_ports=(
                    8123,
                    9000,
                ),
                aliases=(
                    "clickhouse",
                    "click house",
                ),
            ),

        DatabaseEngine.REDSHIFT:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.REDSHIFT
                ),
                family=(
                    DatabaseFamily.DATA_WAREHOUSE
                ),
                default_ports=(5439,),
                aliases=(
                    "redshift",
                    "amazon redshift",
                ),
            ),

        DatabaseEngine.BIGQUERY:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.BIGQUERY
                ),
                family=(
                    DatabaseFamily.DATA_WAREHOUSE
                ),
                default_ports=(),
                aliases=(
                    "bigquery",
                    "big query",
                ),
            ),

        DatabaseEngine.DB2:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.DB2
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(50000,),
                aliases=(
                    "db2",
                    "ibm db2",
                ),
            ),

        DatabaseEngine.COCKROACHDB:
            DatabaseEngineDefinition(
                engine=(
                    DatabaseEngine.COCKROACHDB
                ),
                family=(
                    DatabaseFamily.RELATIONAL
                ),
                default_ports=(26257,),
                aliases=(
                    "cockroachdb",
                    "cockroach db",
                ),
            ),
    }
)


# ---------------------------------------------------------------------------
# Discovery hint
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseDiscoveryHint:
    """Explicit non-secret database discovery hint."""

    engine: DatabaseEngine

    confidence: float = 1.0

    version: str | None = None

    service_name: str | None = None

    deployment: DatabaseDeploymentModel | None = None

    endpoint: DatabaseEndpoint | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
# Detector configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseDiscoveryConfig:
    """Database discovery configuration."""

    minimum_confidence: float = 0.60

    allow_name_detection: bool = True

    allow_tag_detection: bool = True

    allow_label_detection: bool = True

    allow_unknown_engine: bool = False

    def __post_init__(self) -> None:
        _validate_confidence(
            self.minimum_confidence
        )


# ---------------------------------------------------------------------------
# Database detector
# ---------------------------------------------------------------------------

class DatabaseDetector:
    """
    Passive database technology detector.

    This detector evaluates already-collected cloud metadata. It performs no
    network probing and no database authentication.
    """

    __slots__ = (
        "_config",
    )

    def __init__(
        self,
        *,
        config: DatabaseDiscoveryConfig | None = None,
    ) -> None:
        self._config = (
            config
            or DatabaseDiscoveryConfig()
        )

    @property
    def config(
        self,
    ) -> DatabaseDiscoveryConfig:
        """Return discovery configuration."""

        return self._config

    # ------------------------------------------------------------------
    # Single resource
    # ------------------------------------------------------------------

    def detect(
        self,
        resource: CloudResource,
        *,
        hint: DatabaseDiscoveryHint | None = None,
    ) -> DatabaseDiscoveryResult | None:
        """
        Detect database technology from one normalized cloud resource.
        """

        candidates: dict[
            DatabaseEngine,
            list[
                DatabaseDiscoveryEvidence
            ],
        ] = {}

        # Explicit, trusted runtime/provider hint.
        if hint is not None:
            self._add_evidence(
                candidates,
                hint.engine,
                DatabaseDiscoveryEvidence(
                    source=(
                        DatabaseDiscoverySource.EXPLICIT_HINT
                    ),
                    description=(
                        "database engine supplied "
                        "by explicit normalized hint"
                    ),
                    confidence=(
                        hint.confidence
                    ),
                    value=(
                        hint.engine.value
                    ),
                ),
            )

        # Canonical resource kind.
        if resource.kind in {
            ResourceKind.DATABASE,
            ResourceKind.DATABASE_CLUSTER,
            ResourceKind.DATABASE_REPLICA,
            ResourceKind.CACHE,
        }:
            # Kind alone tells us this is database infrastructure but not
            # necessarily the exact engine.
            pass

        # Platform identity.
        self._detect_text(
            candidates,
            resource.platform,
            DatabaseDiscoverySource.RESOURCE_PLATFORM,
            base_confidence=0.90,
        )

        # Name is weaker evidence.
        if (
            self._config.allow_name_detection
            and resource.name
        ):
            self._detect_text(
                candidates,
                resource.name,
                DatabaseDiscoverySource.RESOURCE_NAME,
                base_confidence=0.65,
            )

        # Provider-specific metadata.
        self._detect_mapping(
            candidates,
            resource.provider_data,
            DatabaseDiscoverySource.PROVIDER_METADATA,
            base_confidence=0.95,
        )

        # Normalized resource attributes.
        self._detect_mapping(
            candidates,
            resource.attributes,
            DatabaseDiscoverySource.RESOURCE_ATTRIBUTES,
            base_confidence=0.90,
        )

        if self._config.allow_tag_detection:
            self._detect_mapping(
                candidates,
                resource.tags,
                DatabaseDiscoverySource.TAG,
                base_confidence=0.70,
            )

        if self._config.allow_label_detection:
            self._detect_mapping(
                candidates,
                resource.labels,
                DatabaseDiscoverySource.LABEL,
                base_confidence=0.70,
            )

        if hint is not None and hint.service_name:
            self._detect_text(
                candidates,
                hint.service_name,
                DatabaseDiscoverySource.SERVICE_NAME,
                base_confidence=(
                    hint.confidence
                ),
            )

        if not candidates:
            if (
                self._config.allow_unknown_engine
                and resource.kind
                in {
                    ResourceKind.DATABASE,
                    ResourceKind.DATABASE_CLUSTER,
                    ResourceKind.DATABASE_REPLICA,
                    ResourceKind.CACHE,
                }
            ):
                return DatabaseDiscoveryResult(
                    resource=resource.ref,
                    engine=(
                        DatabaseEngine.UNKNOWN
                    ),
                    family=(
                        DatabaseFamily.UNKNOWN
                    ),
                    deployment=(
                        self._deployment(
                            resource,
                            hint,
                        )
                    ),
                    confidence=0.50,
                    version=(
                        self._version(
                            resource,
                            hint,
                        )
                    ),
                    service_name=(
                        hint.service_name
                        if hint
                        else None
                    ),
                    endpoints=(
                        (hint.endpoint,)
                        if (
                            hint
                            and hint.endpoint
                        )
                        else ()
                    ),
                    evidence=(
                        DatabaseDiscoveryEvidence(
                            source=(
                                DatabaseDiscoverySource.RESOURCE_KIND
                            ),
                            description=(
                                "resource is normalized "
                                "as database infrastructure "
                                "but exact engine is unknown"
                            ),
                            confidence=0.50,
                            value=(
                                resource.kind.value
                            ),
                        ),
                    ),
                )

            return None

        engine, evidence = (
            self._select_candidate(
                candidates
            )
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

        definition = (
            DATABASE_ENGINES[
                engine
            ]
        )

        endpoints = list(
            self._endpoints_from_resource(
                resource,
                engine,
            )
        )

        if (
            hint is not None
            and hint.endpoint is not None
        ):
            endpoints.append(
                hint.endpoint
            )

        endpoints = (
            self._deduplicate_endpoints(
                endpoints
            )
        )

        attributes: dict[
            str,
            Any,
        ] = {}

        if hint is not None:
            attributes.update(
                hint.attributes
            )

        return DatabaseDiscoveryResult(
            resource=resource.ref,
            engine=engine,
            family=(
                definition.family
            ),
            deployment=(
                self._deployment(
                    resource,
                    hint,
                )
            ),
            confidence=confidence,
            version=(
                self._version(
                    resource,
                    hint,
                )
            ),
            edition=(
                self._metadata_value(
                    resource,
                    (
                        "database.edition",
                        "db.edition",
                        "edition",
                    ),
                )
            ),
            service_name=(
                (
                    hint.service_name
                    if hint
                    and hint.service_name
                    else self._metadata_value(
                        resource,
                        (
                            "service.name",
                            "database.service",
                            "db.service",
                        ),
                    )
                )
            ),
            database_name=(
                self._metadata_value(
                    resource,
                    (
                        "database.name",
                        "db.name",
                        "database",
                    ),
                )
            ),
            cluster_id=(
                self._metadata_value(
                    resource,
                    (
                        "database.cluster.id",
                        "db.cluster.id",
                        "cluster_id",
                        "cluster.id",
                    ),
                )
            ),
            endpoints=(
                endpoints
            ),
            evidence=tuple(
                sorted(
                    evidence,
                    key=lambda item: (
                        item.confidence
                    ),
                    reverse=True,
                )
            ),
            attributes=attributes,
        )

    # ------------------------------------------------------------------
    # Inventory detection
    # ------------------------------------------------------------------

    def detect_many(
        self,
        resources: Iterable[
            CloudResource
        ],
        *,
        hints: Mapping[
            str,
            DatabaseDiscoveryHint,
        ] | None = None,
    ) -> tuple[
        DatabaseDiscoveryResult,
        ...
    ]:
        """Detect databases across normalized cloud inventory."""

        hints = (
            hints
            or {}
        )

        results: list[
            DatabaseDiscoveryResult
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
                    item.engine.value,
                    item.resource.resource_id,
                ),
            )
        )

    # ------------------------------------------------------------------
    # Text detection
    # ------------------------------------------------------------------

    def _detect_text(
        self,
        candidates: dict[
            DatabaseEngine,
            list[
                DatabaseDiscoveryEvidence
            ],
        ],
        text: Any,
        source: DatabaseDiscoverySource,
        *,
        base_confidence: float,
    ) -> None:
        """Detect engine indicators in normalized text."""

        normalized = (
            _normalized_token(
                text
            )
        )

        if not normalized:
            return

        padded = (
            f" {normalized} "
        )

        for (
            engine,
            definition,
        ) in DATABASE_ENGINES.items():
            matched_token: str | None = None

            managed_match = False

            for token in (
                definition.managed_service_tokens
            ):
                token_normalized = (
                    _normalized_token(
                        token
                    )
                )

                if (
                    f" {token_normalized} "
                    in padded
                    or normalized
                    == token_normalized
                ):
                    matched_token = token
                    managed_match = True
                    break

            if matched_token is None:
                for alias in (
                    definition.aliases
                ):
                    alias_normalized = (
                        _normalized_token(
                            alias
                        )
                    )

                    if (
                        f" {alias_normalized} "
                        in padded
                        or normalized
                        == alias_normalized
                    ):
                        matched_token = alias
                        break

            if matched_token is None:
                continue

            confidence = (
                min(
                    1.0,
                    base_confidence
                    + (
                        0.03
                        if managed_match
                        else 0.0
                    ),
                )
            )

            self._add_evidence(
                candidates,
                engine,
                DatabaseDiscoveryEvidence(
                    source=source,
                    description=(
                        "database engine token "
                        "matched normalized metadata"
                    ),
                    confidence=confidence,
                    value=matched_token,
                ),
            )

    # ------------------------------------------------------------------
    # Mapping detection
    # ------------------------------------------------------------------

    def _detect_mapping(
        self,
        candidates: dict[
            DatabaseEngine,
            list[
                DatabaseDiscoveryEvidence
            ],
        ],
        values: Mapping[
            str,
            Any
        ],
        source: DatabaseDiscoverySource,
        *,
        base_confidence: float,
    ) -> None:
        """Inspect keys and values of metadata mappings."""

        for key, value in (
            values.items()
        ):
            key_token = (
                _normalized_token(
                    key
                )
            )

            value_token = (
                _normalized_token(
                    value
                )
            )

            combined = (
                f"{key_token} "
                f"{value_token}"
            )

            confidence = (
                base_confidence
            )

            # Explicit engine/product fields carry stronger evidence.
            if key_token in {
                "engine",
                "db engine",
                "database engine",
                "db system",
                "db system name",
                "database system",
                "product",
                "database product",
            }:
                confidence = min(
                    1.0,
                    base_confidence
                    + 0.04,
                )

            self._detect_text(
                candidates,
                combined,
                source,
                base_confidence=(
                    confidence
                ),
            )

    # ------------------------------------------------------------------
    # Candidate selection
    # ------------------------------------------------------------------

    @staticmethod
    def _add_evidence(
        candidates: dict[
            DatabaseEngine,
            list[
                DatabaseDiscoveryEvidence
            ],
        ],
        engine: DatabaseEngine,
        evidence: DatabaseDiscoveryEvidence,
    ) -> None:
        """Add unique evidence for a candidate engine."""

        bucket = candidates.setdefault(
            engine,
            [],
        )

        signature = (
            evidence.source,
            evidence.description,
            evidence.value,
        )

        for existing in bucket:
            if (
                existing.source,
                existing.description,
                existing.value,
            ) == signature:
                return

        bucket.append(
            evidence
        )

    @staticmethod
    def _select_candidate(
        candidates: Mapping[
            DatabaseEngine,
            Sequence[
                DatabaseDiscoveryEvidence
            ],
        ],
    ) -> tuple[
        DatabaseEngine,
        tuple[
            DatabaseDiscoveryEvidence,
            ...
        ],
    ]:
        """
        Select strongest engine candidate.

        Maximum individual evidence confidence is dominant.

        Distinct evidence count breaks equal-confidence ties.
        """

        def score(
            item: tuple[
                DatabaseEngine,
                Sequence[
                    DatabaseDiscoveryEvidence
                ],
            ]
        ) -> tuple[
            float,
            int,
            str,
        ]:
            engine, evidence = item

            return (
                max(
                    point.confidence
                    for point
                    in evidence
                ),
                len(
                    evidence
                ),
                engine.value,
            )

        engine, evidence = max(
            candidates.items(),
            key=score,
        )

        return (
            engine,
            tuple(
                evidence
            ),
        )

    # ------------------------------------------------------------------
    # Deployment detection
    # ------------------------------------------------------------------

    @staticmethod
    def _deployment(
        resource: CloudResource,
        hint: DatabaseDiscoveryHint | None,
    ) -> DatabaseDeploymentModel:
        """Determine database deployment model."""

        if (
            hint is not None
            and hint.deployment is not None
        ):
            return hint.deployment

        if (
            resource.kind
            == ResourceKind.DATABASE_CLUSTER
        ):
            return (
                DatabaseDeploymentModel.CLUSTERED
            )

        text = " ".join(
            (
                _normalized_token(
                    resource.platform
                ),
                _normalized_token(
                    resource.provider_data
                ),
                _normalized_token(
                    resource.attributes
                ),
            )
        )

        if "serverless" in text:
            return (
                DatabaseDeploymentModel.SERVERLESS
            )

        managed_tokens = (
            "rds",
            "azure database",
            "cloud sql",
            "cosmos",
            "dynamodb",
            "bigtable",
            "spanner",
            "firestore",
            "cloudant",
            "managed database",
            "database service",
        )

        if any(
            token in text
            for token
            in managed_tokens
        ):
            return (
                DatabaseDeploymentModel.MANAGED
            )

        if (
            resource.kind
            in {
                ResourceKind.DATABASE,
                ResourceKind.CACHE,
            }
        ):
            return (
                DatabaseDeploymentModel.SINGLE_INSTANCE
            )

        return (
            DatabaseDeploymentModel.UNKNOWN
        )

    # ------------------------------------------------------------------
    # Version
    # ------------------------------------------------------------------

    @staticmethod
    def _version(
        resource: CloudResource,
        hint: DatabaseDiscoveryHint | None,
    ) -> str | None:
        """Extract normalized engine version metadata."""

        if (
            hint is not None
            and hint.version
        ):
            return hint.version

        return DatabaseDetector._metadata_value(
            resource,
            (
                "database.version",
                "db.version",
                "engine.version",
                "engine_version",
                "version",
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
        """Find first usable value in normalized/provider metadata."""

        mappings = (
            resource.attributes,
            resource.provider_data,
            resource.labels,
            resource.tags,
        )

        normalized_keys = {
            _normalized_token(
                key
            )
            for key
            in keys
        }

        for mapping in mappings:
            for key, value in (
                mapping.items()
            ):
                if (
                    _normalized_token(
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

    # ------------------------------------------------------------------
    # Endpoint extraction
    # ------------------------------------------------------------------

    @staticmethod
    def _endpoints_from_resource(
        resource: CloudResource,
        engine: DatabaseEngine,
    ) -> tuple[
        DatabaseEndpoint,
        ...
    ]:
        """Extract non-secret endpoint metadata."""

        mappings = (
            resource.attributes,
            resource.provider_data,
        )

        host: str | None = None

        port: int | None = None

        private: bool | None = None

        host_keys = {
            "database endpoint",
            "database host",
            "db endpoint",
            "db host",
            "endpoint",
            "hostname",
            "host",
        }

        port_keys = {
            "database port",
            "db port",
            "port",
        }

        private_keys = {
            "database private",
            "db private",
            "private",
            "private endpoint",
        }

        for mapping in mappings:
            for key, value in (
                mapping.items()
            ):
                normalized_key = (
                    _normalized_token(
                        key
                    )
                )

                if (
                    host is None
                    and normalized_key
                    in host_keys
                    and isinstance(
                        value,
                        str,
                    )
                ):
                    candidate = (
                        value.strip()
                    )

                    if candidate:
                        # Avoid treating full credential-bearing connection
                        # strings as hosts.
                        if "://" not in candidate:
                            host = candidate

                if (
                    port is None
                    and normalized_key
                    in port_keys
                ):
                    try:
                        candidate_port = int(
                            value
                        )

                    except (
                        TypeError,
                        ValueError,
                    ):
                        candidate_port = None

                    if (
                        candidate_port is not None
                        and 0
                        <= candidate_port
                        <= 65535
                    ):
                        port = candidate_port

                if (
                    private is None
                    and normalized_key
                    in private_keys
                    and isinstance(
                        value,
                        bool,
                    )
                ):
                    private = value

        if (
            host is None
            and port is None
        ):
            return ()

        if host is None:
            return ()

        if port is None:
            definition = (
                DATABASE_ENGINES.get(
                    engine
                )
            )

            if (
                definition is not None
                and len(
                    definition.default_ports
                )
                == 1
            ):
                port = (
                    definition.default_ports[0]
                )

        return (
            DatabaseEndpoint(
                host=host,
                port=port,
                private=private,
            ),
        )

    @staticmethod
    def _deduplicate_endpoints(
        endpoints: Iterable[
            DatabaseEndpoint
        ],
    ) -> tuple[
        DatabaseEndpoint,
        ...
    ]:
        """Deduplicate endpoint metadata."""

        selected: dict[
            tuple[
                str,
                int | None,
                DatabaseTransport,
                bool | None,
                bool | None,
                str | None,
            ],
            DatabaseEndpoint,
        ] = {}

        for endpoint in endpoints:
            key = (
                endpoint.host.lower(),
                endpoint.port,
                endpoint.transport,
                endpoint.private,
                endpoint.read_only,
                endpoint.role,
            )

            selected.setdefault(
                key,
                endpoint,
            )

        return tuple(
            selected.values()
        )


# ---------------------------------------------------------------------------
# Discovery inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class DatabaseDiscoveryInventory:
    """Collection of detected database resources."""

    databases: tuple[
        DatabaseDiscoveryResult,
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
            "databases",
            tuple(
                self.databases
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

        for database in (
            self.databases
        ):
            resource_id = (
                database.resource.resource_id
            )

            if resource_id in seen:
                raise ValueError(
                    "duplicate database discovery "
                    f"resource: {resource_id}"
                )

            seen.add(
                resource_id
            )

    def __len__(
        self,
    ) -> int:
        return len(
            self.databases
        )

    def by_engine(
        self,
        engine: DatabaseEngine,
    ) -> tuple[
        DatabaseDiscoveryResult,
        ...
    ]:
        """Return databases matching engine."""

        return tuple(
            database
            for database
            in self.databases
            if database.engine
            == engine
        )

    def by_family(
        self,
        family: DatabaseFamily,
    ) -> tuple[
        DatabaseDiscoveryResult,
        ...
    ]:
        """Return databases matching family."""

        return tuple(
            database
            for database
            in self.databases
            if database.family
            == family
        )

    def summary(
        self,
    ) -> dict[str, Any]:
        """Return dashboard/API-friendly discovery summary."""

        engines = Counter(
            database.engine.value
            for database
            in self.databases
        )

        families = Counter(
            database.family.value
            for database
            in self.databases
        )

        deployments = Counter(
            database.deployment.value
            for database
            in self.databases
        )

        providers = Counter(
            database.resource.provider.value
            for database
            in self.databases
        )

        return {
            "database_count": (
                len(
                    self.databases
                )
            ),
            "by_engine": dict(
                sorted(
                    engines.items()
                )
            ),
            "by_family": dict(
                sorted(
                    families.items()
                )
            ),
            "by_deployment": dict(
                sorted(
                    deployments.items()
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
# Discovery service
# ---------------------------------------------------------------------------

class DatabaseDiscovery:
    """High-level passive database discovery service."""

    __slots__ = (
        "_detector",
    )

    def __init__(
        self,
        *,
        detector: DatabaseDetector | None = None,
        config: DatabaseDiscoveryConfig | None = None,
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
            or DatabaseDetector(
                config=config
            )
        )

    @property
    def detector(
        self,
    ) -> DatabaseDetector:
        """Return underlying database detector."""

        return self._detector

    def discover(
        self,
        resources: Iterable[
            CloudResource
        ],
        *,
        hints: Mapping[
            str,
            DatabaseDiscoveryHint,
        ] | None = None,
        metadata: Mapping[str, Any] | None = None,
    ) -> DatabaseDiscoveryInventory:
        """Discover databases across normalized cloud resources."""

        results = (
            self._detector.detect_many(
                resources,
                hints=hints,
            )
        )

        return DatabaseDiscoveryInventory(
            databases=results,
            metadata=metadata or {},
        )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "DATABASE_ENGINES",
    "DatabaseDeploymentModel",
    "DatabaseDetector",
    "DatabaseDiscovery",
    "DatabaseDiscoveryConfig",
    "DatabaseDiscoveryEvidence",
    "DatabaseDiscoveryHint",
    "DatabaseDiscoveryInventory",
    "DatabaseDiscoveryResult",
    "DatabaseDiscoverySource",
    "DatabaseEndpoint",
    "DatabaseEngine",
    "DatabaseEngineDefinition",
    "DatabaseFamily",
    "DatabaseTransport",
]
