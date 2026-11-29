"""
OSHA Database Configuration.

Centralises relational database configuration for OSHA.

Configuration is loaded from environment variables so the same application
code can run in:

    - local development
    - Docker / Docker Compose
    - Kubernetes
    - CI/CD
    - production environments

Secrets such as database passwords must not be hard-coded in source code.
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from typing import Any, Mapping

from sqlalchemy.engine import URL

from src.core.validation import environment_id, integer, number, required_string
from src.database.schema import DatabaseBackend, DatabaseIdentity
from src.security.schema import SecretReference

# ---------------------------------------------------------------------------
# Environment helpers
# ---------------------------------------------------------------------------

_TRUE_VALUES = {"1", "true", "yes", "on"}
_FALSE_VALUES = {"0", "false", "no", "off"}


def _get_env(
    name: str,
    default: str | None = None,
    *,
    environ: Mapping[str, str] | None = None,
) -> str | None:
    """
    Read and normalise an environment variable.

    Empty values are treated as unset.
    """
    values = os.environ if environ is None else environ
    value = values.get(name)

    if value is None and name.startswith("OSHA_DB_"):
        suffix = name.removeprefix("OSHA_DB_")
        if suffix == "USER":
            suffix = "USERNAME"
        value = values.get(f"OSHA_DATABASE_{suffix}")

    if value is None:
        return default

    value = value.strip()

    if not value:
        return default

    return value


def _get_int(
    name: str,
    default: int,
    *,
    minimum: int | None = None,
    maximum: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> int:
    """Read and validate an integer environment variable."""
    raw = _get_env(name, environ=environ)

    if raw is None:
        value = default
    else:
        try:
            value = int(raw)
        except ValueError as exc:
            raise ValueError(
                f"{name} must be an integer, got {raw!r}"
            ) from exc

    if minimum is not None and value < minimum:
        raise ValueError(
            f"{name} must be >= {minimum}, got {value}"
        )

    if maximum is not None and value > maximum:
        raise ValueError(
            f"{name} must be <= {maximum}, got {value}"
        )

    return value


def _get_optional_int(
    name: str,
    *,
    minimum: int | None = None,
    environ: Mapping[str, str] | None = None,
) -> int | None:
    raw = _get_env(name, environ=environ)
    if raw is None:
        return None

    try:
        value = int(raw)
    except ValueError as exc:
        raise ValueError(f"{name} must be an integer, got {raw!r}") from exc

    if minimum is not None and value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")

    return value


def _get_bool(
    name: str,
    default: bool,
    *,
    environ: Mapping[str, str] | None = None,
) -> bool:
    """Read and validate a boolean environment variable."""
    raw = _get_env(name, environ=environ)

    if raw is None:
        return default

    value = raw.lower()

    if value in _TRUE_VALUES:
        return True

    if value in _FALSE_VALUES:
        return False

    raise ValueError(
        f"{name} must be one of "
        f"{sorted(_TRUE_VALUES | _FALSE_VALUES)}, got {raw!r}"
    )


def _get_float(
    name: str,
    default: float,
    *,
    minimum: float = 0.001,
    environ: Mapping[str, str] | None = None,
) -> float:
    raw = _get_env(name, environ=environ)
    if raw is None:
        value = default
    else:
        try:
            value = float(raw)
        except ValueError as exc:
            raise ValueError(f"{name} must be a number, got {raw!r}") from exc

    if value < minimum:
        raise ValueError(f"{name} must be >= {minimum}, got {value}")

    return value


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(frozen=True, slots=True)
class PoolConfig:
    minimum_size: int = 1
    maximum_size: int = 10
    acquire_timeout_seconds: float = 10.0
    idle_timeout_seconds: float = 300.0

    def validate(self) -> None:
        integer(self.minimum_size, name="minimum_size", minimum=0)
        integer(self.maximum_size, name="maximum_size", minimum=1)
        if self.minimum_size > self.maximum_size:
            raise ValueError("minimum_size cannot exceed maximum_size")
        number(
            self.acquire_timeout_seconds,
            name="acquire_timeout_seconds",
            minimum=0.001,
        )
        number(
            self.idle_timeout_seconds,
            name="idle_timeout_seconds",
            minimum=0.001,
        )


@dataclass(frozen=True, slots=True)
class MigrationConfig:
    enabled: bool = True
    apply_on_startup: bool = False
    validate_checksums: bool = True
    target_version: int | None = None

    def validate(self) -> None:
        if self.target_version is not None:
            integer(self.target_version, name="target_version", minimum=1)
        if self.apply_on_startup and not self.enabled:
            raise ValueError("apply_on_startup requires migrations to be enabled")


@dataclass(frozen=True, slots=True)
class DatabaseConfig:
    """
    Immutable OSHA relational database configuration.

    The configuration object deliberately contains configuration only.
    Engine and Session creation belong to connection.py and session.py.
    """

    backend: str = DatabaseBackend.MEMORY.value
    database: str = "osha"
    environment_id: str = "local-dev"
    host: str | None = "localhost"
    port: int | None = 5432
    namespace: str | None = None
    username: str | None = "osha"
    credential: SecretReference | None = None
    connect_timeout_seconds: float = 10.0
    statement_timeout_seconds: float = 30.0
    pool: PoolConfig = field(default_factory=PoolConfig)
    migrations: MigrationConfig = field(default_factory=MigrationConfig)
    attributes: dict[str, Any] = field(default_factory=dict)

    driver: str = "postgresql+psycopg"
    password: str | None = None
    pool_size: int = 10
    max_overflow: int = 20
    pool_timeout: int = 30
    pool_recycle: int = 1800
    pool_pre_ping: bool = True
    echo: bool = False
    echo_pool: bool = False
    connect_timeout: int = 10
    application_name: str = "osha"

    def validate(self) -> None:
        if self.backend not in {item.value for item in DatabaseBackend}:
            raise ValueError(f"Unknown database backend: {self.backend}")
        required_string(self.database, name="database", maximum_length=256)
        environment_id(self.environment_id)
        if self.host is not None:
            required_string(self.host, name="host", maximum_length=512)
        if self.port is not None:
            integer(self.port, name="port", minimum=1, maximum=65535)
        if self.username is not None:
            required_string(self.username, name="username", maximum_length=256)
        if self.credential is not None:
            self.credential.finalize()
        number(
            self.connect_timeout_seconds,
            name="connect_timeout_seconds",
            minimum=0.001,
        )
        number(
            self.statement_timeout_seconds,
            name="statement_timeout_seconds",
            minimum=0.001,
        )
        self.pool.validate()
        self.migrations.validate()
        integer(self.pool_size, name="pool_size", minimum=1)
        integer(self.max_overflow, name="max_overflow", minimum=0)
        integer(self.pool_timeout, name="pool_timeout", minimum=1)
        integer(self.pool_recycle, name="pool_recycle", minimum=1)
        integer(self.connect_timeout, name="connect_timeout", minimum=1)

    def identity(self) -> DatabaseIdentity:
        self.validate()
        return DatabaseIdentity(
            backend=self.backend,
            database=self.database,
            environment_id=self.environment_id,
            host=self.host,
            port=self.port,
            namespace=self.namespace,
            attributes={"configured_username": self.username is not None},
        ).finalize()

    def to_dict(self) -> dict[str, Any]:
        self.validate()
        return {
            "backend": self.backend,
            "database": self.database,
            "environment_id": self.environment_id,
            "host": self.host,
            "port": self.port,
            "namespace": self.namespace,
            "username": self.username,
            "credential": self.credential.to_dict() if self.credential else None,
            "connect_timeout_seconds": self.connect_timeout_seconds,
            "statement_timeout_seconds": self.statement_timeout_seconds,
            "pool": {
                "minimum_size": self.pool.minimum_size,
                "maximum_size": self.pool.maximum_size,
                "acquire_timeout_seconds": self.pool.acquire_timeout_seconds,
                "idle_timeout_seconds": self.pool.idle_timeout_seconds,
            },
            "migrations": {
                "enabled": self.migrations.enabled,
                "apply_on_startup": self.migrations.apply_on_startup,
                "validate_checksums": self.migrations.validate_checksums,
                "target_version": self.migrations.target_version,
            },
            "attributes": dict(self.attributes),
        }

    @property
    def url(self) -> URL:
        """
        Build the SQLAlchemy database URL safely.

        URL.create() is used rather than manually concatenating credentials
        into a connection string.
        """
        return URL.create(
            drivername=self.driver,
            username=self.username,
            password=self.password,
            host=self.host,
            port=self.port,
            database=self.database,
        )

    @property
    def safe_url(self) -> str:
        """
        Return a database URL with the password hidden.

        Suitable for diagnostics and logging.
        """
        return self.url.render_as_string(hide_password=True)

    def __repr__(self) -> str:
        """Return configuration information without exposing credentials."""
        return (
            "DatabaseConfig("
            f"url={self.safe_url!r}, "
            f"pool_size={self.pool_size}, "
            f"max_overflow={self.max_overflow}, "
            f"pool_timeout={self.pool_timeout}, "
            f"pool_recycle={self.pool_recycle}, "
            f"pool_pre_ping={self.pool_pre_ping}"
            ")"
        )


# ---------------------------------------------------------------------------
# Configuration factory
# ---------------------------------------------------------------------------

def load_database_config(
    *,
    environ: Mapping[str, str] | None = None,
) -> DatabaseConfig:
    """
    Load OSHA database configuration from environment variables.

    Supported environment variables use either the OSHA_DB_* or
    OSHA_DATABASE_* prefix:

        OSHA_DB_DRIVER
        OSHA_DB_HOST
        OSHA_DB_PORT
        OSHA_DB_NAME
        OSHA_DB_USER
        OSHA_DB_PASSWORD

        OSHA_DB_POOL_SIZE
        OSHA_DB_MAX_OVERFLOW
        OSHA_DB_POOL_TIMEOUT
        OSHA_DB_POOL_RECYCLE
        OSHA_DB_POOL_PRE_PING

        OSHA_DB_ECHO
        OSHA_DB_ECHO_POOL

        OSHA_DB_CONNECT_TIMEOUT
        OSHA_DB_APPLICATION_NAME
    """

    host = _get_env("OSHA_DB_HOST", "localhost", environ=environ) or "localhost"
    backend = _get_env(
        "OSHA_DATABASE_BACKEND",
        "postgresql" if host != "localhost" else "memory",
        environ=environ,
    )
    secret_name = _get_env("OSHA_DATABASE_SECRET_NAME", environ=environ)
    secret_key = _get_env("OSHA_DATABASE_SECRET_KEY", environ=environ)
    credential = None
    if secret_name is not None or secret_key is not None:
        credential = SecretReference(
            name=secret_name or "database-credential",
            provider=_get_env(
                "OSHA_DATABASE_SECRET_PROVIDER",
                "environment",
                environ=environ,
            )
            or "environment",
            key=secret_key,
            version=_get_env("OSHA_DATABASE_SECRET_VERSION", environ=environ),
        ).finalize()
    elif _get_env("OSHA_DB_PASSWORD", environ=environ) is not None:
        credential = SecretReference(
            name="database-credential",
            provider="environment",
            key=(
                "OSHA_DB_PASSWORD"
                if "OSHA_DB_PASSWORD" in (os.environ if environ is None else environ)
                else "OSHA_DATABASE_PASSWORD"
            ),
        ).finalize()

    port = _get_int(
        "OSHA_DB_PORT",
        5432,
        minimum=1,
        maximum=65535,
        environ=environ,
    )
    database_name = _get_env("OSHA_DB_NAME", "osha", environ=environ) or "osha"
    username = _get_env("OSHA_DB_USER", "osha", environ=environ) or "osha"
    config = DatabaseConfig(
        backend=backend or DatabaseBackend.MEMORY.value,
        database=database_name,
        environment_id=_get_env(
            "OSHA_DATABASE_ENVIRONMENT_ID",
            "local-dev",
            environ=environ,
        )
        or "local-dev",
        host=host,
        port=port,
        namespace=_get_env("OSHA_DATABASE_NAMESPACE", environ=environ),
        username=username,
        credential=credential,
        connect_timeout_seconds=_get_float(
            "OSHA_DATABASE_CONNECT_TIMEOUT_SECONDS",
            10.0,
            environ=environ,
        ),
        statement_timeout_seconds=_get_float(
            "OSHA_DATABASE_STATEMENT_TIMEOUT_SECONDS",
            30.0,
            environ=environ,
        ),
        pool=PoolConfig(
            minimum_size=_get_int(
                "OSHA_DATABASE_POOL_MIN_SIZE",
                1,
                minimum=0,
                environ=environ,
            ),
            maximum_size=_get_int(
                "OSHA_DATABASE_POOL_MAX_SIZE",
                10,
                minimum=1,
                environ=environ,
            ),
            acquire_timeout_seconds=_get_float(
                "OSHA_DATABASE_POOL_ACQUIRE_TIMEOUT_SECONDS",
                10.0,
                environ=environ,
            ),
            idle_timeout_seconds=_get_float(
                "OSHA_DATABASE_POOL_IDLE_TIMEOUT_SECONDS",
                300.0,
                environ=environ,
            ),
        ),
        migrations=MigrationConfig(
            enabled=_get_bool(
                "OSHA_DATABASE_MIGRATIONS_ENABLED",
                True,
                environ=environ,
            ),
            apply_on_startup=_get_bool(
                "OSHA_DATABASE_MIGRATIONS_APPLY_ON_STARTUP",
                False,
                environ=environ,
            ),
            validate_checksums=_get_bool(
                "OSHA_DATABASE_MIGRATIONS_VALIDATE_CHECKSUMS",
                True,
                environ=environ,
            ),
            target_version=_get_optional_int(
                "OSHA_DATABASE_MIGRATIONS_TARGET_VERSION",
                minimum=1,
                environ=environ,
            )
        ),
        driver=_get_env(
            "OSHA_DB_DRIVER",
            "postgresql+psycopg",
            environ=environ,
        )
        or "postgresql+psycopg",
        password=_get_env("OSHA_DB_PASSWORD", environ=environ),
        pool_size=_get_int(
            "OSHA_DB_POOL_SIZE",
            10,
            minimum=1,
            environ=environ,
        ),
        max_overflow=_get_int(
            "OSHA_DB_MAX_OVERFLOW",
            20,
            minimum=0,
            environ=environ,
        ),
        pool_timeout=_get_int(
            "OSHA_DB_POOL_TIMEOUT",
            30,
            minimum=1,
            environ=environ,
        ),
        pool_recycle=_get_int(
            "OSHA_DB_POOL_RECYCLE",
            1800,
            minimum=1,
            environ=environ,
        ),
        pool_pre_ping=_get_bool(
            "OSHA_DB_POOL_PRE_PING",
            True,
            environ=environ,
        ),
        echo=_get_bool("OSHA_DB_ECHO", False, environ=environ),
        echo_pool=_get_bool("OSHA_DB_ECHO_POOL", False, environ=environ),
        connect_timeout=_get_int(
            "OSHA_DB_CONNECT_TIMEOUT",
            10,
            minimum=1,
            environ=environ,
        ),
        application_name=_get_env(
            "OSHA_DB_APPLICATION_NAME",
            "osha",
            environ=environ,
        )
        or "osha",
    )
    config.validate()
    return config


def from_environment(
    *,
    environ: Mapping[str, str] | None = None,
) -> DatabaseConfig:
    return load_database_config(environ=environ)


def safe_config_summary(config: DatabaseConfig) -> dict[str, Any]:
    config.validate()
    return {
        "backend": config.backend,
        "database": config.database,
        "environment_id": config.environment_id,
        "host": config.host,
        "port": config.port,
        "namespace": config.namespace,
        "username_configured": config.username is not None,
        "credential_reference_configured": config.credential is not None,
        "credential_provider": (
            config.credential.provider if config.credential else None
        ),
        "connect_timeout_seconds": config.connect_timeout_seconds,
        "statement_timeout_seconds": config.statement_timeout_seconds,
        "pool_minimum_size": config.pool.minimum_size,
        "pool_maximum_size": config.pool.maximum_size,
        "migrations_enabled": config.migrations.enabled,
        "migrations_apply_on_startup": config.migrations.apply_on_startup,
    }


@lru_cache(maxsize=1)
def get_database_config() -> DatabaseConfig:
    """
    Return the process-wide database configuration.

    Environment variables are evaluated once per process.
    """
    return load_database_config()


def reset_database_config() -> None:
    """
    Clear the cached configuration.

    Primarily useful for tests that temporarily change environment variables.
    """
    get_database_config.cache_clear()


__all__ = [
    "MigrationConfig",
    "PoolConfig",
    "DatabaseConfig",
    "from_environment",
    "get_database_config",
    "load_database_config",
    "reset_database_config",
    "safe_config_summary",
]
