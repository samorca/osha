"""
Top-level Linux collector orchestrator.

Collection order:

1. system identity
2. users and processes
3. services, sockets, and containers using canonical process IDs
4. cgroups and namespaces
5. independent inventory domains
6. pressure using collected cgroups
7. security using cross-domain observations
8. topology normalization
9. final resource, relationship, metric, log, security, and issue merge

Design goals:

- use one LinuxSystemIdentity for the complete collection
- isolate domain failures
- preserve partial results
- avoid recollecting process identity for dependent domains
- provide stable PID-to-resource and container-to-PID indexes
- deduplicate resources, relationships, metrics, logs, security findings,
  and issues
- retain collection timing and failure metadata
- support enabling and disabling individual domains
- avoid concurrent collection of procfs domains where process churn could
  create inconsistent ownership and membership observations

The orchestrator never treats an unavailable optional runtime, package
manager, journal, or security interface as a fatal host-collection failure.
"""

from __future__ import annotations

import time
from collections import Counter
from collections.abc import (
    Callable,
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import timedelta
from enum import StrEnum
from types import MappingProxyType
from typing import Any, TypeVar

from .cgroups import (
    LinuxCgroupsCollection,
    collect_cgroups_domain,
)
from .configuration import (
    LinuxConfigurationCollection,
    collect_configuration_domain,
)
from .containers import (
    LinuxContainersCollection,
    collect_containers_domain,
    container_resource_id,
)
from .journal import (
    LinuxJournalCollection,
    LinuxJournalConfig,
    collect_journal_domain,
)
from .kernel import (
    LinuxKernelCollection,
    collect_kernel_domain,
)
from .metrics import (
    LinuxMetricsCollection,
    collect_metrics_domain,
)
from .namespaces import (
    LinuxNamespacesCollection,
    collect_namespaces_domain,
)
from .network import (
    LinuxNetworkCollection,
    collect_network_domain,
)
from .packages import (
    LinuxPackagesCollection,
    collect_packages_domain,
)
from .pressure import (
    LinuxPressureCollection,
    LinuxPressureThresholds,
    collect_pressure_domain,
)
from .processes import (
    LinuxProcessesCollection,
    collect_processes_domain,
)
from .relationships import (
    LinuxTopology,
    build_linux_topology,
)
from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxLogRecord,
    LinuxMetric,
    LinuxRelationship,
    LinuxResource,
    LinuxResourceKind,
    LinuxSecurityObservation,
    utc_now,
)
from .security import (
    LinuxSecurityCollection,
    collect_security_domain,
)
from .services import (
    LinuxServicesCollection,
    collect_services_domain,
)
from .sockets import (
    LinuxSocketsCollection,
    collect_sockets_domain,
)
from .storage import (
    LinuxStorageCollection,
    collect_storage_domain,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)
from .users import (
    LinuxUsersCollection,
    collect_users_domain,
)


# ---------------------------------------------------------------------------
# Domain names
# ---------------------------------------------------------------------------

class LinuxCollectorDomain(StrEnum):
    """Orchestrator-level domain identifiers."""

    USERS = "users"
    PROCESSES = "processes"
    SERVICES = "services"
    SOCKETS = "sockets"
    NETWORK = "network"
    STORAGE = "storage"
    PACKAGES = "packages"
    CONTAINERS = "containers"
    CGROUPS = "cgroups"
    NAMESPACES = "namespaces"
    PRESSURE = "pressure"
    KERNEL = "kernel"
    CONFIGURATION = "configuration"
    JOURNAL = "journal"
    METRICS = "metrics"
    SECURITY = "security"
    TOPOLOGY = "topology"


DEFAULT_DOMAINS = frozenset(
    LinuxCollectorDomain
)

# Core domains provide indexes or evidence required by later domains.
CORE_DOMAINS = frozenset(
    {
        LinuxCollectorDomain.USERS,
        LinuxCollectorDomain.PROCESSES,
    }
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCollectorConfig:
    """Top-level Linux collection configuration."""

    domains: frozenset[
        LinuxCollectorDomain
    ] = DEFAULT_DOMAINS

    metrics_sample_interval_seconds: float = 1.0

    journal_lookback: timedelta = timedelta(
        hours=24
    )
    journal_max_records: int = 50_000
    journal_minimum_priority: int = 7
    journal_units: tuple[str, ...] = ()
    journal_current_boot_only: bool = False
    journal_fallback_logs: bool = True

    pressure_thresholds: LinuxPressureThresholds = field(
        default_factory=LinuxPressureThresholds
    )
    include_cgroup_pressure: bool = True

    infer_relationships: bool = True
    retain_domain_results: bool = True

    def __post_init__(self) -> None:
        normalized_domains = frozenset(
            domain
            if isinstance(
                domain,
                LinuxCollectorDomain,
            )
            else LinuxCollectorDomain(
                str(domain)
            )
            for domain in self.domains
        )

        object.__setattr__(
            self,
            "domains",
            normalized_domains,
        )

        object.__setattr__(
            self,
            "journal_units",
            tuple(
                dict.fromkeys(
                    unit.strip()
                    for unit in self.journal_units
                    if unit.strip()
                )
            ),
        )

        if self.metrics_sample_interval_seconds < 0:
            raise ValueError(
                "metrics_sample_interval_seconds must not be negative"
            )

        if self.metrics_sample_interval_seconds > 60:
            raise ValueError(
                "metrics_sample_interval_seconds must not exceed 60 seconds"
            )

        if self.journal_lookback.total_seconds() <= 0:
            raise ValueError(
                "journal_lookback must be positive"
            )

        if self.journal_max_records <= 0:
            raise ValueError(
                "journal_max_records must be positive"
            )

        if not (
            0
            <= self.journal_minimum_priority
            <= 7
        ):
            raise ValueError(
                "journal_minimum_priority must be between 0 and 7"
            )

    def enabled(
        self,
        domain: LinuxCollectorDomain,
    ) -> bool:
        """Return whether a domain is enabled."""

        return domain in self.domains


# ---------------------------------------------------------------------------
# Execution metadata
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxDomainExecution:
    """One domain execution outcome."""

    domain: LinuxCollectorDomain
    started_at: Any
    finished_at: Any

    duration_seconds: float

    succeeded: bool
    skipped: bool = False

    error_type: str | None = None
    error_message: str | None = None

    resource_count: int = 0
    relationship_count: int = 0
    metric_count: int = 0
    log_count: int = 0
    security_count: int = 0
    issue_count: int = 0


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxCollection:
    """Complete normalized Linux collection."""

    identity: LinuxSystemIdentity

    started_at: Any
    finished_at: Any
    duration_seconds: float

    resources: tuple[
        LinuxResource,
        ...
    ] = ()
    relationships: tuple[
        LinuxRelationship,
        ...
    ] = ()
    metrics: tuple[
        LinuxMetric,
        ...
    ] = ()
    logs: tuple[
        LinuxLogRecord,
        ...
    ] = ()
    security: tuple[
        LinuxSecurityObservation,
        ...
    ] = ()
    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    executions: tuple[
        LinuxDomainExecution,
        ...
    ] = ()

    domain_results: Mapping[
        LinuxCollectorDomain,
        Any,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    attributes: Mapping[
        str,
        Any,
    ] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "resources",
            "relationships",
            "metrics",
            "logs",
            "security",
            "issues",
            "executions",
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
            "domain_results",
            MappingProxyType(
                dict(
                    self.domain_results
                )
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )

    def result(
        self,
    ) -> LinuxCollectionResult:
        """Convert to the shared result contract."""

        return LinuxCollectionResult(
            domain=LinuxDomain.SYSTEM,
            resources=self.resources,
            relationships=self.relationships,
            metrics=self.metrics,
            logs=self.logs,
            security=self.security,
            issues=self.issues,
            attributes={
                "host_id": (
                    self.identity.host_id
                ),
                **dict(
                    self.attributes
                ),
            },
        )


# ---------------------------------------------------------------------------
# Internal execution helpers
# ---------------------------------------------------------------------------

_T = TypeVar("_T")


def _sanitize_error_message(
    error: BaseException,
) -> str:
    """Return bounded error metadata without a traceback."""

    value = str(error).strip()

    if not value:
        value = type(error).__name__

    return value[:4096]


def _collection_counts(
    result: Any,
) -> Mapping[str, int]:
    """Read common result tuple counts."""

    return MappingProxyType(
        {
            "resource_count": len(
                getattr(
                    result,
                    "resources",
                    (),
                )
            ),
            "relationship_count": len(
                getattr(
                    result,
                    "relationships",
                    (),
                )
            ),
            "metric_count": len(
                getattr(
                    result,
                    "metrics",
                    (),
                )
            ),
            "log_count": len(
                getattr(
                    result,
                    "logs",
                    (),
                )
            ),
            "security_count": len(
                getattr(
                    result,
                    "security",
                    (),
                )
            ),
            "issue_count": len(
                getattr(
                    result,
                    "issues",
                    (),
                )
            ),
        }
    )


def _execute_domain(
    domain: LinuxCollectorDomain,
    function: Callable[[], _T],
) -> tuple[
    _T | None,
    LinuxDomainExecution,
    LinuxCollectorIssue | None,
]:
    """Execute one domain with failure isolation."""

    started_at = utc_now()
    monotonic_start = time.monotonic()

    try:
        result = function()

    except Exception as error:
        finished_at = utc_now()
        duration = (
            time.monotonic()
            - monotonic_start
        )

        execution = LinuxDomainExecution(
            domain=domain,
            started_at=started_at,
            finished_at=finished_at,
            duration_seconds=duration,
            succeeded=False,
            error_type=(
                type(error).__name__
            ),
            error_message=(
                _sanitize_error_message(
                    error
                )
            ),
        )

        issue = LinuxCollectorIssue(
            domain=_schema_domain(
                domain
            ),
            code=(
                domain.value
                + "_collector_failed"
            ),
            message=(
                f"{domain.value} collection "
                f"failed with "
                f"{type(error).__name__}."
            ),
            severity=(
                LinuxCollectorIssueSeverity.WARNING
            ),
            observed_at=finished_at,
            attributes={
                "collector.domain": (
                    domain.value
                ),
                "error_type": (
                    type(error).__name__
                ),
                "error_message": (
                    _sanitize_error_message(
                        error
                    )
                ),
                "duration_seconds": (
                    duration
                ),
            },
        )

        return (
            None,
            execution,
            issue,
        )

    finished_at = utc_now()
    duration = (
        time.monotonic()
        - monotonic_start
    )

    counts = _collection_counts(
        result
    )

    execution = LinuxDomainExecution(
        domain=domain,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=duration,
        succeeded=True,
        resource_count=counts[
            "resource_count"
        ],
        relationship_count=counts[
            "relationship_count"
        ],
        metric_count=counts[
            "metric_count"
        ],
        log_count=counts[
            "log_count"
        ],
        security_count=counts[
            "security_count"
        ],
        issue_count=counts[
            "issue_count"
        ],
    )

    return (
        result,
        execution,
        None,
    )


def _skipped_execution(
    domain: LinuxCollectorDomain,
) -> LinuxDomainExecution:
    """Build metadata for a disabled domain."""

    timestamp = utc_now()

    return LinuxDomainExecution(
        domain=domain,
        started_at=timestamp,
        finished_at=timestamp,
        duration_seconds=0.0,
        succeeded=False,
        skipped=True,
    )


def _schema_domain(
    domain: LinuxCollectorDomain,
) -> LinuxDomain:
    """Map orchestrator names to schema domains."""

    aliases = {
        LinuxCollectorDomain.USERS:
            "user",
        LinuxCollectorDomain.PROCESSES:
            "process",
        LinuxCollectorDomain.SERVICES:
            "service",
        LinuxCollectorDomain.SOCKETS:
            "socket",
        LinuxCollectorDomain.NETWORK:
            "network",
        LinuxCollectorDomain.STORAGE:
            "storage",
        LinuxCollectorDomain.PACKAGES:
            "package",
        LinuxCollectorDomain.CONTAINERS:
            "container",
        LinuxCollectorDomain.CGROUPS:
            "cgroup",
        LinuxCollectorDomain.NAMESPACES:
            "namespace",
        LinuxCollectorDomain.PRESSURE:
            "pressure",
        LinuxCollectorDomain.KERNEL:
            "kernel",
        LinuxCollectorDomain.CONFIGURATION:
            "configuration",
        LinuxCollectorDomain.JOURNAL:
            "log",
        LinuxCollectorDomain.METRICS:
            "metric",
        LinuxCollectorDomain.SECURITY:
            "security",
        LinuxCollectorDomain.TOPOLOGY:
            "relationship",
    }

    requested = aliases[domain]

    try:
        return LinuxDomain(
            requested
        )
    except ValueError:
        # Keep failure reporting compatible with schema versions that do not
        # yet define a dedicated RELATIONSHIP domain.
        return LinuxDomain.SYSTEM


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def _metric_identity(
    metric: LinuxMetric,
) -> tuple[
    str,
    str,
    Any,
    tuple[
        tuple[str, str],
        ...
    ],
]:
    """Return deterministic metric identity."""

    return (
        metric.resource_id,
        metric.name,
        metric.timestamp,
        tuple(
            sorted(
                (
                    str(key),
                    str(value),
                )
                for key, value
                in metric.dimensions.items()
            )
        ),
    )


def _deduplicate_metrics(
    metrics: Sequence[
        LinuxMetric
    ],
) -> tuple[
    LinuxMetric,
    ...
]:
    """Deduplicate identical metric observations."""

    selected = {
        _metric_identity(metric):
            metric
        for metric
        in metrics
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.timestamp,
                item.resource_id,
                item.name,
                tuple(
                    sorted(
                        (
                            str(key),
                            str(value),
                        )
                        for key, value
                        in item.dimensions.items()
                    )
                ),
            ),
        )
    )


def _log_identity(
    record: LinuxLogRecord,
) -> tuple[Any, ...]:
    """Return deterministic log identity."""

    if record.cursor:
        return (
            "cursor",
            record.cursor,
        )

    return (
        "value",
        record.timestamp,
        record.message,
        record.service,
        record.identifier,
        record.pid,
        record.boot_id,
    )


def _deduplicate_logs(
    records: Sequence[
        LinuxLogRecord
    ],
) -> tuple[
    LinuxLogRecord,
    ...
]:
    """Deduplicate journal and fallback records."""

    selected = {
        _log_identity(record):
            record
        for record
        in records
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.timestamp,
                item.cursor or "",
                item.message,
            ),
        )
    )


def _security_identity(
    observation:
        LinuxSecurityObservation,
) -> str:
    """Return security observation identity."""

    return (
        observation.observation_id
    )


def _deduplicate_security(
    observations: Sequence[
        LinuxSecurityObservation
    ],
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Deduplicate host security observations."""

    selected = {
        _security_identity(
            observation
        ): observation
        for observation
        in observations
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.severity.value,
                item.observation_id,
            ),
        )
    )


def _issue_identity(
    issue: LinuxCollectorIssue,
) -> tuple[Any, ...]:
    """Return issue identity."""

    return (
        issue.domain.value,
        issue.code,
        issue.message,
        repr(
            sorted(
                (
                    str(key),
                    repr(value),
                )
                for key, value
                in issue.attributes.items()
            )
        ),
    )


def _deduplicate_issues(
    issues: Sequence[
        LinuxCollectorIssue
    ],
) -> tuple[
    LinuxCollectorIssue,
    ...
]:
    """Deduplicate collector issues."""

    selected = {
        _issue_identity(issue):
            issue
        for issue
        in issues
    }

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.severity.value,
                item.domain.value,
                item.code,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Shared indexes
# ---------------------------------------------------------------------------

def _process_index(
    processes:
        LinuxProcessesCollection
        | None,
) -> Mapping[int, str]:
    """Build PID -> PID-reuse-safe resource ID."""

    if processes is None:
        return MappingProxyType({})

    output: dict[
        int,
        str
    ] = {}

    for resource in (
        processes.resources
    ):
        if (
            resource.kind
            != LinuxResourceKind.PROCESS
        ):
            continue

        pid_value = (
            resource.labels.get(
                "process.pid"
            )
            or resource.attributes.get(
                "pid"
            )
        )

        try:
            pid = int(
                str(pid_value)
            )
        except (
            TypeError,
            ValueError,
        ):
            continue

        output[pid] = (
            resource.resource_id
        )

    return MappingProxyType(
        output
    )


def _container_pid_index(
    identity: LinuxSystemIdentity,
    containers:
        LinuxContainersCollection
        | None,
) -> Mapping[str, int]:
    """Build canonical container resource ID -> init PID."""

    if containers is None:
        return MappingProxyType({})

    output: dict[
        str,
        int
    ] = {}

    for container in (
        containers.containers
    ):
        if (
            container.pid is None
            or container.pid <= 0
        ):
            continue

        output[
            container_resource_id(
                identity.host_id,
                container,
            )
        ] = container.pid

    return MappingProxyType(
        output
    )


# ---------------------------------------------------------------------------
# Aggregation helpers
# ---------------------------------------------------------------------------

def _append_result(
    result: Any,
    *,
    resources: list[
        LinuxResource
    ],
    relationships: list[
        LinuxRelationship
    ],
    metrics: list[
        LinuxMetric
    ],
    logs: list[
        LinuxLogRecord
    ],
    security: list[
        LinuxSecurityObservation
    ],
    issues: list[
        LinuxCollectorIssue
    ],
) -> None:
    """Append common result collections."""

    resources.extend(
        getattr(
            result,
            "resources",
            (),
        )
    )

    relationships.extend(
        getattr(
            result,
            "relationships",
            (),
        )
    )

    metrics.extend(
        getattr(
            result,
            "metrics",
            (),
        )
    )

    logs.extend(
        getattr(
            result,
            "logs",
            (),
        )
    )

    security.extend(
        getattr(
            result,
            "security",
            (),
        )
    )

    issues.extend(
        getattr(
            result,
            "issues",
            (),
        )
    )


# ---------------------------------------------------------------------------
# Main collector
# ---------------------------------------------------------------------------

def collect_linux(
    *,
    config: LinuxCollectorConfig | None = None,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollection:
    """Collect and normalize the complete Linux host state."""

    config = (
        config
        or LinuxCollectorConfig()
    )

    started_at = utc_now()
    monotonic_start = time.monotonic()

    identity = (
        identity
        or collect_system_identity()
    )

    executions: list[
        LinuxDomainExecution
    ] = []

    domain_results: dict[
        LinuxCollectorDomain,
        Any
    ] = {}

    resources: list[
        LinuxResource
    ] = []

    relationships: list[
        LinuxRelationship
    ] = []

    metrics: list[
        LinuxMetric
    ] = []

    logs: list[
        LinuxLogRecord
    ] = []

    security: list[
        LinuxSecurityObservation
    ] = []

    issues: list[
        LinuxCollectorIssue
    ] = []

    def run(
        domain: LinuxCollectorDomain,
        function: Callable[[], Any],
    ) -> Any | None:
        if not config.enabled(
            domain
        ):
            executions.append(
                _skipped_execution(
                    domain
                )
            )
            return None

        (
            result,
            execution,
            failure_issue,
        ) = _execute_domain(
            domain,
            function,
        )

        executions.append(
            execution
        )

        if failure_issue is not None:
            issues.append(
                failure_issue
            )

        if result is not None:
            domain_results[
                domain
            ] = result

            _append_result(
                result,
                resources=resources,
                relationships=(
                    relationships
                ),
                metrics=metrics,
                logs=logs,
                security=security,
                issues=issues,
            )

        return result

    # ------------------------------------------------------------------
    # Identity and account/process foundations
    # ------------------------------------------------------------------

    users: (
        LinuxUsersCollection
        | None
    ) = run(
        LinuxCollectorDomain.USERS,
        lambda: collect_users_domain(
            identity=identity
        ),
    )

    processes: (
        LinuxProcessesCollection
        | None
    ) = run(
        LinuxCollectorDomain.PROCESSES,
        lambda: collect_processes_domain(
            identity=identity
        ),
    )

    process_index = _process_index(
        processes
    )

    # ------------------------------------------------------------------
    # PID-dependent runtime domains
    # ------------------------------------------------------------------

    services: (
        LinuxServicesCollection
        | None
    ) = run(
        LinuxCollectorDomain.SERVICES,
        lambda: collect_services_domain(
            identity=identity,
            process_resource_ids=(
                process_index
            ),
        ),
    )

    sockets: (
        LinuxSocketsCollection
        | None
    ) = run(
        LinuxCollectorDomain.SOCKETS,
        lambda: collect_sockets_domain(
            identity=identity,
            process_resource_ids=(
                process_index
            ),
        ),
    )

    containers: (
        LinuxContainersCollection
        | None
    ) = run(
        LinuxCollectorDomain.CONTAINERS,
        lambda: collect_containers_domain(
            identity=identity,
            process_resource_ids=(
                process_index
            ),
        ),
    )

    cgroups: (
        LinuxCgroupsCollection
        | None
    ) = run(
        LinuxCollectorDomain.CGROUPS,
        lambda: collect_cgroups_domain(
            identity=identity,
            process_resource_ids=(
                process_index
            ),
        ),
    )

    container_process_index = (
        _container_pid_index(
            identity,
            containers,
        )
    )

    namespaces: (
        LinuxNamespacesCollection
        | None
    ) = run(
        LinuxCollectorDomain.NAMESPACES,
        lambda: collect_namespaces_domain(
            identity=identity,
            process_resource_ids=(
                process_index
            ),
            container_process_ids=(
                container_process_index
            ),
        ),
    )

    # ------------------------------------------------------------------
    # Independent inventory/posture domains
    # ------------------------------------------------------------------

    network: (
        LinuxNetworkCollection
        | None
    ) = run(
        LinuxCollectorDomain.NETWORK,
        lambda: collect_network_domain(
            identity=identity
        ),
    )

    storage: (
        LinuxStorageCollection
        | None
    ) = run(
        LinuxCollectorDomain.STORAGE,
        lambda: collect_storage_domain(
            identity=identity
        ),
    )

    packages: (
        LinuxPackagesCollection
        | None
    ) = run(
        LinuxCollectorDomain.PACKAGES,
        lambda: collect_packages_domain(
            identity=identity
        ),
    )

    kernel: (
        LinuxKernelCollection
        | None
    ) = run(
        LinuxCollectorDomain.KERNEL,
        lambda: collect_kernel_domain(
            identity=identity
        ),
    )

    configuration: (
        LinuxConfigurationCollection
        | None
    ) = run(
        LinuxCollectorDomain.CONFIGURATION,
        lambda: collect_configuration_domain(
            identity=identity
        ),
    )

    # ------------------------------------------------------------------
    # Dynamic observations
    # ------------------------------------------------------------------

    pressure: (
        LinuxPressureCollection
        | None
    ) = run(
        LinuxCollectorDomain.PRESSURE,
        lambda: collect_pressure_domain(
            identity=identity,
            thresholds=(
                config.pressure_thresholds
            ),
            cgroups=(
                cgroups.cgroups
                if cgroups is not None
                else ()
            ),
            include_cgroup_pressure=(
                config.include_cgroup_pressure
            ),
        ),
    )

    dynamic_metrics: (
        LinuxMetricsCollection
        | None
    ) = run(
        LinuxCollectorDomain.METRICS,
        lambda: collect_metrics_domain(
            identity=identity,
            sample_interval_seconds=(
                config.metrics_sample_interval_seconds
            ),
        ),
    )

    journal: (
        LinuxJournalCollection
        | None
    ) = run(
        LinuxCollectorDomain.JOURNAL,
        lambda: collect_journal_domain(
            identity=identity,
            config=LinuxJournalConfig(
                lookback=(
                    config.journal_lookback
                ),
                max_records=(
                    config.journal_max_records
                ),
                minimum_priority=(
                    config.journal_minimum_priority
                ),
                units=(
                    config.journal_units
                ),
                current_boot_only=(
                    config.journal_current_boot_only
                ),
                include_fallback_logs=(
                    config.journal_fallback_logs
                ),
            ),
        ),
    )

    # ------------------------------------------------------------------
    # Cross-domain security consolidation
    # ------------------------------------------------------------------

    consolidated_security: (
        LinuxSecurityCollection
        | None
    ) = run(
        LinuxCollectorDomain.SECURITY,
        lambda: collect_security_domain(
            identity=identity,
            users=(
                users.users
                if users is not None
                else ()
            ),
            processes=(
                processes.processes
                if processes is not None
                else ()
            ),
            containers=(
                containers.containers
                if containers is not None
                else ()
            ),
            mounts=(
                storage.mounts
                if storage is not None
                else ()
            ),
            kernel_security=(
                kernel.security
                if kernel is not None
                else ()
            ),
        ),
    )

    # ------------------------------------------------------------------
    # Normalize topology after all resource-producing domains completed
    # ------------------------------------------------------------------

    topology: LinuxTopology | None = None

    if (
        config.enabled(
            LinuxCollectorDomain.TOPOLOGY
        )
        and config.infer_relationships
    ):
        (
            topology_result,
            topology_execution,
            topology_issue,
        ) = _execute_domain(
            LinuxCollectorDomain.TOPOLOGY,
            lambda: build_linux_topology(
                resources=resources,
                relationships=(
                    relationships
                ),
            ),
        )

        executions.append(
            topology_execution
        )

        if topology_issue is not None:
            issues.append(
                topology_issue
            )

        if isinstance(
            topology_result,
            LinuxTopology,
        ):
            topology = topology_result
            domain_results[
                LinuxCollectorDomain.TOPOLOGY
            ] = topology

            resources = list(
                topology.resources
            )

            relationships = list(
                topology.relationships
            )

    elif not config.enabled(
        LinuxCollectorDomain.TOPOLOGY
    ):
        executions.append(
            _skipped_execution(
                LinuxCollectorDomain.TOPOLOGY
            )
        )

    # If topology was disabled or failed, still perform resource and
    # relationship deduplication through the topology builder without
    # inferred edges. This protects the final contract from duplicate IDs.
    if topology is None:
        try:
            normalized = (
                build_linux_topology(
                    resources=resources,
                    relationships=(
                        relationships
                    ),
                )
            )

            resources = list(
                normalized.resources
            )

            if config.infer_relationships:
                relationships = list(
                    normalized.relationships
                )
            else:
                # The builder inferred more relationships. Keep only the
                # supplied edges while still using canonicalized resources.
                normalized_without_inference = (
                    build_linux_topology(
                        resources=resources,
                        relationships=(),
                    )
                )

                inferred_keys = {
                    (
                        item.source_resource_id,
                        item.target_resource_id,
                        item.relationship.value,
                    )
                    for item
                    in normalized_without_inference.relationships
                    if item.attributes.get(
                        "inferred"
                    )
                }

                relationships = [
                    item
                    for item
                    in normalized.relationships
                    if (
                        item.source_resource_id,
                        item.target_resource_id,
                        item.relationship.value,
                    )
                    not in inferred_keys
                ]

        except Exception as error:
            issues.append(
                LinuxCollectorIssue(
                    domain=LinuxDomain.SYSTEM,
                    code=(
                        "final_normalization_failed"
                    ),
                    message=(
                        "Final resource and relationship "
                        "normalization failed."
                    ),
                    severity=(
                        LinuxCollectorIssueSeverity.WARNING
                    ),
                    observed_at=utc_now(),
                    attributes={
                        "error_type": (
                            type(error).__name__
                        ),
                        "error_message": (
                            _sanitize_error_message(
                                error
                            )
                        ),
                    },
                )
            )

    # ------------------------------------------------------------------
    # Final deduplication and summary
    # ------------------------------------------------------------------

    final_metrics = (
        _deduplicate_metrics(
            metrics
        )
    )

    final_logs = _deduplicate_logs(
        logs
    )

    final_security = (
        _deduplicate_security(
            security
        )
    )

    final_issues = (
        _deduplicate_issues(
            issues
        )
    )

    finished_at = utc_now()

    duration_seconds = (
        time.monotonic()
        - monotonic_start
    )

    succeeded_domains = tuple(
        execution.domain.value
        for execution
        in executions
        if execution.succeeded
    )

    failed_domains = tuple(
        execution.domain.value
        for execution
        in executions
        if (
            not execution.succeeded
            and not execution.skipped
        )
    )

    skipped_domains = tuple(
        execution.domain.value
        for execution
        in executions
        if execution.skipped
    )

    resource_kind_counts = Counter(
        resource.kind.value
        for resource
        in resources
    )

    relationship_type_counts = Counter(
        relationship.relationship.value
        for relationship
        in relationships
    )

    metric_name_counts = Counter(
        metric.name
        for metric
        in final_metrics
    )

    issue_severity_counts = Counter(
        issue.severity.value
        for issue
        in final_issues
    )

    security_severity_counts = Counter(
        observation.severity.value
        for observation
        in final_security
    )

    attributes = {
        "host_id": identity.host_id,
        "hostname": identity.hostname,
        "started_at": started_at,
        "finished_at": finished_at,
        "duration_seconds": (
            duration_seconds
        ),
        "resource_count": len(
            resources
        ),
        "relationship_count": len(
            relationships
        ),
        "metric_count": len(
            final_metrics
        ),
        "log_count": len(
            final_logs
        ),
        "security_observation_count": len(
            final_security
        ),
        "issue_count": len(
            final_issues
        ),
        "succeeded_domains": (
            succeeded_domains
        ),
        "failed_domains": (
            failed_domains
        ),
        "skipped_domains": (
            skipped_domains
        ),
        "resource_kinds": dict(
            sorted(
                resource_kind_counts.items()
            )
        ),
        "relationship_types": dict(
            sorted(
                relationship_type_counts.items()
            )
        ),
        "metric_names": dict(
            sorted(
                metric_name_counts.items()
            )
        ),
        "issue_severities": dict(
            sorted(
                issue_severity_counts.items()
            )
        ),
        "security_severities": dict(
            sorted(
                security_severity_counts.items()
            )
        ),
        "process_index_count": len(
            process_index
        ),
        "container_process_index_count": len(
            container_process_index
        ),
        "topology": (
            dict(
                topology.attributes
            )
            if topology is not None
            else None
        ),
    }

    return LinuxCollection(
        identity=identity,
        started_at=started_at,
        finished_at=finished_at,
        duration_seconds=(
            duration_seconds
        ),
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=final_metrics,
        logs=final_logs,
        security=final_security,
        issues=final_issues,
        executions=tuple(
            executions
        ),
        domain_results=(
            domain_results
            if config.retain_domain_results
            else {}
        ),
        attributes=attributes,
    )


def collect_linux_result(
    *,
    config: LinuxCollectorConfig | None = None,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect Linux through the shared result contract."""

    return collect_linux(
        config=config,
        identity=identity,
    ).result()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "CORE_DOMAINS",
    "DEFAULT_DOMAINS",
    "LinuxCollection",
    "LinuxCollectorConfig",
    "LinuxCollectorDomain",
    "LinuxDomainExecution",
    "collect_linux",
    "collect_linux_result",
]
