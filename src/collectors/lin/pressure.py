"""
Linux Pressure Stall Information collector.

Pressure Stall Information, or PSI, reports the amount of time workloads are
delayed because CPU, memory, or I/O resources are unavailable.

Coverage:

- host CPU pressure from /proc/pressure/cpu
- host memory pressure from /proc/pressure/memory
- host I/O pressure from /proc/pressure/io
- `some` pressure, where at least one task is stalled
- `full` pressure, where all non-idle tasks are stalled
- 10-second, 60-second, and 300-second rolling averages
- cumulative stall counters
- configurable pressure classification
- optional per-cgroup PSI integration
- host and cgroup pressure metrics
- operational issues for sustained or severe pressure

PSI average values represent the percentage of wall-clock time during which
tasks were stalled over the selected interval.

For example:

    memory some avg10=25.00

means at least one task was stalled on memory for roughly 25% of the last
10 seconds.

Security boundary:

This collector reads kernel-generated aggregate scheduling data only. It
does not inspect process memory, workload payloads, user content, or
credentials.
"""

from __future__ import annotations

from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxMetric,
    LinuxMetricType,
    LinuxResource,
    LinuxResourceKind,
    LinuxState,
    utc_now,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)


# ---------------------------------------------------------------------------
# Paths and limits
# ---------------------------------------------------------------------------

PROC_PRESSURE = Path("/proc/pressure")

PRESSURE_FILES = MappingProxyType(
    {
        "cpu": PROC_PRESSURE / "cpu",
        "memory": PROC_PRESSURE / "memory",
        "io": PROC_PRESSURE / "io",
    }
)

MAX_PRESSURE_FILE_BYTES = 1024 * 1024


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

class LinuxPressureLevel(StrEnum):
    """Operational pressure classification."""

    NONE = "none"
    LOW = "low"
    MODERATE = "moderate"
    HIGH = "high"
    CRITICAL = "critical"
    UNKNOWN = "unknown"


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxPressureThresholds:
    """
    Pressure thresholds expressed as stalled-time percentages.

    Classification uses the maximum available `some` and `full` average for
    the configured interval.

    Defaults are conservative operational defaults:

    - low:       1%
    - moderate: 10%
    - high:     25%
    - critical: 50%

    Full memory or I/O stalls are more serious, so separate lower thresholds
    are used for them.
    """

    low_some: float = 1.0
    moderate_some: float = 10.0
    high_some: float = 25.0
    critical_some: float = 50.0

    low_full: float = 0.1
    moderate_full: float = 2.0
    high_full: float = 10.0
    critical_full: float = 25.0

    evaluation_interval: str = "avg10"

    def __post_init__(self) -> None:
        some = (
            self.low_some,
            self.moderate_some,
            self.high_some,
            self.critical_some,
        )

        full = (
            self.low_full,
            self.moderate_full,
            self.high_full,
            self.critical_full,
        )

        if any(value < 0 for value in (*some, *full)):
            raise ValueError(
                "pressure thresholds must not be negative"
            )

        if tuple(sorted(some)) != some:
            raise ValueError(
                "some-pressure thresholds must be ordered"
            )

        if tuple(sorted(full)) != full:
            raise ValueError(
                "full-pressure thresholds must be ordered"
            )

        if self.evaluation_interval not in {
            "avg10",
            "avg60",
            "avg300",
        }:
            raise ValueError(
                "evaluation_interval must be avg10, avg60, or avg300"
            )


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxPressureSample:
    """One `some` or `full` PSI line."""

    category: str

    average_10: float | None = None
    average_60: float | None = None
    average_300: float | None = None

    total_microseconds: int | None = None

    def average(
        self,
        interval: str,
    ) -> float | None:
        """Return the requested rolling average."""

        return {
            "avg10": self.average_10,
            "avg60": self.average_60,
            "avg300": self.average_300,
        }.get(interval)


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxResourcePressure:
    """Pressure observations for one resource class."""

    resource: str

    some: LinuxPressureSample | None = None
    full: LinuxPressureSample | None = None

    level: LinuxPressureLevel = (
        LinuxPressureLevel.UNKNOWN
    )

    evaluated_value: float | None = None
    evaluated_category: str | None = None
    evaluated_interval: str = "avg10"

    source_path: str | None = None
    scope: str = "host"
    resource_id: str | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxPressureCollection:
    """Detailed pressure-domain result."""

    identity: LinuxSystemIdentity

    pressure: tuple[
        LinuxResourcePressure,
        ...
    ] = ()

    resources: tuple[
        LinuxResource,
        ...
    ] = ()

    metrics: tuple[
        LinuxMetric,
        ...
    ] = ()

    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "pressure",
            "resources",
            "metrics",
            "issues",
        ):
            object.__setattr__(
                self,
                name,
                tuple(getattr(self, name)),
            )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(self.attributes)
            ),
        )


# ---------------------------------------------------------------------------
# File and numeric helpers
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
) -> str | None:
    """Read one bounded PSI file."""

    try:
        with path.open("rb") as stream:
            content = stream.read(
                MAX_PRESSURE_FILE_BYTES
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None

    return content.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _safe_float(
    value: Any,
) -> float | None:
    """Parse an optional floating-point number."""

    if value is None:
        return None

    try:
        return float(str(value).strip())

    except ValueError:
        return None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    try:
        return int(str(value).strip(), 10)

    except ValueError:
        return None


# ---------------------------------------------------------------------------
# PSI parsing
# ---------------------------------------------------------------------------

def parse_pressure_sample(
    line: str,
) -> LinuxPressureSample | None:
    """Parse one Linux PSI line."""

    fields = line.split()

    if not fields:
        return None

    category = fields[0].lower()

    if category not in {
        "some",
        "full",
    }:
        return None

    values: dict[str, str] = {}

    for item in fields[1:]:
        if "=" not in item:
            continue

        key, value = item.split(
            "=",
            1,
        )

        values[key] = value

    return LinuxPressureSample(
        category=category,
        average_10=_safe_float(
            values.get("avg10")
        ),
        average_60=_safe_float(
            values.get("avg60")
        ),
        average_300=_safe_float(
            values.get("avg300")
        ),
        total_microseconds=_safe_int(
            values.get("total")
        ),
    )


def parse_pressure_file(
    text: str,
    *,
    resource: str,
    source_path: str | None = None,
    scope: str = "host",
    resource_id: str | None = None,
    thresholds: LinuxPressureThresholds | None = None,
    observed_at: Any | None = None,
) -> LinuxResourcePressure:
    """Parse and classify one PSI file."""

    thresholds = (
        thresholds
        or LinuxPressureThresholds()
    )

    samples: dict[
        str,
        LinuxPressureSample,
    ] = {}

    for line in text.splitlines():
        sample = parse_pressure_sample(
            line
        )

        if sample is not None:
            samples[
                sample.category
            ] = sample

    some = samples.get("some")
    full = samples.get("full")

    (
        level,
        evaluated_value,
        evaluated_category,
    ) = classify_pressure(
        some=some,
        full=full,
        thresholds=thresholds,
    )

    return LinuxResourcePressure(
        resource=resource,
        some=some,
        full=full,
        level=level,
        evaluated_value=(
            evaluated_value
        ),
        evaluated_category=(
            evaluated_category
        ),
        evaluated_interval=(
            thresholds.evaluation_interval
        ),
        source_path=source_path,
        scope=scope,
        resource_id=resource_id,
        observed_at=(
            observed_at
            or utc_now()
        ),
    )


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

def _classify_value(
    value: float,
    *,
    low: float,
    moderate: float,
    high: float,
    critical: float,
) -> LinuxPressureLevel:
    """Classify one pressure percentage."""

    if value >= critical:
        return LinuxPressureLevel.CRITICAL

    if value >= high:
        return LinuxPressureLevel.HIGH

    if value >= moderate:
        return LinuxPressureLevel.MODERATE

    if value >= low:
        return LinuxPressureLevel.LOW

    return LinuxPressureLevel.NONE


_LEVEL_RANK = MappingProxyType(
    {
        LinuxPressureLevel.UNKNOWN: -1,
        LinuxPressureLevel.NONE: 0,
        LinuxPressureLevel.LOW: 1,
        LinuxPressureLevel.MODERATE: 2,
        LinuxPressureLevel.HIGH: 3,
        LinuxPressureLevel.CRITICAL: 4,
    }
)


def classify_pressure(
    *,
    some: LinuxPressureSample | None,
    full: LinuxPressureSample | None,
    thresholds: LinuxPressureThresholds,
) -> tuple[
    LinuxPressureLevel,
    float | None,
    str | None,
]:
    """Classify PSI using configured interval and thresholds."""

    candidates: list[
        tuple[
            LinuxPressureLevel,
            float,
            str,
        ]
    ] = []

    if some is not None:
        some_value = some.average(
            thresholds.evaluation_interval
        )

        if some_value is not None:
            candidates.append(
                (
                    _classify_value(
                        some_value,
                        low=thresholds.low_some,
                        moderate=(
                            thresholds.moderate_some
                        ),
                        high=thresholds.high_some,
                        critical=(
                            thresholds.critical_some
                        ),
                    ),
                    some_value,
                    "some",
                )
            )

    if full is not None:
        full_value = full.average(
            thresholds.evaluation_interval
        )

        if full_value is not None:
            candidates.append(
                (
                    _classify_value(
                        full_value,
                        low=thresholds.low_full,
                        moderate=(
                            thresholds.moderate_full
                        ),
                        high=thresholds.high_full,
                        critical=(
                            thresholds.critical_full
                        ),
                    ),
                    full_value,
                    "full",
                )
            )

    if not candidates:
        return (
            LinuxPressureLevel.UNKNOWN,
            None,
            None,
        )

    selected = max(
        candidates,
        key=lambda item: (
            _LEVEL_RANK[item[0]],
            item[1],
        ),
    )

    return selected


# ---------------------------------------------------------------------------
# Host pressure collection
# ---------------------------------------------------------------------------

def collect_host_pressure(
    *,
    thresholds: LinuxPressureThresholds | None = None,
    observed_at: Any | None = None,
) -> tuple[
    tuple[
        LinuxResourcePressure,
        ...
    ],
    tuple[
        LinuxCollectorIssue,
        ...
    ],
]:
    """Collect host-level PSI files."""

    thresholds = (
        thresholds
        or LinuxPressureThresholds()
    )

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxResourcePressure
    ] = []

    issues: list[
        LinuxCollectorIssue
    ] = []

    for resource, path in (
        PRESSURE_FILES.items()
    ):
        text = _read_text(path)

        if text is None:
            issues.append(
                LinuxCollectorIssue(
                    domain=LinuxDomain.PRESSURE,
                    code=(
                        resource
                        + "_pressure_unavailable"
                    ),
                    message=(
                        f"Host {resource} pressure "
                        f"information was unavailable."
                    ),
                    severity=(
                        LinuxCollectorIssueSeverity.INFO
                    ),
                    observed_at=observed_at,
                    attributes={
                        "resource": resource,
                        "source_path": str(path),
                    },
                )
            )

            continue

        output.append(
            parse_pressure_file(
                text,
                resource=resource,
                source_path=str(path),
                scope="host",
                thresholds=thresholds,
                observed_at=observed_at,
            )
        )

    return (
        tuple(output),
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# Cgroup pressure integration
# ---------------------------------------------------------------------------

def pressure_from_cgroups(
    cgroups: Sequence[Any],
    *,
    host_id: str,
    thresholds: LinuxPressureThresholds | None = None,
    observed_at: Any | None = None,
) -> tuple[
    LinuxResourcePressure,
    ...
]:
    """
    Convert pressure values from cgroups.py.

    The function accepts cgroup objects structurally to avoid a hard import
    cycle between pressure.py and cgroups.py.
    """

    thresholds = (
        thresholds
        or LinuxPressureThresholds()
    )

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxResourcePressure
    ] = []

    for cgroup in cgroups:
        cgroup_path = str(
            getattr(
                cgroup,
                "path",
                "/",
            )
        )

        version = int(
            getattr(
                cgroup,
                "version",
                2,
            )
        )

        controllers = tuple(
            getattr(
                cgroup,
                "controllers",
                (),
            )
        )

        resource_id = (
            _cgroup_resource_id(
                host_id,
                version=version,
                controllers=controllers,
                path=cgroup_path,
            )
        )

        for value in getattr(
            cgroup,
            "pressure",
            (),
        ):
            resource = str(
                getattr(
                    value,
                    "resource",
                    "unknown",
                )
            )

            some = LinuxPressureSample(
                category="some",
                average_10=getattr(
                    value,
                    "some_average_10",
                    None,
                ),
                average_60=getattr(
                    value,
                    "some_average_60",
                    None,
                ),
                average_300=getattr(
                    value,
                    "some_average_300",
                    None,
                ),
                total_microseconds=(
                    getattr(
                        value,
                        "some_total_microseconds",
                        None,
                    )
                ),
            )

            full = LinuxPressureSample(
                category="full",
                average_10=getattr(
                    value,
                    "full_average_10",
                    None,
                ),
                average_60=getattr(
                    value,
                    "full_average_60",
                    None,
                ),
                average_300=getattr(
                    value,
                    "full_average_300",
                    None,
                ),
                total_microseconds=(
                    getattr(
                        value,
                        "full_total_microseconds",
                        None,
                    )
                ),
            )

            if all(
                item is None
                for item in (
                    some.average_10,
                    some.average_60,
                    some.average_300,
                    some.total_microseconds,
                )
            ):
                some = None

            if all(
                item is None
                for item in (
                    full.average_10,
                    full.average_60,
                    full.average_300,
                    full.total_microseconds,
                )
            ):
                full = None

            (
                level,
                evaluated_value,
                evaluated_category,
            ) = classify_pressure(
                some=some,
                full=full,
                thresholds=thresholds,
            )

            output.append(
                LinuxResourcePressure(
                    resource=resource,
                    some=some,
                    full=full,
                    level=level,
                    evaluated_value=(
                        evaluated_value
                    ),
                    evaluated_category=(
                        evaluated_category
                    ),
                    evaluated_interval=(
                        thresholds.evaluation_interval
                    ),
                    scope="cgroup",
                    resource_id=resource_id,
                    source_path=(
                        str(
                            getattr(
                                cgroup,
                                "hierarchy_mount",
                                "",
                            )
                        )
                        + cgroup_path
                        + "/"
                        + resource
                        + ".pressure"
                    ),
                    observed_at=observed_at,
                )
            )

    return tuple(output)


def _cgroup_resource_id(
    host_id: str,
    *,
    version: int,
    controllers: Sequence[str],
    path: str,
) -> str:
    """Build the same canonical ID used by cgroups.py."""

    material = "|".join(
        (
            str(version),
            ",".join(
                sorted(controllers)
            ),
            path,
        )
    )

    digest = __import__(
        "hashlib"
    ).sha256(
        material.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]

    return (
        f"{host_id}/cgroup/"
        f"{digest}"
    )


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def pressure_resource_id(
    host_id: str,
    resource: str,
) -> str:
    """Build host pressure resource ID."""

    return (
        f"{host_id}/pressure/"
        f"{resource}"
    )


def _pressure_state(
    level: LinuxPressureLevel,
) -> LinuxState:
    """Map pressure classification to generic state."""

    return {
        LinuxPressureLevel.NONE:
            LinuxState.ACTIVE,
        LinuxPressureLevel.LOW:
            LinuxState.ACTIVE,
        LinuxPressureLevel.MODERATE:
            LinuxState.DEGRADED,
        LinuxPressureLevel.HIGH:
            LinuxState.DEGRADED,
        LinuxPressureLevel.CRITICAL:
            LinuxState.FAILED,
        LinuxPressureLevel.UNKNOWN:
            LinuxState.UNKNOWN,
    }[level]


def _pressure_metrics(
    host_id: str,
    pressure: LinuxResourcePressure,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build metrics for one pressure resource."""

    resource_id = (
        pressure.resource_id
        or pressure_resource_id(
            host_id,
            pressure.resource,
        )
    )

    output: list[
        LinuxMetric
    ] = []

    for sample in (
        pressure.some,
        pressure.full,
    ):
        if sample is None:
            continue

        averages = (
            (
                "avg10",
                sample.average_10,
            ),
            (
                "avg60",
                sample.average_60,
            ),
            (
                "avg300",
                sample.average_300,
            ),
        )

        for interval, value in averages:
            if value is None:
                continue

            output.append(
                LinuxMetric(
                    resource_id=resource_id,
                    name=(
                        "system.pressure."
                        + pressure.resource
                    ),
                    value=value,
                    unit="%",
                    metric_type=(
                        LinuxMetricType.GAUGE
                    ),
                    timestamp=(
                        pressure.observed_at
                    ),
                    dimensions={
                        "pressure.scope": (
                            pressure.scope
                        ),
                        "pressure.category": (
                            sample.category
                        ),
                        "pressure.interval": (
                            interval
                        ),
                    },
                )
            )

        if (
            sample.total_microseconds
            is not None
        ):
            output.append(
                LinuxMetric(
                    resource_id=resource_id,
                    name=(
                        "system.pressure."
                        + pressure.resource
                        + ".stall_time"
                    ),
                    value=(
                        sample.total_microseconds
                        / 1_000_000
                    ),
                    unit="s",
                    metric_type=(
                        LinuxMetricType.COUNTER
                    ),
                    timestamp=(
                        pressure.observed_at
                    ),
                    dimensions={
                        "pressure.scope": (
                            pressure.scope
                        ),
                        "pressure.category": (
                            sample.category
                        ),
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Issue generation
# ---------------------------------------------------------------------------

def _pressure_issue(
    pressure: LinuxResourcePressure,
    *,
    observed_at: Any,
) -> LinuxCollectorIssue | None:
    """Build an issue for meaningful pressure."""

    severity = {
        LinuxPressureLevel.MODERATE:
            LinuxCollectorIssueSeverity.INFO,
        LinuxPressureLevel.HIGH:
            LinuxCollectorIssueSeverity.WARNING,
        LinuxPressureLevel.CRITICAL:
            LinuxCollectorIssueSeverity.ERROR,
    }.get(pressure.level)

    if severity is None:
        return None

    return LinuxCollectorIssue(
        domain=LinuxDomain.PRESSURE,
        code=(
            pressure.scope
            + "_"
            + pressure.resource
            + "_pressure_"
            + pressure.level.value
        ),
        message=(
            f"{pressure.scope.capitalize()} "
            f"{pressure.resource} pressure is "
            f"{pressure.level.value}"
            + (
                f" at {pressure.evaluated_value:.2f}% "
                f"{pressure.evaluated_category} "
                f"{pressure.evaluated_interval}."
                if (
                    pressure.evaluated_value
                    is not None
                    and pressure.evaluated_category
                    is not None
                )
                else "."
            )
        ),
        severity=severity,
        observed_at=observed_at,
        attributes={
            "pressure.scope": (
                pressure.scope
            ),
            "pressure.resource": (
                pressure.resource
            ),
            "pressure.level": (
                pressure.level.value
            ),
            "pressure.category": (
                pressure.evaluated_category
            ),
            "pressure.interval": (
                pressure.evaluated_interval
            ),
            "pressure.value": (
                pressure.evaluated_value
            ),
            "resource_id": (
                pressure.resource_id
            ),
        },
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_pressure_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    thresholds: LinuxPressureThresholds | None = None,
    cgroups: Sequence[Any] = (),
    include_cgroup_pressure: bool = True,
) -> LinuxPressureCollection:
    """Collect host and optional per-cgroup pressure."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    thresholds = (
        thresholds
        or LinuxPressureThresholds()
    )

    host_pressure, read_issues = (
        collect_host_pressure(
            thresholds=thresholds,
            observed_at=observed_at,
        )
    )

    cgroup_pressure = (
        pressure_from_cgroups(
            cgroups,
            host_id=identity.host_id,
            thresholds=thresholds,
            observed_at=observed_at,
        )
        if (
            include_cgroup_pressure
            and cgroups
        )
        else ()
    )

    pressure = (
        *host_pressure,
        *cgroup_pressure,
    )

    resources: list[
        LinuxResource
    ] = []

    metrics: list[
        LinuxMetric
    ] = []

    issues: list[
        LinuxCollectorIssue
    ] = list(read_issues)

    for value in pressure:
        target_id = (
            value.resource_id
            or pressure_resource_id(
                identity.host_id,
                value.resource,
            )
        )

        if value.scope == "host":
            resources.append(
                LinuxResource(
                    resource_id=target_id,
                    kind=(
                        LinuxResourceKind.PRESSURE
                    ),
                    name=(
                        value.resource
                        + " pressure"
                    ),
                    state=_pressure_state(
                        value.level
                    ),
                    observed_at=observed_at,
                    parent_resource_id=(
                        identity.host_id
                    ),
                    attributes={
                        "resource": (
                            value.resource
                        ),
                        "scope": value.scope,
                        "level": (
                            value.level.value
                        ),
                        "evaluated_value": (
                            value.evaluated_value
                        ),
                        "evaluated_category": (
                            value.evaluated_category
                        ),
                        "evaluated_interval": (
                            value.evaluated_interval
                        ),
                        "source_path": (
                            value.source_path
                        ),
                        "some": (
                            _sample_attributes(
                                value.some
                            )
                        ),
                        "full": (
                            _sample_attributes(
                                value.full
                            )
                        ),
                    },
                    labels={
                        "pressure.resource": (
                            value.resource
                        ),
                        "pressure.scope": (
                            value.scope
                        ),
                        "pressure.level": (
                            value.level.value
                        ),
                    },
                )
            )

        metrics.extend(
            _pressure_metrics(
                identity.host_id,
                value,
            )
        )

        issue = _pressure_issue(
            value,
            observed_at=observed_at,
        )

        if issue is not None:
            issues.append(issue)

    level_counts = Counter(
        value.level.value
        for value in pressure
    )

    host_level_counts = Counter(
        value.level.value
        for value in host_pressure
    )

    cgroup_level_counts = Counter(
        value.level.value
        for value in cgroup_pressure
    )

    critical_count = level_counts.get(
        LinuxPressureLevel.CRITICAL.value,
        0,
    )

    high_count = level_counts.get(
        LinuxPressureLevel.HIGH.value,
        0,
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.pressure.resources"
                ),
                value=float(
                    len(pressure)
                ),
                unit="{resource}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.pressure.high"
                ),
                value=float(
                    high_count
                ),
                unit="{resource}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.pressure.critical"
                ),
                value=float(
                    critical_count
                ),
                unit="{resource}",
                timestamp=observed_at,
            ),
        )
    )

    return LinuxPressureCollection(
        identity=identity,
        pressure=tuple(pressure),
        resources=tuple(resources),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "psi_available": bool(
                host_pressure
            ),
            "host_pressure_count": len(
                host_pressure
            ),
            "cgroup_pressure_count": len(
                cgroup_pressure
            ),
            "pressure_count": len(
                pressure
            ),
            "evaluation_interval": (
                thresholds.evaluation_interval
            ),
            "host_levels": dict(
                sorted(
                    host_level_counts.items()
                )
            ),
            "cgroup_levels": dict(
                sorted(
                    cgroup_level_counts.items()
                )
            ),
            "high_count": high_count,
            "critical_count": (
                critical_count
            ),
        },
    )


def _sample_attributes(
    sample: LinuxPressureSample | None,
) -> Mapping[str, Any] | None:
    """Convert one sample to resource attributes."""

    if sample is None:
        return None

    return MappingProxyType(
        {
            "average_10": (
                sample.average_10
            ),
            "average_60": (
                sample.average_60
            ),
            "average_300": (
                sample.average_300
            ),
            "total_microseconds": (
                sample.total_microseconds
            ),
        }
    )


def collect_pressure_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    thresholds: LinuxPressureThresholds | None = None,
    cgroups: Sequence[Any] = (),
    include_cgroup_pressure: bool = True,
) -> LinuxCollectionResult:
    """Collect pressure through the shared domain contract."""

    collected = collect_pressure_domain(
        identity=identity,
        thresholds=thresholds,
        cgroups=cgroups,
        include_cgroup_pressure=(
            include_cgroup_pressure
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.PRESSURE,
        resources=collected.resources,
        metrics=collected.metrics,
        issues=collected.issues,
        attributes={
            "host_id": (
                collected.identity.host_id
            ),
            **dict(
                collected.attributes
            ),
        },
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "LinuxPressureCollection",
    "LinuxPressureLevel",
    "LinuxPressureSample",
    "LinuxPressureThresholds",
    "LinuxResourcePressure",
    "classify_pressure",
    "collect_host_pressure",
    "collect_pressure_domain",
    "collect_pressure_result",
    "parse_pressure_file",
    "parse_pressure_sample",
    "pressure_from_cgroups",
    "pressure_resource_id",
]
