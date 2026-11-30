"""
Linux operational journal and log collector.

Primary source:

- systemd-journald through journalctl JSON output

Fallback sources:

- /var/log/syslog
- /var/log/messages
- /var/log/kern.log

Coverage:

- timestamp
- message
- normalized severity
- syslog facility
- syslog identifier
- PID / UID / GID
- executable and command name
- systemd unit and user unit
- boot ID
- invocation ID
- transport
- hostname
- machine ID
- kernel device/subsystem fields
- journal cursor
- selected structured application fields

Security boundary:

Log messages are operational evidence and are therefore retained, but likely
credential values are redacted surgically.

The collector does not intentionally collect:

- environment values
- private keys
- authentication tokens
- password values
- arbitrary binary journal fields

Binary fields and oversized values are omitted.

No log file is modified, rotated, truncated, or deleted.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxLogRecord,
    LinuxLogSeverity,
    LinuxMetric,
    utc_now,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)


# ---------------------------------------------------------------------------
# Paths and limits
# ---------------------------------------------------------------------------

FALLBACK_LOG_FILES = (
    Path("/var/log/syslog"),
    Path("/var/log/messages"),
    Path("/var/log/kern.log"),
)

DEFAULT_LOOKBACK = timedelta(
    hours=24
)

DEFAULT_MAX_RECORDS = 50_000

MAX_RECORDS = 1_000_000
MAX_MESSAGE_BYTES = 256 * 1024
MAX_FIELD_BYTES = 64 * 1024
MAX_COMMAND_OUTPUT_BYTES = 512 * 1024 * 1024

JOURNALCTL_TIMEOUT_SECONDS = 90.0


# ---------------------------------------------------------------------------
# Journal priorities
# ---------------------------------------------------------------------------

_PRIORITY_TO_SEVERITY = MappingProxyType(
    {
        0: LinuxLogSeverity.EMERGENCY,
        1: LinuxLogSeverity.ALERT,
        2: LinuxLogSeverity.CRITICAL,
        3: LinuxLogSeverity.ERROR,
        4: LinuxLogSeverity.WARNING,
        5: LinuxLogSeverity.NOTICE,
        6: LinuxLogSeverity.INFO,
        7: LinuxLogSeverity.DEBUG,
    }
)


# ---------------------------------------------------------------------------
# Safe structured fields
# ---------------------------------------------------------------------------

_SAFE_FIELDS = frozenset(
    {
        "_TRANSPORT",
        "_COMM",
        "_EXE",
        "_CMDLINE",
        "_SYSTEMD_UNIT",
        "_SYSTEMD_USER_UNIT",
        "_SYSTEMD_SLICE",
        "_SYSTEMD_CGROUP",
        "_SYSTEMD_INVOCATION_ID",
        "_BOOT_ID",
        "_MACHINE_ID",
        "_HOSTNAME",
        "_KERNEL_DEVICE",
        "_KERNEL_SUBSYSTEM",
        "SYSLOG_FACILITY",
        "SYSLOG_IDENTIFIER",
        "CODE_FILE",
        "CODE_LINE",
        "CODE_FUNC",
        "ERRNO",
        "MESSAGE_ID",
        "UNIT",
        "USER_UNIT",
        "OBJECT_PID",
        "RESULT",
    }
)


# ---------------------------------------------------------------------------
# Secret redaction
# ---------------------------------------------------------------------------

_SECRET_ASSIGNMENT = re.compile(
    r"""(?ix)
    (
        (?:password|passwd|pwd|passphrase|
           secret|token|credential|
           access[_-]?key|secret[_-]?key|
           private[_-]?key|client[_-]?secret|
           authorization|auth[_-]?token|
           api[_-]?key|session[_-]?key|
           connection[_-]?string)
        \s*
        (?:
            =|:|\s
        )
        \s*
    )
    (
        ["']?
        [^\s,;]+
        ["']?
    )
    """
)

_AUTHORIZATION_HEADER = re.compile(
    r"""(?ix)
    (
        authorization
        \s*:\s*
        (?:bearer|basic)
        \s+
    )
    [A-Za-z0-9._~+/=-]+
    """
)

_URI_CREDENTIAL = re.compile(
    r"""(?ix)
    (
        [a-z][a-z0-9+.-]*://
        [^:/@\s]+
        :
    )
    [^@\s/]+
    (@)
    """
)

_AWS_ACCESS_KEY = re.compile(
    r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"
)

_PRIVATE_KEY_MARKER = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----"
)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxJournalConfig:
    """Journal collection configuration."""

    lookback: timedelta = (
        DEFAULT_LOOKBACK
    )

    max_records: int = (
        DEFAULT_MAX_RECORDS
    )

    minimum_priority: int = 7

    units: tuple[str, ...] = ()

    current_boot_only: bool = False

    include_fallback_logs: bool = True

    def __post_init__(self) -> None:
        if self.lookback.total_seconds() <= 0:
            raise ValueError(
                "lookback must be positive"
            )

        if not (
            1 <= self.max_records
            <= MAX_RECORDS
        ):
            raise ValueError(
                "max_records is outside allowed range"
            )

        if not (
            0 <= self.minimum_priority <= 7
        ):
            raise ValueError(
                "minimum_priority must be between 0 and 7"
            )

        object.__setattr__(
            self,
            "units",
            tuple(
                dict.fromkeys(
                    unit.strip()
                    for unit
                    in self.units
                    if unit.strip()
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxJournalCollection:
    """Detailed journal-domain collection."""

    identity: LinuxSystemIdentity

    logs: tuple[
        LinuxLogRecord,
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
            "logs",
            "metrics",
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
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _optional_text(
    value: Any,
    *,
    maximum_bytes: int = MAX_FIELD_BYTES,
) -> str | None:
    """Normalize a bounded textual journal field."""

    if value is None:
        return None

    if isinstance(
        value,
        (
            list,
            dict,
        ),
    ):
        try:
            text = json.dumps(
                value,
                sort_keys=True,
            )
        except (
            TypeError,
            ValueError,
        ):
            return None
    else:
        text = str(value)

    encoded = text.encode(
        "utf-8",
        errors="replace",
    )

    if len(encoded) > maximum_bytes:
        encoded = encoded[
            :maximum_bytes
        ]

    text = encoded.decode(
        "utf-8",
        errors="replace",
    ).strip()

    return text if text else None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            10,
        )
    except ValueError:
        return None


def redact_log_message(
    value: Any,
) -> str:
    """Redact likely credential material while preserving diagnostics."""

    message = (
        _optional_text(
            value,
            maximum_bytes=(
                MAX_MESSAGE_BYTES
            ),
        )
        or ""
    )

    message = (
        _AUTHORIZATION_HEADER.sub(
            r"\1[REDACTED]",
            message,
        )
    )

    message = (
        _SECRET_ASSIGNMENT.sub(
            r"\1[REDACTED]",
            message,
        )
    )

    message = (
        _URI_CREDENTIAL.sub(
            r"\1[REDACTED]\2",
            message,
        )
    )

    message = (
        _AWS_ACCESS_KEY.sub(
            "[REDACTED_AWS_ACCESS_KEY]",
            message,
        )
    )

    message = (
        _PRIVATE_KEY_MARKER.sub(
            "-----BEGIN [REDACTED] PRIVATE KEY-----",
            message,
        )
    )

    return message


def _sanitize_field(
    key: str,
    value: Any,
) -> str | None:
    """Sanitize one additional journal field."""

    text = _optional_text(value)

    if text is None:
        return None

    if key in {
        "_CMDLINE",
    }:
        return redact_log_message(
            text
        )

    return text


def _priority_to_severity(
    value: Any,
) -> LinuxLogSeverity:
    """Normalize journal/syslog priority."""

    priority = _safe_int(value)

    return _PRIORITY_TO_SEVERITY.get(
        priority,
        LinuxLogSeverity.UNKNOWN,
    )


def _journal_timestamp(
    value: Any,
) -> datetime | None:
    """Parse journald microseconds-since-epoch."""

    numeric = _safe_int(value)

    if (
        numeric is None
        or numeric <= 0
    ):
        return None

    try:
        return datetime.fromtimestamp(
            numeric / 1_000_000,
            tz=timezone.utc,
        )
    except (
        OSError,
        OverflowError,
        ValueError,
    ):
        return None


# ---------------------------------------------------------------------------
# Journal JSON parsing
# ---------------------------------------------------------------------------

def journal_record_from_json(
    value: Mapping[str, Any],
    *,
    observed_at: datetime | None = None,
) -> LinuxLogRecord | None:
    """Convert one journalctl JSON object."""

    observed_at = (
        observed_at
        or utc_now()
    )

    timestamp = (
        _journal_timestamp(
            value.get(
                "__REALTIME_TIMESTAMP"
            )
        )
        or observed_at
    )

    message = redact_log_message(
        value.get("MESSAGE")
    )

    # Keep empty messages only when useful structured metadata exists.
    if (
        not message
        and not value.get(
            "MESSAGE_ID"
        )
    ):
        return None

    attributes: dict[
        str,
        Any,
    ] = {}

    for key in _SAFE_FIELDS:
        selected = _sanitize_field(
            key,
            value.get(key),
        )

        if selected is not None:
            attributes[key] = (
                selected
            )

    priority = _safe_int(
        value.get("PRIORITY")
    )

    if priority is not None:
        attributes[
            "PRIORITY"
        ] = priority

    monotonic = _safe_int(
        value.get(
            "__MONOTONIC_TIMESTAMP"
        )
    )

    if monotonic is not None:
        attributes[
            "__MONOTONIC_TIMESTAMP"
        ] = monotonic

    return LinuxLogRecord(
        timestamp=timestamp,
        message=message,
        severity=(
            _priority_to_severity(
                value.get(
                    "PRIORITY"
                )
            )
        ),
        service=(
            _optional_text(
                value.get(
                    "_SYSTEMD_UNIT"
                )
                or value.get(
                    "_SYSTEMD_USER_UNIT"
                )
            )
        ),
        facility=_optional_text(
            value.get(
                "SYSLOG_FACILITY"
            )
        ),
        identifier=_optional_text(
            value.get(
                "SYSLOG_IDENTIFIER"
            )
            or value.get("_COMM")
        ),
        pid=(
            _safe_int(
                value.get(
                    "_PID"
                )
            )
        ),
        uid=(
            _safe_int(
                value.get(
                    "_UID"
                )
            )
        ),
        gid=(
            _safe_int(
                value.get(
                    "_GID"
                )
            )
        ),
        boot_id=_optional_text(
            value.get("_BOOT_ID")
        ),
        invocation_id=(
            _optional_text(
                value.get(
                    "_SYSTEMD_INVOCATION_ID"
                )
            )
        ),
        cursor=_optional_text(
            value.get("__CURSOR")
        ),
        attributes=attributes,
    )


def parse_journal_json_lines(
    text: str,
    *,
    observed_at: datetime | None = None,
    maximum_records: int = DEFAULT_MAX_RECORDS,
) -> tuple[
    LinuxLogRecord,
    ...
]:
    """Parse newline-delimited journalctl JSON."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxLogRecord
    ] = []

    for line in text.splitlines():
        if not line.strip():
            continue

        try:
            value = json.loads(
                line
            )
        except json.JSONDecodeError:
            continue

        if not isinstance(
            value,
            Mapping,
        ):
            continue

        record = (
            journal_record_from_json(
                value,
                observed_at=(
                    observed_at
                ),
            )
        )

        if record is None:
            continue

        output.append(record)

        if len(output) >= maximum_records:
            break

    return tuple(output)


# ---------------------------------------------------------------------------
# journalctl
# ---------------------------------------------------------------------------

def journalctl_available() -> bool:
    """Return whether journalctl is available."""

    return (
        shutil.which(
            "journalctl"
        )
        is not None
    )


def _journalctl_since(
    *,
    observed_at: datetime,
    lookback: timedelta,
) -> str:
    """Build journalctl --since timestamp."""

    since = (
        observed_at
        - lookback
    )

    return since.strftime(
        "%Y-%m-%d %H:%M:%S UTC"
    )


def collect_journalctl(
    *,
    config: LinuxJournalConfig,
    observed_at: datetime | None = None,
) -> tuple[
    tuple[
        LinuxLogRecord,
        ...
    ],
    LinuxCollectorIssue | None,
]:
    """Collect bounded journald records."""

    observed_at = (
        observed_at
        or utc_now()
    )

    executable = shutil.which(
        "journalctl"
    )

    if executable is None:
        return (
            (),
            LinuxCollectorIssue(
                domain=LinuxDomain.LOG,
                code=(
                    "journalctl_unavailable"
                ),
                message=(
                    "journalctl is unavailable."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            ),
        )

    arguments: list[str] = [
        executable,
        "--no-pager",
        "--output=json",
        "--utc",
        "--since",
        _journalctl_since(
            observed_at=observed_at,
            lookback=(
                config.lookback
            ),
        ),
        "--priority",
        (
            "0.."
            + str(
                config.minimum_priority
            )
        ),
        "--lines",
        str(
            config.max_records
        ),
    ]

    if config.current_boot_only:
        arguments.append(
            "--boot"
        )

    for unit in config.units:
        arguments.extend(
            (
                "--unit",
                unit,
            )
        )

    try:
        completed = subprocess.run(
            tuple(arguments),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            timeout=(
                JOURNALCTL_TIMEOUT_SECONDS
            ),
            env={
                "PATH": os.environ.get(
                    "PATH",
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
                "SYSTEMD_COLORS": "0",
                "SYSTEMD_PAGER": "",
            },
        )

    except subprocess.TimeoutExpired:
        return (
            (),
            LinuxCollectorIssue(
                domain=LinuxDomain.LOG,
                code="journalctl_timeout",
                message=(
                    "journalctl exceeded the "
                    "collection timeout."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
            ),
        )

    except OSError as exc:
        return (
            (),
            LinuxCollectorIssue(
                domain=LinuxDomain.LOG,
                code="journalctl_error",
                message=(
                    "journalctl could not be "
                    f"executed: {type(exc).__name__}."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
            ),
        )

    output = completed.stdout[
        :MAX_COMMAND_OUTPUT_BYTES
    ].decode(
        "utf-8",
        errors="replace",
    )

    records = (
        parse_journal_json_lines(
            output,
            observed_at=(
                observed_at
            ),
            maximum_records=(
                config.max_records
            ),
        )
    )

    if completed.returncode == 0:
        return (
            records,
            None,
        )

    stderr = completed.stderr.decode(
        "utf-8",
        errors="replace",
    )

    return (
        records,
        LinuxCollectorIssue(
            domain=LinuxDomain.LOG,
            code=(
                "journalctl_partial_failure"
            ),
            message=(
                "journalctl returned a non-zero "
                "status; available records were "
                "retained."
            ),
            severity=(
                LinuxCollectorIssueSeverity.INFO
            ),
            observed_at=observed_at,
            attributes={
                "return_code": (
                    completed.returncode
                ),
                "stderr": (
                    redact_log_message(
                        stderr
                    )[:4096]
                ),
            },
        ),
    )


# ---------------------------------------------------------------------------
# Traditional text-log fallback
# ---------------------------------------------------------------------------

_SYSLOG_LINE = re.compile(
    r"""^
    (?P<timestamp>
        [A-Z][a-z]{2}\s+
        \d{1,2}\s+
        \d{2}:\d{2}:\d{2}
    )
    \s+
    (?P<hostname>\S+)
    \s+
    (?P<identifier>[^\s:]+)
    (?:
        \[(?P<pid>\d+)\]
    )?
    :
    \s*
    (?P<message>.*)
    $
    """,
    re.VERBOSE,
)


def _syslog_timestamp(
    value: str,
    *,
    observed_at: datetime,
) -> datetime | None:
    """Parse classic syslog timestamps."""

    try:
        parsed = datetime.strptime(
            (
                str(
                    observed_at.year
                )
                + " "
                + value
            ),
            "%Y %b %d %H:%M:%S",
        )

        parsed = parsed.replace(
            tzinfo=timezone.utc
        )

    except ValueError:
        return None

    # Logs from late December read in early January may belong to the
    # preceding year.
    if (
        parsed
        - observed_at
    ) > timedelta(
        days=30
    ):
        parsed = parsed.replace(
            year=(
                parsed.year
                - 1
            )
        )

    return parsed


def parse_syslog_line(
    line: str,
    *,
    observed_at: datetime | None = None,
    source: str | None = None,
) -> LinuxLogRecord | None:
    """Parse a traditional syslog line."""

    observed_at = (
        observed_at
        or utc_now()
    )

    match = _SYSLOG_LINE.match(
        line.strip()
    )

    if match is None:
        # Keep otherwise useful unstructured lines.
        message = redact_log_message(
            line
        )

        if not message:
            return None

        return LinuxLogRecord(
            timestamp=observed_at,
            message=message,
            attributes={
                "source": source,
                "parser": (
                    "unstructured"
                ),
            },
        )

    timestamp = (
        _syslog_timestamp(
            match.group(
                "timestamp"
            ),
            observed_at=(
                observed_at
            ),
        )
        or observed_at
    )

    return LinuxLogRecord(
        timestamp=timestamp,
        message=(
            redact_log_message(
                match.group(
                    "message"
                )
            )
        ),
        severity=(
            LinuxLogSeverity.UNKNOWN
        ),
        identifier=(
            match.group(
                "identifier"
            )
        ),
        pid=(
            _safe_int(
                match.group("pid")
            )
        ),
        attributes={
            "hostname": (
                match.group(
                    "hostname"
                )
            ),
            "source": source,
            "parser": "syslog",
        },
    )


def _tail_lines(
    path: Path,
    *,
    maximum_lines: int,
    maximum_bytes: int,
) -> tuple[str, ...]:
    """
    Return a bounded tail of a text log without loading an unlimited file.

    This is intentionally simple because fallback logs are only used when
    journald is unavailable.
    """

    try:
        size = path.stat().st_size

        with path.open(
            "rb"
        ) as stream:
            offset = max(
                0,
                size
                - maximum_bytes,
            )

            stream.seek(offset)

            content = stream.read(
                maximum_bytes
            )

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return ()

    text = content.decode(
        "utf-8",
        errors="replace",
    )

    lines = text.splitlines()

    if offset > 0 and lines:
        # First line may have started before our bounded read.
        lines = lines[1:]

    return tuple(
        lines[
            -maximum_lines:
        ]
    )


def collect_fallback_logs(
    *,
    config: LinuxJournalConfig,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxLogRecord,
    ...
]:
    """Collect bounded traditional system logs."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxLogRecord
    ] = []

    remaining = (
        config.max_records
    )

    existing = [
        path
        for path
        in FALLBACK_LOG_FILES
        if path.is_file()
    ]

    if not existing:
        return ()

    per_file = max(
        1,
        config.max_records
        // len(existing),
    )

    for path in existing:
        lines = _tail_lines(
            path,
            maximum_lines=(
                min(
                    per_file,
                    remaining,
                )
            ),
            maximum_bytes=(
                MAX_COMMAND_OUTPUT_BYTES
                // max(
                    1,
                    len(existing),
                )
            ),
        )

        for line in lines:
            record = parse_syslog_line(
                line,
                observed_at=(
                    observed_at
                ),
                source=str(path),
            )

            if record is None:
                continue

            if (
                observed_at
                - record.timestamp
                > config.lookback
            ):
                continue

            output.append(record)

            if len(
                output
            ) >= config.max_records:
                return tuple(output)

        remaining = (
            config.max_records
            - len(output)
        )

        if remaining <= 0:
            break

    output.sort(
        key=lambda item: (
            item.timestamp,
            item.cursor or "",
        )
    )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _journal_metrics(
    host_id: str,
    records: Sequence[
        LinuxLogRecord
    ],
    *,
    observed_at: datetime,
) -> tuple[
    LinuxMetric,
    ...
]:
    """Build log-volume metrics."""

    severity_counts = Counter(
        record.severity.value
        for record
        in records
    )

    service_counts = Counter(
        record.service
        for record
        in records
        if record.service
    )

    output: list[
        LinuxMetric
    ] = [
        LinuxMetric(
            resource_id=host_id,
            name="system.logs.records",
            value=float(
                len(records)
            ),
            unit="{record}",
            timestamp=observed_at,
        ),
    ]

    for severity, count in sorted(
        severity_counts.items()
    ):
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=(
                    "system.logs.by_severity"
                ),
                value=float(count),
                unit="{record}",
                timestamp=observed_at,
                dimensions={
                    "log.severity": (
                        severity
                    ),
                },
            )
        )

    for service, count in (
        service_counts.most_common(
            1000
        )
    ):
        output.append(
            LinuxMetric(
                resource_id=host_id,
                name=(
                    "system.logs.by_service"
                ),
                value=float(count),
                unit="{record}",
                timestamp=observed_at,
                dimensions={
                    "service.name": (
                        service
                    ),
                },
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_journal_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    config: LinuxJournalConfig | None = None,
) -> LinuxJournalCollection:
    """Collect Linux operational logs."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    config = (
        config
        or LinuxJournalConfig()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    source = "journalctl"

    records, journal_issue = (
        collect_journalctl(
            config=config,
            observed_at=observed_at,
        )
    )

    if journal_issue is not None:
        issues.append(
            journal_issue
        )

    if (
        not records
        and config.include_fallback_logs
    ):
        fallback = collect_fallback_logs(
            config=config,
            observed_at=observed_at,
        )

        if fallback:
            records = fallback
            source = "traditional_logs"

    if not records:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.LOG,
                code="logs_unavailable",
                message=(
                    "No Linux operational log "
                    "records could be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    records = tuple(
        sorted(
            records,
            key=lambda item: (
                item.timestamp,
                item.cursor or "",
            ),
        )
    )[
        :config.max_records
    ]

    metrics = _journal_metrics(
        identity.host_id,
        records,
        observed_at=observed_at,
    )

    severity_counts = Counter(
        record.severity.value
        for record
        in records
    )

    service_count = len(
        {
            record.service
            for record
            in records
            if record.service
        }
    )

    boot_ids = tuple(
        sorted(
            {
                record.boot_id
                for record
                in records
                if record.boot_id
            }
        )
    )

    return LinuxJournalCollection(
        identity=identity,
        logs=records,
        metrics=metrics,
        issues=tuple(issues),
        attributes={
            "source": source,
            "record_count": len(
                records
            ),
            "service_count": (
                service_count
            ),
            "severity_counts": dict(
                sorted(
                    severity_counts.items()
                )
            ),
            "boot_ids": boot_ids,
            "lookback_seconds": (
                config.lookback.total_seconds()
            ),
            "max_records": (
                config.max_records
            ),
            "minimum_priority": (
                config.minimum_priority
            ),
            "units": config.units,
            "current_boot_only": (
                config.current_boot_only
            ),
        },
    )


def collect_journal_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    config: LinuxJournalConfig | None = None,
) -> LinuxCollectionResult:
    """Collect logs through the shared domain contract."""

    collected = collect_journal_domain(
        identity=identity,
        config=config,
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.LOG,
        logs=collected.logs,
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
    "LinuxJournalCollection",
    "LinuxJournalConfig",
    "collect_fallback_logs",
    "collect_journal_domain",
    "collect_journal_result",
    "collect_journalctl",
    "journal_record_from_json",
    "journalctl_available",
    "parse_journal_json_lines",
    "parse_syslog_line",
    "redact_log_message",
]
