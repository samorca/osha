"""
Linux installed-package inventory collector.

Supported package ecosystems:

- Debian and Ubuntu:
  - /var/lib/dpkg/status
  - dpkg-query enrichment
- RPM-based distributions:
  - rpm query database through the rpm command
- Alpine Linux:
  - /lib/apk/db/installed
- Snap:
  - snap list
- Flatpak:
  - flatpak list --system
  - flatpak list --user

Collected package information includes:

- package name
- epoch, version, and release
- architecture
- package manager/ecosystem
- installation status
- source package
- vendor, maintainer, and packager
- package summary and homepage
- installed size
- installation time where available
- package database provenance
- package scope, such as system or user
- kernel-package classification
- package resources and host relationships
- inventory metrics by ecosystem and architecture

Security boundary:

This collector inventories package metadata only.

It does not:

- install, update, remove, or verify packages
- contact software repositories
- download package indexes
- read repository credentials
- retain proxy credentials or tokens
- inspect package payload files
- execute package-maintainer scripts

All external commands are read-only and run with bounded output and timeout.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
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
    LinuxRelationship,
    LinuxRelationshipType,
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

DPKG_STATUS = Path("/var/lib/dpkg/status")
APK_INSTALLED = Path("/lib/apk/db/installed")

MAX_DATABASE_BYTES = 512 * 1024 * 1024
MAX_COMMAND_OUTPUT_BYTES = 512 * 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 120.0
MAX_PACKAGES = 2_000_000
MAX_TEXT_LENGTH = 16 * 1024

_RECORD_SEPARATOR = "\x1e"
_FIELD_SEPARATOR = "\x1f"


# ---------------------------------------------------------------------------
# Package ecosystem
# ---------------------------------------------------------------------------

class LinuxPackageManager(StrEnum):
    """Supported Linux package ecosystems."""

    DPKG = "dpkg"
    RPM = "rpm"
    APK = "apk"
    SNAP = "snap"
    FLATPAK = "flatpak"
    UNKNOWN = "unknown"


class LinuxPackageScope(StrEnum):
    """Package installation scope."""

    SYSTEM = "system"
    USER = "user"
    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxPackage:
    """One installed package."""

    name: str
    version: str
    manager: LinuxPackageManager

    architecture: str | None = None
    epoch: str | None = None
    release: str | None = None

    status: str = "installed"
    scope: LinuxPackageScope = (
        LinuxPackageScope.SYSTEM
    )

    source_package: str | None = None
    vendor: str | None = None
    maintainer: str | None = None
    packager: str | None = None

    summary: str | None = None
    description: str | None = None
    homepage: str | None = None
    license: str | None = None

    installed_size_bytes: int | None = None
    installed_at: datetime | None = None

    package_path: str | None = None
    database_path: str | None = None

    kernel_package: bool = False

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        if not self.name.strip():
            raise ValueError(
                "package name must not be empty"
            )

        if not self.version.strip():
            raise ValueError(
                "package version must not be empty"
            )

        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(self.attributes)
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxPackagesCollection:
    """Detailed package-domain collection."""

    identity: LinuxSystemIdentity

    packages: tuple[
        LinuxPackage,
        ...
    ] = ()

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

    issues: tuple[
        LinuxCollectorIssue,
        ...
    ] = ()

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "packages",
            "resources",
            "relationships",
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
# Helpers
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_DATABASE_BYTES,
) -> str | None:
    """Read one bounded package database."""

    try:
        with path.open("rb") as stream:
            content = stream.read(
                maximum_bytes + 1
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None

    return content[
        :maximum_bytes
    ].decode(
        "utf-8",
        errors="replace",
    )


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = " ".join(
        str(value).split()
    ).strip()

    if not text:
        return None

    return text[:MAX_TEXT_LENGTH]


def _safe_int(
    value: Any,
) -> int | None:
    """Parse optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            10,
        )

    except ValueError:
        return None


def _timestamp_from_epoch(
    value: Any,
) -> datetime | None:
    """Convert epoch seconds to UTC."""

    timestamp = _safe_int(value)

    if (
        timestamp is None
        or timestamp <= 0
    ):
        return None

    try:
        return datetime.fromtimestamp(
            timestamp,
            tz=timezone.utc,
        )

    except (
        OSError,
        OverflowError,
        ValueError,
    ):
        return None


def _digest(
    value: str,
) -> str:
    """Return short deterministic digest."""

    return hashlib.sha256(
        value.encode(
            "utf-8",
            errors="replace",
        )
    ).hexdigest()[:32]


def package_resource_id(
    host_id: str,
    package: LinuxPackage,
) -> str:
    """Build stable package resource ID."""

    material = "|".join(
        (
            package.manager.value,
            package.scope.value,
            package.name,
            package.epoch or "",
            package.version,
            package.release or "",
            package.architecture or "",
        )
    )

    return (
        f"{host_id}/package/"
        f"{_digest(material)}"
    )


def _run_command(
    arguments: Sequence[str],
    *,
    timeout: float = COMMAND_TIMEOUT_SECONDS,
) -> tuple[int, str]:
    """Run one bounded read-only command."""

    executable = shutil.which(
        arguments[0]
    )

    if executable is None:
        return (
            127,
            "",
        )

    try:
        completed = subprocess.run(
            (
                executable,
                *arguments[1:],
            ),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=timeout,
            env={
                "PATH": os.environ.get(
                    "PATH",
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
                "SNAPD_DEBUG": "0",
            },
        )

    except subprocess.TimeoutExpired:
        return (
            124,
            "",
        )

    except OSError:
        return (
            126,
            "",
        )

    return (
        completed.returncode,
        completed.stdout[
            :MAX_COMMAND_OUTPUT_BYTES
        ].decode(
            "utf-8",
            errors="replace",
        ),
    )


def _is_kernel_package(
    name: str,
    *,
    manager: LinuxPackageManager,
) -> bool:
    """Classify common kernel package names."""

    normalized = name.lower()

    common_patterns = (
        "linux-image",
        "linux-headers",
        "linux-modules",
        "linux-kernel",
        "kernel",
        "kernel-core",
        "kernel-devel",
        "kernel-headers",
        "kernel-modules",
        "kernel-lts",
        "kernel-hardened",
        "linux-lts",
        "linux-hardened",
        "linux-virt",
        "linux-generic",
    )

    if manager == LinuxPackageManager.RPM:
        return (
            normalized == "kernel"
            or normalized.startswith(
                "kernel-"
            )
        )

    return any(
        normalized == pattern
        or normalized.startswith(
            pattern + "-"
        )
        for pattern in common_patterns
    )


# ---------------------------------------------------------------------------
# Debian control-file parsing
# ---------------------------------------------------------------------------

def parse_debian_control_records(
    text: str,
) -> tuple[
    Mapping[str, str],
    ...
]:
    """Parse Debian control-format paragraphs."""

    records: list[
        Mapping[str, str]
    ] = []

    current: dict[str, str] = {}
    last_key: str | None = None

    def commit() -> None:
        nonlocal current
        nonlocal last_key

        if current:
            records.append(
                MappingProxyType(
                    dict(current)
                )
            )

        current = {}
        last_key = None

    for raw_line in text.splitlines():
        if not raw_line.strip():
            commit()
            continue

        if (
            raw_line.startswith(
                (
                    " ",
                    "\t",
                )
            )
            and last_key is not None
        ):
            continuation = (
                raw_line.strip()
            )

            if continuation == ".":
                continuation = ""

            current[last_key] = (
                current[last_key]
                + "\n"
                + continuation
            )[:MAX_TEXT_LENGTH]

            continue

        if ":" not in raw_line:
            continue

        key, value = raw_line.split(
            ":",
            1,
        )

        key = key.strip()
        value = value.strip()

        if not key:
            continue

        current[key] = value[
            :MAX_TEXT_LENGTH
        ]
        last_key = key

    commit()

    return tuple(records)


def _split_debian_version(
    version: str,
) -> tuple[
    str | None,
    str,
]:
    """Split Debian epoch from version."""

    if ":" not in version:
        return (
            None,
            version,
        )

    epoch, remainder = version.split(
        ":",
        1,
    )

    return (
        epoch or None,
        remainder,
    )


def packages_from_dpkg_status(
    text: str,
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Convert dpkg status records into installed packages."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxPackage
    ] = []

    for record in parse_debian_control_records(
        text
    ):
        name = _optional_text(
            record.get("Package")
        )

        version_value = _optional_text(
            record.get("Version")
        )

        status = (
            _optional_text(
                record.get("Status")
            )
            or "unknown"
        )

        if (
            name is None
            or version_value is None
        ):
            continue

        # dpkg's installed state is "install ok installed".
        if not status.endswith(
            " installed"
        ):
            continue

        epoch, version = (
            _split_debian_version(
                version_value
            )
        )

        installed_size_kib = _safe_int(
            record.get(
                "Installed-Size"
            )
        )

        description = (
            record.get("Description")
            or ""
        )

        summary, _, detailed = (
            description.partition("\n")
        )

        source = _optional_text(
            record.get("Source")
        )

        if (
            source is not None
            and " " in source
        ):
            source = source.split(
                " ",
                1,
            )[0]

        output.append(
            LinuxPackage(
                name=name,
                version=version,
                manager=(
                    LinuxPackageManager.DPKG
                ),
                architecture=_optional_text(
                    record.get(
                        "Architecture"
                    )
                ),
                epoch=epoch,
                status=status,
                source_package=source,
                maintainer=_optional_text(
                    record.get(
                        "Maintainer"
                    )
                ),
                summary=_optional_text(
                    summary
                ),
                description=_optional_text(
                    detailed
                ),
                homepage=_optional_text(
                    record.get("Homepage")
                ),
                installed_size_bytes=(
                    installed_size_kib
                    * 1024
                    if installed_size_kib
                    is not None
                    else None
                ),
                database_path=str(
                    DPKG_STATUS
                ),
                kernel_package=(
                    _is_kernel_package(
                        name,
                        manager=(
                            LinuxPackageManager.DPKG
                        ),
                    )
                ),
                attributes={
                    "multi_arch": (
                        _optional_text(
                            record.get(
                                "Multi-Arch"
                            )
                        )
                    ),
                    "priority": (
                        _optional_text(
                            record.get(
                                "Priority"
                            )
                        )
                    ),
                    "section": (
                        _optional_text(
                            record.get(
                                "Section"
                            )
                        )
                    ),
                    "essential": (
                        (
                            record.get(
                                "Essential",
                                "",
                            ).lower()
                            == "yes"
                        )
                    ),
                },
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_PACKAGES:
            break

    return tuple(output)


def collect_dpkg_packages(
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Collect installed dpkg packages."""

    text = _read_text(
        DPKG_STATUS
    )

    if text is None:
        return ()

    return packages_from_dpkg_status(
        text,
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# RPM
# ---------------------------------------------------------------------------

_RPM_QUERY_FORMAT = (
    "%{NAME}"
    + _FIELD_SEPARATOR
    + "%{EPOCHNUM}"
    + _FIELD_SEPARATOR
    + "%{VERSION}"
    + _FIELD_SEPARATOR
    + "%{RELEASE}"
    + _FIELD_SEPARATOR
    + "%{ARCH}"
    + _FIELD_SEPARATOR
    + "%{VENDOR}"
    + _FIELD_SEPARATOR
    + "%{PACKAGER}"
    + _FIELD_SEPARATOR
    + "%{SUMMARY}"
    + _FIELD_SEPARATOR
    + "%{URL}"
    + _FIELD_SEPARATOR
    + "%{LICENSE}"
    + _FIELD_SEPARATOR
    + "%{SIZE}"
    + _FIELD_SEPARATOR
    + "%{INSTALLTIME}"
    + _FIELD_SEPARATOR
    + "%{SOURCERPM}"
    + _RECORD_SEPARATOR
)


def collect_rpm_packages(
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Collect installed RPM packages through the local RPM database."""

    observed_at = (
        observed_at
        or utc_now()
    )

    code, output = _run_command(
        (
            "rpm",
            "-qa",
            "--qf",
            _RPM_QUERY_FORMAT,
        )
    )

    if code != 0:
        return ()

    packages: list[
        LinuxPackage
    ] = []

    for raw_record in output.split(
        _RECORD_SEPARATOR
    ):
        if not raw_record:
            continue

        fields = raw_record.split(
            _FIELD_SEPARATOR
        )

        if len(fields) < 13:
            continue

        (
            name,
            epoch,
            version,
            release,
            architecture,
            vendor,
            packager,
            summary,
            homepage,
            license_name,
            installed_size,
            installed_at,
            source_rpm,
        ) = fields[:13]

        name = name.strip()
        version = version.strip()

        if (
            not name
            or not version
        ):
            continue

        normalized_epoch = (
            None
            if epoch.strip()
            in {
                "",
                "(none)",
                "0",
            }
            else epoch.strip()
        )

        source_package = (
            source_rpm.strip()
        )

        if source_package.endswith(
            ".src.rpm"
        ):
            source_package = (
                source_package[
                    :-8
                ]
            )

        packages.append(
            LinuxPackage(
                name=name,
                version=version,
                manager=(
                    LinuxPackageManager.RPM
                ),
                architecture=_optional_text(
                    architecture
                ),
                epoch=normalized_epoch,
                release=_optional_text(
                    release
                ),
                vendor=_optional_text(
                    vendor
                ),
                packager=_optional_text(
                    packager
                ),
                summary=_optional_text(
                    summary
                ),
                homepage=_optional_text(
                    homepage
                ),
                license=_optional_text(
                    license_name
                ),
                installed_size_bytes=(
                    _safe_int(
                        installed_size
                    )
                ),
                installed_at=(
                    _timestamp_from_epoch(
                        installed_at
                    )
                ),
                source_package=(
                    _optional_text(
                        source_package
                    )
                ),
                database_path=(
                    "rpmdb"
                ),
                kernel_package=(
                    _is_kernel_package(
                        name,
                        manager=(
                            LinuxPackageManager.RPM
                        ),
                    )
                ),
                observed_at=observed_at,
            )
        )

        if len(packages) >= MAX_PACKAGES:
            break

    return tuple(packages)


# ---------------------------------------------------------------------------
# Alpine APK
# ---------------------------------------------------------------------------

def parse_apk_records(
    text: str,
) -> tuple[
    Mapping[str, str],
    ...
]:
    """Parse Alpine installed-package database records."""

    records: list[
        Mapping[str, str]
    ] = []

    current: dict[str, str] = {}

    for line in text.splitlines():
        if not line:
            if current:
                records.append(
                    MappingProxyType(
                        dict(current)
                    )
                )
                current = {}
            continue

        if len(line) < 2 or line[1] != ":":
            continue

        key = line[0]
        value = line[2:]

        current[key] = value[
            :MAX_TEXT_LENGTH
        ]

    if current:
        records.append(
            MappingProxyType(
                dict(current)
            )
        )

    return tuple(records)


def packages_from_apk_database(
    text: str,
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Convert Alpine package database records."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxPackage
    ] = []

    for record in parse_apk_records(
        text
    ):
        name = _optional_text(
            record.get("P")
        )

        version_release = _optional_text(
            record.get("V")
        )

        if (
            name is None
            or version_release is None
        ):
            continue

        version = version_release
        release: str | None = None

        match = re.match(
            r"^(.*)-r(\d+)$",
            version_release,
        )

        if match is not None:
            version = match.group(1)
            release = "r" + match.group(2)

        installed_size = (
            _safe_int(
                record.get("I")
            )
        )

        output.append(
            LinuxPackage(
                name=name,
                version=version,
                release=release,
                manager=(
                    LinuxPackageManager.APK
                ),
                architecture=_optional_text(
                    record.get("A")
                ),
                source_package=_optional_text(
                    record.get("o")
                ),
                maintainer=_optional_text(
                    record.get("m")
                ),
                summary=_optional_text(
                    record.get("T")
                ),
                homepage=_optional_text(
                    record.get("U")
                ),
                license=_optional_text(
                    record.get("L")
                ),
                installed_size_bytes=(
                    installed_size
                ),
                database_path=str(
                    APK_INSTALLED
                ),
                kernel_package=(
                    _is_kernel_package(
                        name,
                        manager=(
                            LinuxPackageManager.APK
                        ),
                    )
                ),
                attributes={
                    "checksum": (
                        _optional_text(
                            record.get("C")
                        )
                    ),
                    "provider_priority": (
                        _safe_int(
                            record.get("k")
                        )
                    ),
                },
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_PACKAGES:
            break

    return tuple(output)


def collect_apk_packages(
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Collect Alpine installed packages."""

    text = _read_text(
        APK_INSTALLED
    )

    if text is None:
        return ()

    return packages_from_apk_database(
        text,
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# Snap
# ---------------------------------------------------------------------------

def collect_snap_packages(
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Collect installed Snap packages."""

    observed_at = (
        observed_at
        or utc_now()
    )

    # Snap CSV output is unavailable on some versions. The tabular output is
    # stable enough for inventory because the first five columns are fixed.
    code, output = _run_command(
        (
            "snap",
            "list",
            "--unicode=never",
            "--color=never",
        )
    )

    if code != 0:
        return ()

    packages: list[
        LinuxPackage
    ] = []

    lines = output.splitlines()

    for line in lines[1:]:
        fields = line.split()

        if len(fields) < 5:
            continue

        name = fields[0]
        version = fields[1]
        revision = fields[2]
        tracking = fields[3]
        publisher = fields[4]
        notes = " ".join(
            fields[5:]
        ) if len(fields) > 5 else None

        packages.append(
            LinuxPackage(
                name=name,
                version=version,
                release=revision,
                manager=(
                    LinuxPackageManager.SNAP
                ),
                architecture=None,
                vendor=_optional_text(
                    publisher
                ),
                status="installed",
                scope=(
                    LinuxPackageScope.SYSTEM
                ),
                database_path=(
                    "/var/lib/snapd"
                ),
                kernel_package=False,
                attributes={
                    "revision": revision,
                    "tracking": tracking,
                    "notes": (
                        _optional_text(notes)
                    ),
                },
                observed_at=observed_at,
            )
        )

        if len(packages) >= MAX_PACKAGES:
            break

    return tuple(packages)


# ---------------------------------------------------------------------------
# Flatpak
# ---------------------------------------------------------------------------

def _collect_flatpak_scope(
    *,
    scope: LinuxPackageScope,
    observed_at: datetime,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Collect one Flatpak installation scope."""

    scope_flag = (
        "--system"
        if scope
        == LinuxPackageScope.SYSTEM
        else "--user"
    )

    columns = ",".join(
        (
            "application",
            "ref",
            "arch",
            "branch",
            "version",
            "runtime",
            "origin",
            "installation",
            "size",
        )
    )

    code, output = _run_command(
        (
            "flatpak",
            "list",
            scope_flag,
            "--columns=" + columns,
        )
    )

    if code != 0:
        return ()

    packages: list[
        LinuxPackage
    ] = []

    for line in output.splitlines():
        fields = line.split(
            "\t"
        )

        fields.extend(
            [
                "",
            ]
            * (
                9
                - len(fields)
            )
        )

        (
            application,
            reference,
            architecture,
            branch,
            version,
            runtime,
            origin,
            installation,
            size,
        ) = fields[:9]

        name = (
            application.strip()
            or reference.split("/")[0].strip()
        )

        selected_version = (
            version.strip()
            or branch.strip()
            or "unknown"
        )

        if not name:
            continue

        packages.append(
            LinuxPackage(
                name=name,
                version=selected_version,
                release=_optional_text(
                    branch
                ),
                manager=(
                    LinuxPackageManager.FLATPAK
                ),
                architecture=_optional_text(
                    architecture
                ),
                status="installed",
                scope=scope,
                source_package=_optional_text(
                    reference
                ),
                vendor=_optional_text(
                    origin
                ),
                installed_size_bytes=(
                    _safe_int(size)
                ),
                database_path=(
                    _optional_text(
                        installation
                    )
                ),
                kernel_package=False,
                attributes={
                    "reference": (
                        _optional_text(
                            reference
                        )
                    ),
                    "runtime": (
                        _optional_text(
                            runtime
                        )
                    ),
                    "branch": (
                        _optional_text(
                            branch
                        )
                    ),
                    "origin": (
                        _optional_text(
                            origin
                        )
                    ),
                },
                observed_at=observed_at,
            )
        )

        if len(packages) >= MAX_PACKAGES:
            break

    return tuple(packages)


def collect_flatpak_packages(
    *,
    observed_at: datetime | None = None,
) -> tuple[
    LinuxPackage,
    ...
]:
    """Collect system and user Flatpak packages."""

    observed_at = (
        observed_at
        or utc_now()
    )

    return (
        *_collect_flatpak_scope(
            scope=(
                LinuxPackageScope.SYSTEM
            ),
            observed_at=observed_at,
        ),
        *_collect_flatpak_scope(
            scope=(
                LinuxPackageScope.USER
            ),
            observed_at=observed_at,
        ),
    )


# ---------------------------------------------------------------------------
# Deduplication
# ---------------------------------------------------------------------------

def package_identity(
    package: LinuxPackage,
) -> tuple[
    str,
    str,
    str,
    str,
    str,
    str,
    str,
]:
    """Return deterministic package identity."""

    return (
        package.manager.value,
        package.scope.value,
        package.name,
        package.epoch or "",
        package.version,
        package.release or "",
        package.architecture or "",
    )


def deduplicate_packages(
    packages: Sequence[
        LinuxPackage
    ],
) -> tuple[
    LinuxPackage,
    ...
]:
    """Deduplicate identical package records."""

    selected: dict[
        tuple[
            str,
            str,
            str,
            str,
            str,
            str,
            str,
        ],
        LinuxPackage,
    ] = {}

    for package in packages:
        selected[
            package_identity(package)
        ] = package

    return tuple(
        sorted(
            selected.values(),
            key=lambda item: (
                item.manager.value,
                item.name.lower(),
                item.architecture or "",
                item.version,
                item.release or "",
                item.scope.value,
            ),
        )
    )


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_packages_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxPackagesCollection:
    """Collect installed packages from every available local ecosystem."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    collected: list[
        LinuxPackage
    ] = []

    collectors = (
        (
            LinuxPackageManager.DPKG,
            collect_dpkg_packages,
            DPKG_STATUS.exists(),
            shutil.which(
                "dpkg-query"
            ) is not None,
        ),
        (
            LinuxPackageManager.RPM,
            collect_rpm_packages,
            False,
            shutil.which("rpm")
            is not None,
        ),
        (
            LinuxPackageManager.APK,
            collect_apk_packages,
            APK_INSTALLED.exists(),
            shutil.which("apk")
            is not None,
        ),
        (
            LinuxPackageManager.SNAP,
            collect_snap_packages,
            False,
            shutil.which("snap")
            is not None,
        ),
        (
            LinuxPackageManager.FLATPAK,
            collect_flatpak_packages,
            False,
            shutil.which("flatpak")
            is not None,
        ),
    )

    available_managers: list[str] = []

    for (
        manager,
        collector,
        database_available,
        command_available,
    ) in collectors:
        if not (
            database_available
            or command_available
        ):
            continue

        try:
            packages = collector(
                observed_at=observed_at
            )

        except Exception as exc:
            issues.append(
                LinuxCollectorIssue(
                    domain=LinuxDomain.PACKAGE,
                    code=(
                        manager.value
                        + "_collection_failed"
                    ),
                    message=(
                        f"{manager.value} package "
                        "inventory failed with "
                        f"{type(exc).__name__}."
                    ),
                    severity=(
                        LinuxCollectorIssueSeverity.WARNING
                    ),
                    observed_at=observed_at,
                    attributes={
                        "package.manager": (
                            manager.value
                        ),
                    },
                )
            )

            continue

        if packages:
            available_managers.append(
                manager.value
            )

            collected.extend(
                packages
            )

        if len(collected) >= MAX_PACKAGES:
            issues.append(
                LinuxCollectorIssue(
                    domain=LinuxDomain.PACKAGE,
                    code=(
                        "package_limit_reached"
                    ),
                    message=(
                        "The package inventory limit "
                        "was reached."
                    ),
                    severity=(
                        LinuxCollectorIssueSeverity.WARNING
                    ),
                    observed_at=observed_at,
                    attributes={
                        "limit": MAX_PACKAGES,
                    },
                )
            )

            collected = collected[
                :MAX_PACKAGES
            ]

            break

    packages = deduplicate_packages(
        collected
    )

    if not packages:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.PACKAGE,
                code="package_inventory_unavailable",
                message=(
                    "No installed-package inventory "
                    "could be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    resources: list[
        LinuxResource
    ] = []

    relationships: list[
        LinuxRelationship
    ] = []

    metrics: list[
        LinuxMetric
    ] = []

    for package in packages:
        resource_id = package_resource_id(
            identity.host_id,
            package,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.PACKAGE
                ),
                name=package.name,
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "name": package.name,
                    "version": (
                        package.version
                    ),
                    "epoch": package.epoch,
                    "release": package.release,
                    "architecture": (
                        package.architecture
                    ),
                    "manager": (
                        package.manager.value
                    ),
                    "status": package.status,
                    "scope": (
                        package.scope.value
                    ),
                    "source_package": (
                        package.source_package
                    ),
                    "vendor": package.vendor,
                    "maintainer": (
                        package.maintainer
                    ),
                    "packager": (
                        package.packager
                    ),
                    "summary": package.summary,
                    "description": (
                        package.description
                    ),
                    "homepage": (
                        package.homepage
                    ),
                    "license": package.license,
                    "installed_size_bytes": (
                        package.installed_size_bytes
                    ),
                    "installed_at": (
                        package.installed_at
                    ),
                    "package_path": (
                        package.package_path
                    ),
                    "database_path": (
                        package.database_path
                    ),
                    "kernel_package": (
                        package.kernel_package
                    ),
                    **dict(
                        package.attributes
                    ),
                },
                labels={
                    "package.name": (
                        package.name
                    ),
                    "package.version": (
                        package.version
                    ),
                    "package.manager": (
                        package.manager.value
                    ),
                    **(
                        {
                            "package.architecture": (
                                package.architecture
                            ),
                        }
                        if package.architecture
                        else {}
                    ),
                },
            )
        )

        relationships.append(
            LinuxRelationship(
                source_resource_id=(
                    identity.host_id
                ),
                target_resource_id=(
                    resource_id
                ),
                relationship=(
                    LinuxRelationshipType.CONTAINS
                ),
                observed_at=observed_at,
                attributes={
                    "inventory_type": (
                        "installed_package"
                    ),
                },
            )
        )

    manager_counts = Counter(
        package.manager.value
        for package
        in packages
    )

    architecture_counts = Counter(
        package.architecture
        or "unknown"
        for package
        in packages
    )

    scope_counts = Counter(
        package.scope.value
        for package
        in packages
    )

    kernel_package_count = sum(
        1
        for package
        in packages
        if package.kernel_package
    )

    installed_size = sum(
        package.installed_size_bytes
        or 0
        for package
        in packages
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.packages.installed"
                ),
                value=float(
                    len(packages)
                ),
                unit="{package}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.packages.kernel"
                ),
                value=float(
                    kernel_package_count
                ),
                unit="{package}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.packages.installed_size"
                ),
                value=float(
                    installed_size
                ),
                unit="By",
                timestamp=observed_at,
            ),
        )
    )

    for manager, count in sorted(
        manager_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.packages.by_manager"
                ),
                value=float(count),
                unit="{package}",
                timestamp=observed_at,
                dimensions={
                    "package.manager": manager,
                },
            )
        )

    for architecture, count in sorted(
        architecture_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.packages.by_architecture"
                ),
                value=float(count),
                unit="{package}",
                timestamp=observed_at,
                dimensions={
                    "package.architecture": (
                        architecture
                    ),
                },
            )
        )

    for scope, count in sorted(
        scope_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.packages.by_scope"
                ),
                value=float(count),
                unit="{package}",
                timestamp=observed_at,
                dimensions={
                    "package.scope": scope,
                },
            )
        )

    return LinuxPackagesCollection(
        identity=identity,
        packages=packages,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "package_count": len(
                packages
            ),
            "package_managers": tuple(
                sorted(
                    set(
                        available_managers
                    )
                )
            ),
            "kernel_package_count": (
                kernel_package_count
            ),
            "installed_size_bytes": (
                installed_size
            ),
            "dpkg_database_available": (
                DPKG_STATUS.exists()
            ),
            "rpm_available": (
                shutil.which("rpm")
                is not None
            ),
            "apk_database_available": (
                APK_INSTALLED.exists()
            ),
            "snap_available": (
                shutil.which("snap")
                is not None
            ),
            "flatpak_available": (
                shutil.which("flatpak")
                is not None
            ),
        },
    )


def collect_packages_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect packages through the shared domain contract."""

    collected = collect_packages_domain(
        identity=identity
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.PACKAGE,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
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
    "LinuxPackage",
    "LinuxPackageManager",
    "LinuxPackageScope",
    "LinuxPackagesCollection",
    "collect_apk_packages",
    "collect_dpkg_packages",
    "collect_flatpak_packages",
    "collect_packages_domain",
    "collect_packages_result",
    "collect_rpm_packages",
    "collect_snap_packages",
    "deduplicate_packages",
    "package_identity",
    "package_resource_id",
    "packages_from_apk_database",
    "packages_from_dpkg_status",
    "parse_apk_records",
    "parse_debian_control_records",
]
