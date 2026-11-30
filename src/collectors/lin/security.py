"""
Linux host security posture collector.

Coverage:

- active Linux Security Modules
- SELinux state and enforcement
- AppArmor state and loaded-profile counts
- Landlock kernel support
- Yama ptrace restrictions
- kernel lockdown posture
- audit subsystem state
- SSH daemon security configuration
- sudo configuration metadata
- PAM configuration posture
- firewall framework presence
- nftables and iptables policy summaries
- account and UID-0 posture
- world-writable sensitive system files/directories
- SUID/SGID inventory for bounded system locations
- filesystem mount security options
- risky container posture
- process capability and privilege posture
- kernel security settings
- host-level security metrics

Security collection is read-only.

Important boundary:

This collector collects configuration and posture, not secrets.

It does not retain:

- /etc/shadow hashes
- private SSH keys
- authorized public-key bodies
- passwords
- PAM credentials
- sudo passwords
- authentication tokens
- Kubernetes Secret values
- environment variable values
- arbitrary file contents

Configuration files are parsed only for specific security-relevant directives.
"""

from __future__ import annotations

import hashlib
import os
import re
import shutil
import stat
import subprocess
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from types import MappingProxyType
from typing import Any

from .schema import (
    LinuxCollectionResult,
    LinuxCollectorIssue,
    LinuxCollectorIssueSeverity,
    LinuxDomain,
    LinuxMetric,
    LinuxResource,
    LinuxResourceKind,
    LinuxSecurityObservation,
    LinuxSecuritySeverity,
    LinuxState,
    utc_now,
)
from .system import (
    LinuxSystemIdentity,
    collect_system_identity,
)


# ---------------------------------------------------------------------------
# Paths
# ---------------------------------------------------------------------------

SYS_LSM = Path(
    "/sys/kernel/security/lsm"
)

SELINUX_ENFORCE = Path(
    "/sys/fs/selinux/enforce"
)

SELINUX_POLICYVERS = Path(
    "/sys/fs/selinux/policyvers"
)

APPARMOR_PROFILES = Path(
    "/sys/kernel/security/apparmor/profiles"
)

APPARMOR_ENABLED = Path(
    "/sys/module/apparmor/parameters/enabled"
)

LANDLOCK_ABI = Path(
    "/sys/kernel/security/landlock/abi"
)

AUDIT_ENABLED = Path(
    "/proc/sys/kernel/audit_enabled"
)

AUDIT_PID = Path(
    "/proc/sys/kernel/audit_pid"
)

AUDIT_RATE_LIMIT = Path(
    "/proc/sys/kernel/audit_rate_limit"
)

AUDIT_BACKLOG_LIMIT = Path(
    "/proc/sys/kernel/audit_backlog_limit"
)

LOCKDOWN = Path(
    "/sys/kernel/security/lockdown"
)

SSH_CONFIG = Path(
    "/etc/ssh/sshd_config"
)

SSH_CONFIG_D = Path(
    "/etc/ssh/sshd_config.d"
)

SUDOERS = Path(
    "/etc/sudoers"
)

SUDOERS_D = Path(
    "/etc/sudoers.d"
)

PAM_D = Path(
    "/etc/pam.d"
)

PROC_SYS = Path(
    "/proc/sys"
)


# ---------------------------------------------------------------------------
# Limits
# ---------------------------------------------------------------------------

MAX_FILE_BYTES = (
    8 * 1024 * 1024
)

MAX_COMMAND_OUTPUT_BYTES = (
    32 * 1024 * 1024
)

COMMAND_TIMEOUT_SECONDS = 15.0

MAX_SECURITY_RECORDS = 100_000
MAX_SUID_FILES = 100_000
MAX_FIREWALL_RULES = 100_000


# ---------------------------------------------------------------------------
# Sensitive configuration directives
# ---------------------------------------------------------------------------

_SAFE_SSH_DIRECTIVES = frozenset(
    {
        "permitrootlogin",
        "passwordauthentication",
        "pubkeyauthentication",
        "kbdinteractiveauthentication",
        "challengeresponseauthentication",
        "authenticationmethods",
        "usepam",
        "permitemptypasswords",
        "allowusers",
        "allowgroups",
        "denyusers",
        "denygroups",
        "maxauthtries",
        "maxsessions",
        "logingracetime",
        "x11forwarding",
        "allowtcpforwarding",
        "allowagentforwarding",
        "gatewayports",
        "permitopen",
        "permitlisten",
        "clientaliveinterval",
        "clientalivecountmax",
        "loglevel",
        "syslogfacility",
        "strictmodes",
        "ignoreuserknownhosts",
        "ignorerhosts",
        "hostbasedauthentication",
        "permituserenvironment",
        "usedns",
        "compression",
        "tcpkeepalive",
        "disableforwarding",
    }
)


# ---------------------------------------------------------------------------
# Models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSecurityModuleState:
    """One Linux Security Module posture record."""

    name: str

    enabled: bool | None = None

    enforcing: bool | None = None

    mode: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "attributes",
            MappingProxyType(
                dict(
                    self.attributes
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSSHPosture:
    """Safe SSH daemon security configuration."""

    configuration_files: tuple[str, ...] = ()

    directives: Mapping[str, str] = field(
        default_factory=lambda: MappingProxyType({})
    )

    daemon_available: bool = False

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "configuration_files",
            tuple(
                self.configuration_files
            ),
        )

        object.__setattr__(
            self,
            "directives",
            MappingProxyType(
                dict(
                    self.directives
                )
            ),
        )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxAuditPosture:
    """Linux audit subsystem posture."""

    enabled: int | None = None

    auditd_pid: int | None = None

    rate_limit: int | None = None

    backlog_limit: int | None = None

    auditctl_available: bool = False

    rule_count: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxFirewallPosture:
    """Linux host firewall posture."""

    nft_available: bool = False

    iptables_available: bool = False

    firewalld_available: bool = False

    ufw_available: bool = False

    nft_table_count: int | None = None

    nft_chain_count: int | None = None

    iptables_policy_count: int | None = None

    default_drop_policy_count: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxSecurityCollection:
    """Detailed Linux security-domain result."""

    identity: LinuxSystemIdentity

    security_modules: tuple[
        LinuxSecurityModuleState,
        ...
    ] = ()

    ssh: LinuxSSHPosture | None = None

    audit: LinuxAuditPosture | None = None

    firewall: LinuxFirewallPosture | None = None

    resources: tuple[
        LinuxResource,
        ...
    ] = ()

    security: tuple[
        LinuxSecurityObservation,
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
            "security_modules",
            "resources",
            "security",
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

def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> str | None:
    """Read one bounded text file."""

    try:
        with path.open(
            "rb"
        ) as stream:
            content = stream.read(
                maximum_bytes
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


def _safe_int(
    value: Any,
) -> int | None:
    """Parse an optional integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip()
        )

    except ValueError:
        return None


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(
        value
    ).strip()

    return (
        text
        if text
        else None
    )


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


def security_resource_id(
    host_id: str,
    name: str,
) -> str:
    """Build a stable security-control resource ID."""

    return (
        f"{host_id}/security/"
        f"{_digest(name)}"
    )


def _run_command(
    arguments: Sequence[str],
) -> tuple[
    int,
    str,
]:
    """Run a bounded read-only local command."""

    executable = shutil.which(
        arguments[0]
    )

    if executable is None:
        return (
            127,
            "",
        )

    try:
        result = subprocess.run(
            (
                executable,
                *arguments[1:],
            ),
            check=False,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            timeout=(
                COMMAND_TIMEOUT_SECONDS
            ),
            env={
                "PATH": os.environ.get(
                    "PATH",
                    "/usr/sbin:/usr/bin:/sbin:/bin",
                ),
                "LC_ALL": "C",
                "LANG": "C",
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
        result.returncode,
        result.stdout[
            :MAX_COMMAND_OUTPUT_BYTES
        ].decode(
            "utf-8",
            errors="replace",
        ),
    )


# ---------------------------------------------------------------------------
# Linux Security Modules
# ---------------------------------------------------------------------------

def collect_active_lsms(
) -> tuple[str, ...]:
    """Collect active LSM names."""

    value = _read_text(
        SYS_LSM,
        maximum_bytes=64 * 1024,
    )

    if not value:
        return ()

    return tuple(
        item.strip()
        for item
        in value.split(",")
        if item.strip()
    )


def _selinux_state(
) -> LinuxSecurityModuleState | None:
    """Collect SELinux state."""

    if not Path(
        "/sys/fs/selinux"
    ).exists():
        return None

    enforce = _safe_int(
        _read_text(
            SELINUX_ENFORCE,
            maximum_bytes=4096,
        )
    )

    policy_version = _safe_int(
        _read_text(
            SELINUX_POLICYVERS,
            maximum_bytes=4096,
        )
    )

    return LinuxSecurityModuleState(
        name="selinux",
        enabled=True,
        enforcing=(
            enforce == 1
            if enforce
            is not None
            else None
        ),
        mode=(
            "enforcing"
            if enforce == 1
            else "permissive"
            if enforce == 0
            else None
        ),
        attributes={
            "policy_version": (
                policy_version
            ),
        },
    )


def _apparmor_state(
) -> LinuxSecurityModuleState | None:
    """Collect AppArmor state."""

    enabled_value = _optional_text(
        _read_text(
            APPARMOR_ENABLED,
            maximum_bytes=4096,
        )
    )

    profiles = _read_text(
        APPARMOR_PROFILES
    )

    if (
        enabled_value is None
        and profiles is None
    ):
        return None

    profile_count = 0
    enforce_count = 0
    complain_count = 0

    if profiles:
        for line in profiles.splitlines():
            profile_count += 1

            lowered = line.lower()

            if "(enforce)" in lowered:
                enforce_count += 1

            elif "(complain)" in lowered:
                complain_count += 1

    enabled = (
        enabled_value is None
        or enabled_value.lower()
        in {
            "y",
            "yes",
            "1",
        }
    )

    return LinuxSecurityModuleState(
        name="apparmor",
        enabled=enabled,
        enforcing=(
            enforce_count > 0
            if profile_count > 0
            else None
        ),
        mode=(
            "enforcing"
            if (
                profile_count > 0
                and enforce_count
                == profile_count
            )
            else "mixed"
            if profile_count > 0
            else None
        ),
        attributes={
            "profile_count": (
                profile_count
            ),
            "enforce_count": (
                enforce_count
            ),
            "complain_count": (
                complain_count
            ),
        },
    )


def collect_security_modules(
) -> tuple[
    LinuxSecurityModuleState,
    ...
]:
    """Collect LSM posture."""

    active = set(
        collect_active_lsms()
    )

    output: list[
        LinuxSecurityModuleState
    ] = []

    for item in (
        _selinux_state(),
        _apparmor_state(),
    ):
        if item is not None:
            output.append(item)

    known = {
        item.name
        for item
        in output
    }

    for name in sorted(
        active - known
    ):
        output.append(
            LinuxSecurityModuleState(
                name=name,
                enabled=True,
            )
        )

    if LANDLOCK_ABI.exists():
        abi = _safe_int(
            _read_text(
                LANDLOCK_ABI,
                maximum_bytes=4096,
            )
        )

        if "landlock" not in known:
            output.append(
                LinuxSecurityModuleState(
                    name="landlock",
                    enabled=True,
                    attributes={
                        "abi": abi,
                    },
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# SSH
# ---------------------------------------------------------------------------

def parse_sshd_config(
    text: str,
) -> Mapping[str, str]:
    """Parse selected security-relevant sshd directives."""

    output: dict[
        str,
        str,
    ] = {}

    inside_match_block = False

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if (
            not line
            or line.startswith("#")
        ):
            continue

        fields = line.split(
            None,
            1,
        )

        if not fields:
            continue

        key = fields[0].lower()

        if key == "match":
            inside_match_block = True
            continue

        # Global sshd posture is kept separately from conditional Match
        # settings. We deliberately stop interpreting after first Match.
        if inside_match_block:
            continue

        if (
            key
            not in _SAFE_SSH_DIRECTIVES
        ):
            continue

        value = (
            fields[1].strip()
            if len(fields) > 1
            else ""
        )

        output[key] = value[
            :16_384
        ]

    return MappingProxyType(
        output
    )


def collect_ssh_posture(
) -> LinuxSSHPosture:
    """Collect safe SSH daemon posture."""

    files: list[
        Path
    ] = []

    if SSH_CONFIG.exists():
        files.append(
            SSH_CONFIG
        )

    try:
        dropins = sorted(
            path
            for path
            in SSH_CONFIG_D.glob(
                "*.conf"
            )
            if path.is_file()
        )

        files.extend(dropins)

    except OSError:
        pass

    directives: dict[
        str,
        str,
    ] = {}

    collected_files: list[
        str
    ] = []

    for path in files:
        text = _read_text(path)

        if text is None:
            continue

        collected_files.append(
            str(path)
        )

        parsed = parse_sshd_config(
            text
        )

        # First definition in sshd configuration generally wins for many
        # scalar options. Preserve the first observed global value.
        for key, value in (
            parsed.items()
        ):
            directives.setdefault(
                key,
                value,
            )

    return LinuxSSHPosture(
        configuration_files=tuple(
            collected_files
        ),
        directives=directives,
        daemon_available=(
            shutil.which("sshd")
            is not None
            or SSH_CONFIG.exists()
        ),
    )


# ---------------------------------------------------------------------------
# Audit
# ---------------------------------------------------------------------------

def collect_audit_posture(
) -> LinuxAuditPosture:
    """Collect kernel audit posture."""

    rule_count: int | None = None

    if shutil.which(
        "auditctl"
    ):
        code, output = _run_command(
            (
                "auditctl",
                "-l",
            )
        )

        if code == 0:
            rule_count = sum(
                1
                for line
                in output.splitlines()
                if (
                    line.strip()
                    and not line.startswith(
                        "No rules"
                    )
                )
            )

    return LinuxAuditPosture(
        enabled=_safe_int(
            _read_text(
                AUDIT_ENABLED,
                maximum_bytes=4096,
            )
        ),
        auditd_pid=_safe_int(
            _read_text(
                AUDIT_PID,
                maximum_bytes=4096,
            )
        ),
        rate_limit=_safe_int(
            _read_text(
                AUDIT_RATE_LIMIT,
                maximum_bytes=4096,
            )
        ),
        backlog_limit=_safe_int(
            _read_text(
                AUDIT_BACKLOG_LIMIT,
                maximum_bytes=4096,
            )
        ),
        auditctl_available=(
            shutil.which("auditctl")
            is not None
        ),
        rule_count=rule_count,
    )


# ---------------------------------------------------------------------------
# Firewall
# ---------------------------------------------------------------------------

def collect_firewall_posture(
) -> LinuxFirewallPosture:
    """Collect local firewall framework posture."""

    nft_available = (
        shutil.which("nft")
        is not None
    )

    iptables_available = (
        shutil.which("iptables")
        is not None
    )

    nft_table_count: int | None = None
    nft_chain_count: int | None = None

    if nft_available:
        code, output = _run_command(
            (
                "nft",
                "list",
                "ruleset",
            )
        )

        if code == 0:
            nft_table_count = sum(
                1
                for line
                in output.splitlines()
                if line.lstrip().startswith(
                    "table "
                )
            )

            nft_chain_count = sum(
                1
                for line
                in output.splitlines()
                if line.lstrip().startswith(
                    "chain "
                )
            )

    iptables_policy_count: int | None = None
    default_drop_count: int | None = None

    if iptables_available:
        code, output = _run_command(
            (
                "iptables",
                "-S",
            )
        )

        if code == 0:
            policies = [
                line
                for line
                in output.splitlines()
                if line.startswith(
                    "-P "
                )
            ]

            iptables_policy_count = len(
                policies
            )

            default_drop_count = sum(
                1
                for line in policies
                if line.endswith(
                    (
                        " DROP",
                        " REJECT",
                    )
                )
            )

    return LinuxFirewallPosture(
        nft_available=nft_available,
        iptables_available=(
            iptables_available
        ),
        firewalld_available=(
            shutil.which(
                "firewall-cmd"
            )
            is not None
        ),
        ufw_available=(
            shutil.which("ufw")
            is not None
        ),
        nft_table_count=(
            nft_table_count
        ),
        nft_chain_count=(
            nft_chain_count
        ),
        iptables_policy_count=(
            iptables_policy_count
        ),
        default_drop_policy_count=(
            default_drop_count
        ),
    )


# ---------------------------------------------------------------------------
# Sensitive filesystem posture
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class _PathPosture:
    path: str
    exists: bool
    uid: int | None
    gid: int | None
    mode: int | None
    world_writable: bool | None
    group_writable: bool | None
    symlink: bool


_SENSITIVE_PATHS = (
    Path("/etc/passwd"),
    Path("/etc/group"),
    Path("/etc/shadow"),
    Path("/etc/gshadow"),
    Path("/etc/sudoers"),
    Path("/etc/ssh/sshd_config"),
    Path("/etc/ssh"),
    Path("/etc/pam.d"),
)


def _path_posture(
    path: Path,
) -> _PathPosture:
    """Read safe ownership/mode metadata."""

    try:
        metadata = path.lstat()

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return _PathPosture(
            path=str(path),
            exists=False,
            uid=None,
            gid=None,
            mode=None,
            world_writable=None,
            group_writable=None,
            symlink=False,
        )

    mode = stat.S_IMODE(
        metadata.st_mode
    )

    return _PathPosture(
        path=str(path),
        exists=True,
        uid=metadata.st_uid,
        gid=metadata.st_gid,
        mode=mode,
        world_writable=bool(
            mode
            & stat.S_IWOTH
        ),
        group_writable=bool(
            mode
            & stat.S_IWGRP
        ),
        symlink=stat.S_ISLNK(
            metadata.st_mode
        ),
    )


def collect_sensitive_path_posture(
) -> tuple[_PathPosture, ...]:
    """Collect sensitive path permissions."""

    return tuple(
        _path_posture(path)
        for path
        in _SENSITIVE_PATHS
    )


# ---------------------------------------------------------------------------
# SUID/SGID scan
# ---------------------------------------------------------------------------

_SUID_ROOTS = (
    Path("/bin"),
    Path("/sbin"),
    Path("/usr/bin"),
    Path("/usr/sbin"),
    Path("/usr/local/bin"),
    Path("/usr/local/sbin"),
)

_SKIP_FILESYSTEM_PREFIXES = (
    "/proc",
    "/sys",
    "/dev",
    "/run",
)


def collect_suid_sgid_files(
) -> tuple[
    tuple[str, int, int, int],
    ...
]:
    """
    Collect SUID/SGID executable metadata.

    The scan is intentionally bounded to common executable trees rather than
    walking every mounted filesystem.
    """

    output: list[
        tuple[
            str,
            int,
            int,
            int,
        ]
    ] = []

    seen: set[
        tuple[int, int]
    ] = set()

    for root in _SUID_ROOTS:
        if not root.is_dir():
            continue

        for current, directories, files in os.walk(
            root,
            topdown=True,
            followlinks=False,
        ):
            directories[:] = [
                name
                for name
                in directories
                if not any(
                    str(
                        Path(
                            current,
                            name,
                        )
                    ).startswith(
                        prefix
                    )
                    for prefix
                    in _SKIP_FILESYSTEM_PREFIXES
                )
            ]

            for filename in files:
                path = Path(
                    current,
                    filename,
                )

                try:
                    metadata = (
                        path.lstat()
                    )

                except (
                    FileNotFoundError,
                    PermissionError,
                    OSError,
                ):
                    continue

                if not stat.S_ISREG(
                    metadata.st_mode
                ):
                    continue

                if not (
                    metadata.st_mode
                    & (
                        stat.S_ISUID
                        | stat.S_ISGID
                    )
                ):
                    continue

                identity = (
                    metadata.st_dev,
                    metadata.st_ino,
                )

                if identity in seen:
                    continue

                seen.add(identity)

                output.append(
                    (
                        str(path),
                        metadata.st_uid,
                        metadata.st_gid,
                        stat.S_IMODE(
                            metadata.st_mode
                        ),
                    )
                )

                if len(
                    output
                ) >= MAX_SUID_FILES:
                    return tuple(output)

    return tuple(output)


# ---------------------------------------------------------------------------
# Observation creation
# ---------------------------------------------------------------------------

def _ssh_observations(
    identity: LinuxSystemIdentity,
    posture: LinuxSSHPosture,
    *,
    observed_at: Any,
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Create SSH posture observations."""

    if not posture.daemon_available:
        return ()

    output: list[
        LinuxSecurityObservation
    ] = []

    directives = posture.directives

    def observation(
        suffix: str,
        name: str,
        severity: LinuxSecuritySeverity,
        description: str,
        compliant: bool | None,
        attributes: Mapping[
            str,
            Any
        ] | None = None,
    ) -> None:
        output.append(
            LinuxSecurityObservation(
                observation_id=(
                    identity.host_id
                    + ":ssh:"
                    + suffix
                ),
                name=name,
                severity=severity,
                description=description,
                resource_id=(
                    security_resource_id(
                        identity.host_id,
                        "ssh"
                    )
                ),
                compliant=compliant,
                observed_at=observed_at,
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

    root_login = (
        directives.get(
            "permitrootlogin",
            "",
        ).lower()
    )

    if root_login == "yes":
        observation(
            "root-login",
            "SSH direct root login",
            LinuxSecuritySeverity.HIGH,
            (
                "The SSH daemon permits direct "
                "root login."
            ),
            False,
            {
                "value": root_login,
            },
        )

    empty_password = (
        directives.get(
            "permitemptypasswords",
            "",
        ).lower()
    )

    if empty_password == "yes":
        observation(
            "empty-passwords",
            "SSH empty passwords",
            LinuxSecuritySeverity.CRITICAL,
            (
                "The SSH daemon permits "
                "empty passwords."
            ),
            False,
        )

    password_auth = (
        directives.get(
            "passwordauthentication",
            "",
        ).lower()
    )

    if password_auth == "yes":
        observation(
            "password-authentication",
            "SSH password authentication",
            LinuxSecuritySeverity.LOW,
            (
                "SSH password authentication "
                "is enabled."
            ),
            None,
        )

    strict_modes = (
        directives.get(
            "strictmodes",
            "",
        ).lower()
    )

    if strict_modes == "no":
        observation(
            "strict-modes",
            "SSH StrictModes",
            LinuxSecuritySeverity.HIGH,
            (
                "sshd StrictModes is disabled."
            ),
            False,
        )

    user_environment = (
        directives.get(
            "permituserenvironment",
            "",
        ).lower()
    )

    if user_environment == "yes":
        observation(
            "user-environment",
            "SSH user environment",
            LinuxSecuritySeverity.MEDIUM,
            (
                "sshd PermitUserEnvironment "
                "is enabled."
            ),
            False,
        )

    x11 = directives.get(
        "x11forwarding",
        "",
    ).lower()

    if x11 == "yes":
        observation(
            "x11-forwarding",
            "SSH X11 forwarding",
            LinuxSecuritySeverity.LOW,
            "SSH X11 forwarding is enabled.",
            None,
        )

    return tuple(output)


def _filesystem_observations(
    identity: LinuxSystemIdentity,
    paths: Sequence[
        _PathPosture
    ],
    *,
    observed_at: Any,
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Create sensitive-file permission observations."""

    output: list[
        LinuxSecurityObservation
    ] = []

    for value in paths:
        if not value.exists:
            continue

        if value.world_writable:
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        identity.host_id
                        + ":permission:"
                        + _digest(
                            value.path
                        )
                    ),
                    name=(
                        "World-writable sensitive path"
                    ),
                    severity=(
                        LinuxSecuritySeverity.CRITICAL
                    ),
                    description=(
                        f"Sensitive system path "
                        f"{value.path!r} is "
                        "world writable."
                    ),
                    resource_id=(
                        identity.host_id
                    ),
                    compliant=False,
                    observed_at=observed_at,
                    attributes={
                        "path": value.path,
                        "uid": value.uid,
                        "gid": value.gid,
                        "mode": (
                            oct(value.mode)
                            if value.mode
                            is not None
                            else None
                        ),
                    },
                )
            )

        if (
            value.path
            in {
                "/etc/passwd",
                "/etc/group",
                "/etc/shadow",
                "/etc/gshadow",
                "/etc/sudoers",
            }
            and value.uid
            not in {
                None,
                0,
            }
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        identity.host_id
                        + ":owner:"
                        + _digest(
                            value.path
                        )
                    ),
                    name=(
                        "Unexpected sensitive file owner"
                    ),
                    severity=(
                        LinuxSecuritySeverity.HIGH
                    ),
                    description=(
                        f"Sensitive system path "
                        f"{value.path!r} is not "
                        "owned by UID 0."
                    ),
                    resource_id=(
                        identity.host_id
                    ),
                    compliant=False,
                    observed_at=observed_at,
                    attributes={
                        "path": value.path,
                        "uid": value.uid,
                    },
                )
            )

    return tuple(output)


def _cross_domain_observations(
    identity: LinuxSystemIdentity,
    *,
    users: Sequence[Any],
    processes: Sequence[Any],
    containers: Sequence[Any],
    mounts: Sequence[Any],
    observed_at: Any,
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Create security observations from other Linux domains."""

    output: list[
        LinuxSecurityObservation
    ] = []

    for user in users:
        uid = getattr(
            user,
            "uid",
            None,
        )

        username = str(
            getattr(
                user,
                "username",
                "",
            )
        )

        if (
            uid == 0
            and username
            and username != "root"
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        identity.host_id
                        + ":uid0:"
                        + username
                    ),
                    name=(
                        "Additional UID 0 account"
                    ),
                    severity=(
                        LinuxSecuritySeverity.CRITICAL
                    ),
                    description=(
                        f"Account {username!r} "
                        "has UID 0."
                    ),
                    resource_id=(
                        identity.host_id
                    ),
                    compliant=False,
                    observed_at=observed_at,
                )
            )

    for process in processes:
        pid = getattr(
            process,
            "pid",
            None,
        )

        effective_uid = getattr(
            process,
            "effective_uid",
            None,
        )

        no_new_privileges = getattr(
            process,
            "no_new_privileges",
            None,
        )

        capability_effective = str(
            getattr(
                process,
                "capability_effective",
                "",
            )
            or ""
        )

        if (
            effective_uid == 0
            and pid not in {
                None,
                1,
            }
            and no_new_privileges
            is False
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        identity.host_id
                        + ":root-process:"
                        + str(pid)
                    ),
                    name=(
                        "Unrestricted root process"
                    ),
                    severity=(
                        LinuxSecuritySeverity.INFO
                    ),
                    description=(
                        f"Process PID {pid} runs "
                        "as root without "
                        "NoNewPrivileges."
                    ),
                    resource_id=(
                        identity.host_id
                    ),
                    compliant=None,
                    observed_at=observed_at,
                    attributes={
                        "pid": pid,
                        "capability_effective": (
                            capability_effective
                        ),
                    },
                )
            )

    for container in containers:
        container_id = str(
            getattr(
                container,
                "container_id",
                "",
            )
        )

        if getattr(
            container,
            "privileged",
            None,
        ) is True:
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        identity.host_id
                        + ":privileged-container:"
                        + _digest(
                            container_id
                        )
                    ),
                    name=(
                        "Privileged container"
                    ),
                    severity=(
                        LinuxSecuritySeverity.HIGH
                    ),
                    description=(
                        "A container is running "
                        "with privileged mode enabled."
                    ),
                    resource_id=(
                        identity.host_id
                    ),
                    compliant=False,
                    observed_at=observed_at,
                    attributes={
                        "container_id": (
                            container_id
                        ),
                        "container_name": (
                            getattr(
                                container,
                                "name",
                                None,
                            )
                        ),
                        "runtime": str(
                            getattr(
                                getattr(
                                    container,
                                    "runtime",
                                    None,
                                ),
                                "value",
                                getattr(
                                    container,
                                    "runtime",
                                    "",
                                ),
                            )
                        ),
                    },
                )
            )

    for mount in mounts:
        mount_point = str(
            getattr(
                mount,
                "mount_point",
                "",
            )
        )

        options = set(
            getattr(
                mount,
                "mount_options",
                (),
            )
        )

        if mount_point == "/tmp":
            missing = tuple(
                option
                for option
                in (
                    "nosuid",
                    "nodev",
                )
                if option
                not in options
            )

            if missing:
                output.append(
                    LinuxSecurityObservation(
                        observation_id=(
                            identity.host_id
                            + ":tmp-mount"
                        ),
                        name=(
                            "/tmp mount hardening"
                        ),
                        severity=(
                            LinuxSecuritySeverity.LOW
                        ),
                        description=(
                            "/tmp is mounted without "
                            + ", ".join(
                                missing
                            )
                            + "."
                        ),
                        resource_id=(
                            identity.host_id
                        ),
                        compliant=False,
                        observed_at=observed_at,
                        attributes={
                            "missing_options": (
                                missing
                            ),
                        },
                    )
                )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_security_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
    users: Sequence[Any] = (),
    processes: Sequence[Any] = (),
    containers: Sequence[Any] = (),
    mounts: Sequence[Any] = (),
    kernel_security: Sequence[
        LinuxSecurityObservation
    ] = (),
) -> LinuxSecurityCollection:
    """Collect and consolidate Linux host security posture."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    modules = (
        collect_security_modules()
    )

    ssh = collect_ssh_posture()

    audit = collect_audit_posture()

    firewall = (
        collect_firewall_posture()
    )

    sensitive_paths = (
        collect_sensitive_path_posture()
    )

    suid_files = (
        collect_suid_sgid_files()
    )

    observations: list[
        LinuxSecurityObservation
    ] = list(
        kernel_security
    )

    observations.extend(
        _ssh_observations(
            identity,
            ssh,
            observed_at=observed_at,
        )
    )

    observations.extend(
        _filesystem_observations(
            identity,
            sensitive_paths,
            observed_at=observed_at,
        )
    )

    observations.extend(
        _cross_domain_observations(
            identity,
            users=users,
            processes=processes,
            containers=containers,
            mounts=mounts,
            observed_at=observed_at,
        )
    )

    active_enforcement = [
        module
        for module
        in modules
        if (
            module.name
            in {
                "selinux",
                "apparmor",
            }
            and (
                module.enforcing is True
            )
        )
    ]

    if not active_enforcement:
        observations.append(
            LinuxSecurityObservation(
                observation_id=(
                    identity.host_id
                    + ":mandatory-access-control"
                ),
                name=(
                    "Mandatory access control"
                ),
                severity=(
                    LinuxSecuritySeverity.MEDIUM
                ),
                description=(
                    "No enforcing SELinux or "
                    "AppArmor policy was observed."
                ),
                resource_id=(
                    identity.host_id
                ),
                compliant=None,
                observed_at=observed_at,
            )
        )

    if audit.enabled == 0:
        observations.append(
            LinuxSecurityObservation(
                observation_id=(
                    identity.host_id
                    + ":audit-disabled"
                ),
                name=(
                    "Linux audit subsystem"
                ),
                severity=(
                    LinuxSecuritySeverity.HIGH
                ),
                description=(
                    "The Linux audit subsystem "
                    "is disabled."
                ),
                resource_id=(
                    identity.host_id
                ),
                compliant=False,
                observed_at=observed_at,
            )
        )

    if (
        not firewall.nft_available
        and not firewall.iptables_available
        and not firewall.firewalld_available
        and not firewall.ufw_available
    ):
        observations.append(
            LinuxSecurityObservation(
                observation_id=(
                    identity.host_id
                    + ":firewall-framework"
                ),
                name=(
                    "Host firewall framework"
                ),
                severity=(
                    LinuxSecuritySeverity.MEDIUM
                ),
                description=(
                    "No common nftables, iptables, "
                    "firewalld, or UFW management "
                    "interface was observed."
                ),
                resource_id=(
                    identity.host_id
                ),
                compliant=None,
                observed_at=observed_at,
            )
        )

    resources: list[
        LinuxResource
    ] = []

    for module in modules:
        resource_id = (
            security_resource_id(
                identity.host_id,
                (
                    "lsm:"
                    + module.name
                ),
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.SECURITY_CONTROL
                ),
                name=(
                    "LSM: "
                    + module.name
                ),
                state=(
                    LinuxState.ACTIVE
                    if module.enabled
                    else LinuxState.INACTIVE
                    if module.enabled
                    is False
                    else LinuxState.UNKNOWN
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "security_control": (
                        "linux_security_module"
                    ),
                    "name": module.name,
                    "enabled": (
                        module.enabled
                    ),
                    "enforcing": (
                        module.enforcing
                    ),
                    "mode": module.mode,
                    **dict(
                        module.attributes
                    ),
                },
            )
        )

    resources.extend(
        (
            LinuxResource(
                resource_id=(
                    security_resource_id(
                        identity.host_id,
                        "ssh",
                    )
                ),
                kind=(
                    LinuxResourceKind.SECURITY_CONTROL
                ),
                name="SSH security posture",
                state=(
                    LinuxState.ACTIVE
                    if ssh.daemon_available
                    else LinuxState.INACTIVE
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "daemon_available": (
                        ssh.daemon_available
                    ),
                    "configuration_files": (
                        ssh.configuration_files
                    ),
                    "directives": dict(
                        ssh.directives
                    ),
                },
            ),
            LinuxResource(
                resource_id=(
                    security_resource_id(
                        identity.host_id,
                        "audit",
                    )
                ),
                kind=(
                    LinuxResourceKind.SECURITY_CONTROL
                ),
                name=(
                    "Linux audit subsystem"
                ),
                state=(
                    LinuxState.ACTIVE
                    if audit.enabled
                    not in {
                        None,
                        0,
                    }
                    else LinuxState.INACTIVE
                    if audit.enabled == 0
                    else LinuxState.UNKNOWN
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "enabled": audit.enabled,
                    "auditd_pid": (
                        audit.auditd_pid
                    ),
                    "rate_limit": (
                        audit.rate_limit
                    ),
                    "backlog_limit": (
                        audit.backlog_limit
                    ),
                    "auditctl_available": (
                        audit.auditctl_available
                    ),
                    "rule_count": (
                        audit.rule_count
                    ),
                },
            ),
            LinuxResource(
                resource_id=(
                    security_resource_id(
                        identity.host_id,
                        "firewall",
                    )
                ),
                kind=(
                    LinuxResourceKind.SECURITY_CONTROL
                ),
                name=(
                    "Host firewall posture"
                ),
                state=(
                    LinuxState.ACTIVE
                    if (
                        firewall.nft_available
                        or firewall.iptables_available
                        or firewall.firewalld_available
                        or firewall.ufw_available
                    )
                    else LinuxState.UNKNOWN
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "nft_available": (
                        firewall.nft_available
                    ),
                    "iptables_available": (
                        firewall.iptables_available
                    ),
                    "firewalld_available": (
                        firewall.firewalld_available
                    ),
                    "ufw_available": (
                        firewall.ufw_available
                    ),
                    "nft_table_count": (
                        firewall.nft_table_count
                    ),
                    "nft_chain_count": (
                        firewall.nft_chain_count
                    ),
                    "iptables_policy_count": (
                        firewall.iptables_policy_count
                    ),
                    "default_drop_policy_count": (
                        firewall.default_drop_policy_count
                    ),
                },
            ),
        )
    )

    severity_counts = Counter(
        observation.severity.value
        for observation
        in observations
    )

    failed_count = sum(
        1
        for observation
        in observations
        if observation.compliant
        is False
    )

    metrics = (
        LinuxMetric(
            resource_id=identity.host_id,
            name=(
                "system.security.observations"
            ),
            value=float(
                len(observations)
            ),
            unit="{observation}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name=(
                "system.security.noncompliant"
            ),
            value=float(
                failed_count
            ),
            unit="{observation}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name=(
                "system.security.suid_sgid_files"
            ),
            value=float(
                len(suid_files)
            ),
            unit="{file}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name=(
                "system.security.lsms"
            ),
            value=float(
                len(modules)
            ),
            unit="{module}",
            timestamp=observed_at,
        ),
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    if len(
        suid_files
    ) >= MAX_SUID_FILES:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SECURITY,
                code=(
                    "suid_scan_limit_reached"
                ),
                message=(
                    "The SUID/SGID inventory "
                    "limit was reached."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "limit": MAX_SUID_FILES,
                },
            )
        )

    if any(
        observation.severity
        == LinuxSecuritySeverity.CRITICAL
        and observation.compliant
        is False
        for observation
        in observations
    ):
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.SECURITY,
                code=(
                    "critical_security_posture"
                ),
                message=(
                    "One or more critical host "
                    "security posture findings "
                    "were observed."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.ERROR
                ),
                observed_at=observed_at,
            )
        )

    return LinuxSecurityCollection(
        identity=identity,
        security_modules=modules,
        ssh=ssh,
        audit=audit,
        firewall=firewall,
        resources=tuple(resources),
        security=tuple(
            observations[
                :MAX_SECURITY_RECORDS
            ]
        ),
        metrics=metrics,
        issues=tuple(issues),
        attributes={
            "security_observation_count": (
                len(observations)
            ),
            "noncompliant_count": (
                failed_count
            ),
            "severity_counts": dict(
                sorted(
                    severity_counts.items()
                )
            ),
            "active_lsms": tuple(
                module.name
                for module
                in modules
                if module.enabled
            ),
            "ssh_available": (
                ssh.daemon_available
            ),
            "audit_enabled": (
                audit.enabled
            ),
            "suid_sgid_count": (
                len(suid_files)
            ),
            "suid_sgid_files": tuple(
                {
                    "path": path,
                    "uid": uid,
                    "gid": gid,
                    "mode": oct(mode),
                }
                for (
                    path,
                    uid,
                    gid,
                    mode,
                )
                in suid_files
            ),
            "sensitive_paths": tuple(
                {
                    "path": value.path,
                    "exists": value.exists,
                    "uid": value.uid,
                    "gid": value.gid,
                    "mode": (
                        oct(value.mode)
                        if value.mode
                        is not None
                        else None
                    ),
                    "world_writable": (
                        value.world_writable
                    ),
                    "group_writable": (
                        value.group_writable
                    ),
                    "symlink": (
                        value.symlink
                    ),
                }
                for value
                in sensitive_paths
            ),
        },
    )


def collect_security_result(
    *,
    identity: LinuxSystemIdentity | None = None,
    users: Sequence[Any] = (),
    processes: Sequence[Any] = (),
    containers: Sequence[Any] = (),
    mounts: Sequence[Any] = (),
    kernel_security: Sequence[
        LinuxSecurityObservation
    ] = (),
) -> LinuxCollectionResult:
    """Collect security through the shared domain contract."""

    collected = collect_security_domain(
        identity=identity,
        users=users,
        processes=processes,
        containers=containers,
        mounts=mounts,
        kernel_security=(
            kernel_security
        ),
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.SECURITY,
        resources=collected.resources,
        security=collected.security,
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
    "LinuxAuditPosture",
    "LinuxFirewallPosture",
    "LinuxSSHPosture",
    "LinuxSecurityCollection",
    "LinuxSecurityModuleState",
    "collect_active_lsms",
    "collect_audit_posture",
    "collect_firewall_posture",
    "collect_security_domain",
    "collect_security_modules",
    "collect_security_result",
    "collect_sensitive_path_posture",
    "collect_ssh_posture",
    "collect_suid_sgid_files",
    "parse_sshd_config",
    "security_resource_id",
]
