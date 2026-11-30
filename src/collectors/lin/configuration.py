"""
Linux operational configuration collector.

Coverage:

- selected live sysctl values from /proc/sys
- persistent sysctl assignments from:
  - /etc/sysctl.conf
  - /etc/sysctl.d
  - /run/sysctl.d
  - /usr/local/lib/sysctl.d
  - /usr/lib/sysctl.d
  - /lib/sysctl.d
- /etc/fstab mount declarations
- /etc/hostname
- /etc/hosts metadata
- /etc/timezone and /etc/localtime metadata
- /etc/default and /etc/sysconfig selected non-secret settings
- systemd manager configuration
- systemd journal configuration
- systemd login configuration
- resource limits configuration
- login defaults
- DNS resolver metadata
- kernel module-load and blacklist configuration
- selected network configuration metadata
- live-versus-persistent sysctl comparisons
- configuration resources, metrics, and issues

Security boundary:

This collector does not recursively copy /etc and does not retain arbitrary
configuration file contents.

Only allowlisted operational directives are collected.

Values are omitted or redacted when their keys suggest they may contain:

- passwords
- passphrases
- tokens
- secrets
- credentials
- API keys
- private keys
- access keys
- connection strings
- proxy credentials
- registry authentication
- encryption keys

For files such as /etc/hosts, the collector retains structured host/address
mappings. It does not retain comments or unrelated text.
"""

from __future__ import annotations

import hashlib
import os
import re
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

ETC_SYSCTL_CONF = Path("/etc/sysctl.conf")

SYSCTL_DIRECTORIES = (
    Path("/usr/lib/sysctl.d"),
    Path("/usr/local/lib/sysctl.d"),
    Path("/lib/sysctl.d"),
    Path("/run/sysctl.d"),
    Path("/etc/sysctl.d"),
)

ETC_FSTAB = Path("/etc/fstab")
ETC_HOSTNAME = Path("/etc/hostname")
ETC_HOSTS = Path("/etc/hosts")
ETC_TIMEZONE = Path("/etc/timezone")
ETC_LOCALTIME = Path("/etc/localtime")
ETC_RESOLV_CONF = Path("/etc/resolv.conf")
ETC_LOGIN_DEFS = Path("/etc/login.defs")
ETC_SECURITY_LIMITS = Path("/etc/security/limits.conf")
ETC_SECURITY_LIMITS_D = Path("/etc/security/limits.d")

SYSTEMD_SYSTEM_CONF = Path("/etc/systemd/system.conf")
SYSTEMD_SYSTEM_CONF_D = Path("/etc/systemd/system.conf.d")
SYSTEMD_JOURNALD_CONF = Path("/etc/systemd/journald.conf")
SYSTEMD_JOURNALD_CONF_D = Path("/etc/systemd/journald.conf.d")
SYSTEMD_LOGIND_CONF = Path("/etc/systemd/logind.conf")
SYSTEMD_LOGIND_CONF_D = Path("/etc/systemd/logind.conf.d")

MODULES_LOAD_PATHS = (
    Path("/usr/lib/modules-load.d"),
    Path("/usr/local/lib/modules-load.d"),
    Path("/run/modules-load.d"),
    Path("/etc/modules-load.d"),
)

MODPROBE_PATHS = (
    Path("/usr/lib/modprobe.d"),
    Path("/usr/local/lib/modprobe.d"),
    Path("/run/modprobe.d"),
    Path("/etc/modprobe.d"),
)

PROC_SYS = Path("/proc/sys")

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_FILES = 100_000
MAX_ENTRIES = 1_000_000
MAX_VALUE_LENGTH = 16 * 1024
MAX_HOST_ALIASES = 10_000
MAX_MOUNT_OPTIONS = 10_000


# ---------------------------------------------------------------------------
# Sensitive-key filtering
# ---------------------------------------------------------------------------

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|passphrase|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key|connection[_-]?string|"
    r"registry[_-]?auth|docker[_-]?config|"
    r"encryption[_-]?key|crypt[_-]?key|keyfile"
    r")"
)

_REDACTED = "[REDACTED]"


# ---------------------------------------------------------------------------
# Live sysctl allowlist
# ---------------------------------------------------------------------------

# These values describe operational and security posture without collecting
# arbitrary application-specific kernel interfaces.

SYSCTL_ALLOWLIST = frozenset(
    {
        # Kernel identity/runtime.
        "kernel.hostname",
        "kernel.domainname",
        "kernel.osrelease",
        "kernel.ostype",
        "kernel.version",
        "kernel.pid_max",
        "kernel.threads-max",
        "kernel.randomize_va_space",
        "kernel.dmesg_restrict",
        "kernel.kptr_restrict",
        "kernel.perf_event_paranoid",
        "kernel.unprivileged_bpf_disabled",
        "kernel.modules_disabled",
        "kernel.panic",
        "kernel.panic_on_oops",
        "kernel.panic_on_warn",
        "kernel.softlockup_panic",
        "kernel.hardlockup_panic",
        "kernel.hung_task_panic",
        "kernel.nmi_watchdog",
        "kernel.watchdog",
        "kernel.core_uses_pid",
        "kernel.core_pattern",
        "kernel.sysrq",
        "kernel.yama.ptrace_scope",

        # Filesystem limits and hardening.
        "fs.file-max",
        "fs.file-nr",
        "fs.inotify.max_user_instances",
        "fs.inotify.max_user_watches",
        "fs.inotify.max_queued_events",
        "fs.protected_hardlinks",
        "fs.protected_symlinks",
        "fs.protected_fifos",
        "fs.protected_regular",
        "fs.suid_dumpable",
        "fs.mount-max",
        "fs.aio-max-nr",
        "fs.aio-nr",
        "fs.nr_open",

        # Virtual memory.
        "vm.swappiness",
        "vm.overcommit_memory",
        "vm.overcommit_ratio",
        "vm.dirty_ratio",
        "vm.dirty_background_ratio",
        "vm.dirty_bytes",
        "vm.dirty_background_bytes",
        "vm.dirty_expire_centisecs",
        "vm.dirty_writeback_centisecs",
        "vm.max_map_count",
        "vm.min_free_kbytes",
        "vm.zone_reclaim_mode",
        "vm.vfs_cache_pressure",
        "vm.panic_on_oom",
        "vm.oom_kill_allocating_task",
        "vm.nr_hugepages",
        "vm.nr_overcommit_hugepages",
        "vm.hugetlb_shm_group",

        # IPv4 host/network posture.
        "net.ipv4.ip_forward",
        "net.ipv4.conf.all.forwarding",
        "net.ipv4.conf.default.forwarding",
        "net.ipv4.conf.all.accept_redirects",
        "net.ipv4.conf.default.accept_redirects",
        "net.ipv4.conf.all.secure_redirects",
        "net.ipv4.conf.default.secure_redirects",
        "net.ipv4.conf.all.send_redirects",
        "net.ipv4.conf.default.send_redirects",
        "net.ipv4.conf.all.accept_source_route",
        "net.ipv4.conf.default.accept_source_route",
        "net.ipv4.conf.all.rp_filter",
        "net.ipv4.conf.default.rp_filter",
        "net.ipv4.conf.all.log_martians",
        "net.ipv4.conf.default.log_martians",
        "net.ipv4.conf.all.arp_ignore",
        "net.ipv4.conf.all.arp_announce",
        "net.ipv4.icmp_echo_ignore_broadcasts",
        "net.ipv4.icmp_ignore_bogus_error_responses",
        "net.ipv4.tcp_syncookies",
        "net.ipv4.tcp_timestamps",
        "net.ipv4.tcp_keepalive_time",
        "net.ipv4.tcp_keepalive_intvl",
        "net.ipv4.tcp_keepalive_probes",
        "net.ipv4.tcp_fin_timeout",
        "net.ipv4.tcp_max_syn_backlog",
        "net.ipv4.tcp_max_tw_buckets",
        "net.ipv4.ip_local_port_range",

        # IPv6.
        "net.ipv6.conf.all.forwarding",
        "net.ipv6.conf.default.forwarding",
        "net.ipv6.conf.all.accept_redirects",
        "net.ipv6.conf.default.accept_redirects",
        "net.ipv6.conf.all.accept_source_route",
        "net.ipv6.conf.default.accept_source_route",
        "net.ipv6.conf.all.accept_ra",
        "net.ipv6.conf.default.accept_ra",
        "net.ipv6.conf.all.disable_ipv6",
        "net.ipv6.conf.default.disable_ipv6",

        # Core networking.
        "net.core.somaxconn",
        "net.core.netdev_max_backlog",
        "net.core.rmem_default",
        "net.core.rmem_max",
        "net.core.wmem_default",
        "net.core.wmem_max",
        "net.core.bpf_jit_enable",
        "net.core.bpf_jit_harden",
        "net.core.bpf_jit_kallsyms",
    }
)


# ---------------------------------------------------------------------------
# Allowlisted configuration fields
# ---------------------------------------------------------------------------

SYSTEMD_SYSTEM_KEYS = frozenset(
    {
        "defaulttimeoutstartsec",
        "defaulttimeoutstopsec",
        "defaultrestartsec",
        "defaultstartlimitintervalsec",
        "defaultstartlimitburst",
        "defaultenvironment",
        "managerenvironment",
        "runtimewatchdogsec",
        "rebootwatchdogsec",
        "kexecwatchdogsec",
        "showstatus",
        "statusunittimeoutsec",
        "defaultstandardoutput",
        "defaultstandarderror",
        "defaultlimitcpu",
        "defaultlimitfsize",
        "defaultlimitdata",
        "defaultlimitstack",
        "defaultlimitcore",
        "defaultlimitrss",
        "defaultlimitnofile",
        "defaultlimitas",
        "defaultlimitnproc",
        "defaultlimitmemlock",
        "defaultlimitlocks",
        "defaultlimitsigpending",
        "defaultlimitmsgqueue",
        "defaultlimitnice",
        "defaultlimitrtprio",
        "defaultlimitrttime",
        "defaultoompolicy",
        "defaultsmackprocesslabel",
        "reloadlimitintervalsec",
    }
)

SYSTEMD_JOURNAL_KEYS = frozenset(
    {
        "storage",
        "compress",
        "seal",
        "splitmode",
        "syncintervalsec",
        "ratelimitintervalsec",
        "ratelimitburst",
        "systemmaxuse",
        "systemkeepfree",
        "systemmaxfilesize",
        "systemmaxfiles",
        "runtimemaxuse",
        "runtimekeepfree",
        "runtimemaxfilesize",
        "runtimemaxfiles",
        "maxretentionsec",
        "maxfilesec",
        "forwardtosyslog",
        "forwardtokmsg",
        "forwardtoconsole",
        "forwardtowall",
        "maxlevelstore",
        "maxlevelsyslog",
        "maxlevelkmsg",
        "maxlevelconsole",
        "maxlevelwall",
        "readkmsg",
        "audit",
    }
)

SYSTEMD_LOGIND_KEYS = frozenset(
    {
        "nautovts",
        "reservevt",
        "killuserprocesses",
        "killonlyusers",
        "killexcludeusers",
        "inhibitdelaymaxsec",
        "userstopdelaysec",
        "handlesuspendkey",
        "handlesuspendkeylongpress",
        "handlehibernatekey",
        "handlehibernatekeylongpress",
        "handlelidswitch",
        "handlelidswitchexternalpower",
        "handlelidswitchdocked",
        "powerkeyignoreinhibited",
        "suspendkeyignoreinhibited",
        "hibernatekeyignoreinhibited",
        "lidSwitchignoreinhibited",
        "holdofftimeoutsec",
        "idletimeoutactionsec",
        "idletimeoutaction",
        "runtimekeepfree",
        "removeipc",
        "inhibitorsmax",
        "sessionsmax",
        "stopidleSessionSec",
    }
)

LOGIN_DEFS_KEYS = frozenset(
    {
        "UID_MIN",
        "UID_MAX",
        "SYS_UID_MIN",
        "SYS_UID_MAX",
        "GID_MIN",
        "GID_MAX",
        "SYS_GID_MIN",
        "SYS_GID_MAX",
        "PASS_MAX_DAYS",
        "PASS_MIN_DAYS",
        "PASS_WARN_AGE",
        "LOGIN_RETRIES",
        "LOGIN_TIMEOUT",
        "UMASK",
        "USERGROUPS_ENAB",
        "ENCRYPT_METHOD",
        "SHA_CRYPT_MIN_ROUNDS",
        "SHA_CRYPT_MAX_ROUNDS",
        "YESCRYPT_COST_FACTOR",
        "CREATE_HOME",
        "DEFAULT_HOME",
        "USERDEL_CMD",
        "CHFN_RESTRICT",
        "CHSH_AUTH",
        "FAIL_DELAY",
        "LOG_OK_LOGINS",
        "LOG_UNKFAIL_ENAB",
        "LASTLOG_UID_MAX",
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
class LinuxConfigurationEntry:
    """One safe Linux configuration observation."""

    namespace: str
    key: str
    value: str | None

    source: str
    line_number: int | None = None

    persistent: bool = True
    active: bool | None = None
    redacted: bool = False

    section: str | None = None

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    observed_at: Any = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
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
class LinuxFstabEntry:
    """One /etc/fstab declaration."""

    source: str
    mount_point: str
    filesystem_type: str
    options: tuple[str, ...]
    dump: int | None = None
    pass_number: int | None = None
    line_number: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxHostMapping:
    """One /etc/hosts mapping."""

    address: str
    canonical_name: str
    aliases: tuple[str, ...] = ()
    line_number: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxLimitEntry:
    """One limits.conf-style declaration."""

    domain: str
    limit_type: str
    item: str
    value: str

    source: str
    line_number: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxModuleConfiguration:
    """Kernel module-load or modprobe configuration."""

    action: str
    module: str

    value: str | None = None
    source: str | None = None
    line_number: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxConfigurationCollection:
    """Detailed configuration-domain collection."""

    identity: LinuxSystemIdentity

    entries: tuple[
        LinuxConfigurationEntry,
        ...
    ] = ()

    fstab: tuple[
        LinuxFstabEntry,
        ...
    ] = ()

    hosts: tuple[
        LinuxHostMapping,
        ...
    ] = ()

    limits: tuple[
        LinuxLimitEntry,
        ...
    ] = ()

    modules: tuple[
        LinuxModuleConfiguration,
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
            "entries",
            "fstab",
            "hosts",
            "limits",
            "modules",
            "resources",
            "relationships",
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
# Generic helpers
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> str | None:
    """Read one bounded text file."""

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

    text = str(value).strip()

    return text[
        :MAX_VALUE_LENGTH
    ] if text else None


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


def _strip_inline_comment(
    line: str,
) -> str:
    """
    Remove an unquoted shell-style comment.

    This is intentionally conservative and does not execute shell syntax.
    """

    quote: str | None = None
    escaped = False

    output: list[str] = []

    for character in line:
        if escaped:
            output.append(character)
            escaped = False
            continue

        if character == "\\":
            output.append(character)
            escaped = True
            continue

        if character in {
            "'",
            '"',
        }:
            if quote is None:
                quote = character
            elif quote == character:
                quote = None

            output.append(character)
            continue

        if (
            character == "#"
            and quote is None
        ):
            break

        output.append(character)

    return "".join(output).strip()


def _safe_value(
    key: str,
    value: Any,
) -> tuple[str | None, bool]:
    """Filter or redact sensitive-looking values."""

    text = _optional_text(value)

    if text is None:
        return (
            None,
            False,
        )

    if _SENSITIVE_KEY.search(key):
        return (
            _REDACTED,
            True,
        )

    return (
        text,
        False,
    )


def configuration_resource_id(
    host_id: str,
    namespace: str,
    key: str,
    source: str,
) -> str:
    """Build stable configuration resource ID."""

    return (
        f"{host_id}/configuration/"
        f"{_digest(namespace + '|' + key + '|' + source)}"
    )


# ---------------------------------------------------------------------------
# Configuration-file precedence
# ---------------------------------------------------------------------------

def _configuration_files(
    main_file: Path | None,
    directories: Sequence[Path],
    pattern: str = "*.conf",
) -> tuple[Path, ...]:
    """
    Return configuration files in increasing precedence.

    Files with the same basename in higher-precedence directories replace
    lower-precedence files, matching systemd/sysctl drop-in conventions.
    """

    selected: dict[str, Path] = {}

    for directory in directories:
        try:
            files = sorted(
                path
                for path
                in directory.glob(pattern)
                if path.is_file()
            )

        except OSError:
            continue

        for path in files:
            selected[path.name] = path

    ordered = tuple(
        selected[name]
        for name
        in sorted(selected)
    )

    if (
        main_file is not None
        and main_file.is_file()
    ):
        return (
            *ordered,
            main_file,
        )

    return ordered


# ---------------------------------------------------------------------------
# Sysctl
# ---------------------------------------------------------------------------

def sysctl_path(
    key: str,
) -> Path:
    """Convert dotted sysctl name to a procfs path."""

    return (
        PROC_SYS
        / key.replace(
            ".",
            "/",
        )
    )


def collect_live_sysctls(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Collect allowlisted live sysctl values."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxConfigurationEntry
    ] = []

    for key in sorted(
        SYSCTL_ALLOWLIST
    ):
        path = sysctl_path(key)

        value = _read_text(
            path,
            maximum_bytes=MAX_VALUE_LENGTH,
        )

        if value is None:
            continue

        safe_value, redacted = (
            _safe_value(
                key,
                value.strip(),
            )
        )

        output.append(
            LinuxConfigurationEntry(
                namespace="sysctl",
                key=key,
                value=safe_value,
                source=str(path),
                persistent=False,
                active=True,
                redacted=redacted,
                observed_at=observed_at,
            )
        )

    return tuple(output)


def parse_sysctl_file(
    text: str,
    *,
    source: str,
    observed_at: Any | None = None,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Parse persistent sysctl assignments."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxConfigurationEntry
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        # A leading '-' means failure to apply the setting is ignored.
        ignore_failure = line.startswith("-")

        if ignore_failure:
            line = line[1:].lstrip()

        if "=" in line:
            key, value = line.split(
                "=",
                1,
            )

        else:
            fields = line.split(
                None,
                1,
            )

            if len(fields) != 2:
                continue

            key, value = fields

        key = key.strip().replace(
            "/",
            ".",
        )

        value = value.strip()

        if not key:
            continue

        # Persistent config can contain keys outside the runtime allowlist.
        # Keep only safe operational families.
        if not (
            key in SYSCTL_ALLOWLIST
            or key.startswith(
                (
                    "kernel.",
                    "fs.",
                    "vm.",
                    "net.ipv4.",
                    "net.ipv6.",
                    "net.core.",
                )
            )
        ):
            continue

        safe_value, redacted = (
            _safe_value(
                key,
                value,
            )
        )

        output.append(
            LinuxConfigurationEntry(
                namespace="sysctl",
                key=key,
                value=safe_value,
                source=source,
                line_number=line_number,
                persistent=True,
                active=None,
                redacted=redacted,
                attributes={
                    "ignore_failure": (
                        ignore_failure
                    ),
                },
                observed_at=observed_at,
            )
        )

    return tuple(output)


def collect_persistent_sysctls(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Collect persistent sysctl assignments."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxConfigurationEntry
    ] = []

    files = _configuration_files(
        ETC_SYSCTL_CONF,
        SYSCTL_DIRECTORIES,
    )

    for path in files[
        :MAX_FILES
    ]:
        text = _read_text(path)

        if text is None:
            continue

        output.extend(
            parse_sysctl_file(
                text,
                source=str(path),
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_ENTRIES:
            break

    return tuple(
        output[
            :MAX_ENTRIES
        ]
    )


def compare_sysctls(
    live: Sequence[
        LinuxConfigurationEntry
    ],
    persistent: Sequence[
        LinuxConfigurationEntry
    ],
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Mark final persistent sysctl assignments as active or drifted."""

    live_values = {
        entry.key: entry.value
        for entry
        in live
    }

    # Later files and lines win.
    final_persistent: dict[
        str,
        LinuxConfigurationEntry
    ] = {}

    for entry in persistent:
        final_persistent[
            entry.key
        ] = entry

    output: list[
        LinuxConfigurationEntry
    ] = []

    for entry in persistent:
        is_final = (
            final_persistent.get(
                entry.key
            )
            is entry
        )

        active: bool | None = None

        attributes = dict(
            entry.attributes
        )

        attributes[
            "effective_persistent_assignment"
        ] = is_final

        if is_final:
            live_value = live_values.get(
                entry.key
            )

            if live_value is not None:
                active = (
                    live_value
                    == entry.value
                )

                attributes[
                    "live_value"
                ] = live_value

        output.append(
            LinuxConfigurationEntry(
                namespace=entry.namespace,
                key=entry.key,
                value=entry.value,
                source=entry.source,
                line_number=(
                    entry.line_number
                ),
                persistent=(
                    entry.persistent
                ),
                active=active,
                redacted=entry.redacted,
                section=entry.section,
                attributes=attributes,
                observed_at=(
                    entry.observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Generic INI configuration
# ---------------------------------------------------------------------------

def parse_ini_configuration(
    text: str,
    *,
    source: str,
    namespace: str,
    allowed_keys: frozenset[str],
    observed_at: Any | None = None,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Parse allowlisted INI-style configuration."""

    observed_at = (
        observed_at
        or utc_now()
    )

    section: str | None = None

    output: list[
        LinuxConfigurationEntry
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        if (
            line.startswith("[")
            and line.endswith("]")
        ):
            section = line[1:-1].strip()
            continue

        if "=" not in line:
            continue

        key, value = line.split(
            "=",
            1,
        )

        key = key.strip()
        value = value.strip()

        if key.lower() not in {
            item.lower()
            for item
            in allowed_keys
        }:
            continue

        safe_value, redacted = (
            _safe_value(
                key,
                value,
            )
        )

        output.append(
            LinuxConfigurationEntry(
                namespace=namespace,
                key=key,
                value=safe_value,
                source=source,
                line_number=line_number,
                persistent=True,
                active=None,
                redacted=redacted,
                section=section,
                observed_at=observed_at,
            )
        )

    return tuple(output)


def _collect_ini_family(
    *,
    main_file: Path,
    dropin_directory: Path,
    namespace: str,
    allowed_keys: frozenset[str],
    observed_at: Any,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Collect one INI configuration family."""

    output: list[
        LinuxConfigurationEntry
    ] = []

    files = _configuration_files(
        main_file,
        (
            dropin_directory,
        ),
    )

    for path in files:
        text = _read_text(path)

        if text is None:
            continue

        output.extend(
            parse_ini_configuration(
                text,
                source=str(path),
                namespace=namespace,
                allowed_keys=(
                    allowed_keys
                ),
                observed_at=(
                    observed_at
                ),
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# fstab
# ---------------------------------------------------------------------------

def _decode_fstab_field(
    value: str,
) -> str:
    """Decode common fstab octal escapes."""

    return re.sub(
        r"\\([0-7]{3})",
        lambda match: chr(
            int(
                match.group(1),
                8,
            )
        ),
        value,
    )


def _redact_options(
    options: Sequence[str],
) -> tuple[str, ...]:
    """Redact secret-bearing mount option values."""

    output: list[str] = []

    for option in options[
        :MAX_MOUNT_OPTIONS
    ]:
        selected = option.strip()

        if not selected:
            continue

        if "=" in selected:
            key, value = (
                selected.split(
                    "=",
                    1,
                )
            )

            if _SENSITIVE_KEY.search(
                key
            ):
                output.append(
                    key
                    + "="
                    + _REDACTED
                )
            else:
                output.append(
                    key
                    + "="
                    + value[
                        :MAX_VALUE_LENGTH
                    ]
                )
        else:
            output.append(
                selected
            )

    return tuple(
        dict.fromkeys(output)
    )


def parse_fstab(
    text: str,
) -> tuple[
    LinuxFstabEntry,
    ...
]:
    """Parse /etc/fstab safely."""

    output: list[
        LinuxFstabEntry
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        fields = line.split()

        if len(fields) < 4:
            continue

        source = _decode_fstab_field(
            fields[0]
        )

        mount_point = (
            _decode_fstab_field(
                fields[1]
            )
        )

        filesystem_type = fields[2]

        options = _redact_options(
            fields[3].split(",")
        )

        output.append(
            LinuxFstabEntry(
                source=source,
                mount_point=mount_point,
                filesystem_type=(
                    filesystem_type
                ),
                options=options,
                dump=(
                    _safe_int(
                        fields[4]
                    )
                    if len(fields) > 4
                    else None
                ),
                pass_number=(
                    _safe_int(
                        fields[5]
                    )
                    if len(fields) > 5
                    else None
                ),
                line_number=(
                    line_number
                ),
            )
        )

    return tuple(output)


def collect_fstab(
) -> tuple[
    LinuxFstabEntry,
    ...
]:
    """Collect persistent filesystem declarations."""

    text = _read_text(
        ETC_FSTAB
    )

    return (
        parse_fstab(text)
        if text is not None
        else ()
    )


# ---------------------------------------------------------------------------
# hosts and resolver metadata
# ---------------------------------------------------------------------------

def parse_hosts(
    text: str,
) -> tuple[
    LinuxHostMapping,
    ...
]:
    """Parse /etc/hosts."""

    output: list[
        LinuxHostMapping
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        fields = line.split()

        if len(fields) < 2:
            continue

        output.append(
            LinuxHostMapping(
                address=fields[0],
                canonical_name=fields[1],
                aliases=tuple(
                    fields[
                        2:
                        2
                        + MAX_HOST_ALIASES
                    ]
                ),
                line_number=(
                    line_number
                ),
            )
        )

    return tuple(output)


def collect_hosts(
) -> tuple[
    LinuxHostMapping,
    ...
]:
    """Collect structured hosts mappings."""

    text = _read_text(
        ETC_HOSTS
    )

    return (
        parse_hosts(text)
        if text is not None
        else ()
    )


def collect_identity_configuration(
    *,
    observed_at: Any,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Collect hostname, timezone, and resolver metadata."""

    output: list[
        LinuxConfigurationEntry
    ] = []

    for (
        namespace,
        key,
        path,
    ) in (
        (
            "host",
            "hostname",
            ETC_HOSTNAME,
        ),
        (
            "time",
            "timezone",
            ETC_TIMEZONE,
        ),
    ):
        value = _read_text(
            path,
            maximum_bytes=64 * 1024,
        )

        if value is None:
            continue

        output.append(
            LinuxConfigurationEntry(
                namespace=namespace,
                key=key,
                value=_optional_text(value),
                source=str(path),
                persistent=True,
                active=None,
                observed_at=observed_at,
            )
        )

    try:
        localtime_target = (
            os.readlink(
                ETC_LOCALTIME
            )
        )
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        localtime_target = None

    if localtime_target:
        output.append(
            LinuxConfigurationEntry(
                namespace="time",
                key="localtime_target",
                value=localtime_target,
                source=str(
                    ETC_LOCALTIME
                ),
                persistent=True,
                active=True,
                observed_at=observed_at,
            )
        )

    try:
        resolv_target = (
            os.readlink(
                ETC_RESOLV_CONF
            )
        )
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        resolv_target = None

    if resolv_target:
        output.append(
            LinuxConfigurationEntry(
                namespace="resolver",
                key="resolv_conf_target",
                value=resolv_target,
                source=str(
                    ETC_RESOLV_CONF
                ),
                persistent=True,
                active=True,
                observed_at=observed_at,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# login.defs
# ---------------------------------------------------------------------------

def parse_login_defs(
    text: str,
    *,
    source: str,
    observed_at: Any,
) -> tuple[
    LinuxConfigurationEntry,
    ...
]:
    """Parse allowlisted login.defs settings."""

    output: list[
        LinuxConfigurationEntry
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        fields = line.split(
            None,
            1,
        )

        if len(fields) != 2:
            continue

        key, value = fields

        if key not in LOGIN_DEFS_KEYS:
            continue

        safe_value, redacted = (
            _safe_value(
                key,
                value,
            )
        )

        output.append(
            LinuxConfigurationEntry(
                namespace="login",
                key=key,
                value=safe_value,
                source=source,
                line_number=line_number,
                persistent=True,
                active=None,
                redacted=redacted,
                observed_at=observed_at,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# limits.conf
# ---------------------------------------------------------------------------

def parse_limits(
    text: str,
    *,
    source: str,
) -> tuple[
    LinuxLimitEntry,
    ...
]:
    """Parse limits.conf-style declarations."""

    output: list[
        LinuxLimitEntry
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        fields = line.split()

        if len(fields) < 4:
            continue

        domain = fields[0]
        limit_type = fields[1]
        item = fields[2]
        value = fields[3]

        if limit_type not in {
            "soft",
            "hard",
            "-",
        }:
            continue

        output.append(
            LinuxLimitEntry(
                domain=domain[
                    :MAX_VALUE_LENGTH
                ],
                limit_type=limit_type,
                item=item[
                    :MAX_VALUE_LENGTH
                ],
                value=value[
                    :MAX_VALUE_LENGTH
                ],
                source=source,
                line_number=line_number,
            )
        )

    return tuple(output)


def collect_limits(
) -> tuple[
    LinuxLimitEntry,
    ...
]:
    """Collect PAM resource-limit configuration."""

    output: list[
        LinuxLimitEntry
    ] = []

    files: list[Path] = []

    if ETC_SECURITY_LIMITS.is_file():
        files.append(
            ETC_SECURITY_LIMITS
        )

    try:
        files.extend(
            sorted(
                path
                for path
                in ETC_SECURITY_LIMITS_D.glob(
                    "*.conf"
                )
                if path.is_file()
            )
        )
    except OSError:
        pass

    for path in files[
        :MAX_FILES
    ]:
        text = _read_text(path)

        if text is None:
            continue

        output.extend(
            parse_limits(
                text,
                source=str(path),
            )
        )

    return tuple(
        output[
            :MAX_ENTRIES
        ]
    )


# ---------------------------------------------------------------------------
# Module configuration
# ---------------------------------------------------------------------------

def parse_modules_load(
    text: str,
    *,
    source: str,
) -> tuple[
    LinuxModuleConfiguration,
    ...
]:
    """Parse modules-load.d files."""

    output: list[
        LinuxModuleConfiguration
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        module = line.split()[0]

        output.append(
            LinuxModuleConfiguration(
                action="load",
                module=module,
                source=source,
                line_number=line_number,
            )
        )

    return tuple(output)


def parse_modprobe_configuration(
    text: str,
    *,
    source: str,
) -> tuple[
    LinuxModuleConfiguration,
    ...
]:
    """Parse safe modprobe configuration directives."""

    output: list[
        LinuxModuleConfiguration
    ] = []

    for line_number, raw_line in enumerate(
        text.splitlines(),
        start=1,
    ):
        line = _strip_inline_comment(
            raw_line
        )

        if not line:
            continue

        fields = line.split(
            None,
            2,
        )

        if len(fields) < 2:
            continue

        action = fields[0].lower()
        module = fields[1]

        if action not in {
            "blacklist",
            "install",
            "remove",
            "softdep",
            "options",
            "alias",
        }:
            continue

        value = (
            fields[2]
            if len(fields) > 2
            else None
        )

        # Module option values can contain secrets for unusual drivers.
        # Store option names only.
        if (
            action == "options"
            and value
        ):
            option_names = tuple(
                item.split(
                    "=",
                    1,
                )[0]
                for item
                in value.split()
                if item
            )

            value = " ".join(
                option_names
            )

        elif (
            value is not None
            and _SENSITIVE_KEY.search(
                value
            )
        ):
            value = _REDACTED

        output.append(
            LinuxModuleConfiguration(
                action=action,
                module=module,
                value=_optional_text(
                    value
                ),
                source=source,
                line_number=line_number,
            )
        )

    return tuple(output)


def collect_module_configuration(
) -> tuple[
    LinuxModuleConfiguration,
    ...
]:
    """Collect module loading and blacklist posture."""

    output: list[
        LinuxModuleConfiguration
    ] = []

    for directory in (
        *MODULES_LOAD_PATHS,
        *MODPROBE_PATHS,
    ):
        try:
            files = sorted(
                path
                for path
                in directory.glob("*.conf")
                if path.is_file()
            )
        except OSError:
            continue

        for path in files[
            :MAX_FILES
        ]:
            text = _read_text(path)

            if text is None:
                continue

            if directory in MODULES_LOAD_PATHS:
                output.extend(
                    parse_modules_load(
                        text,
                        source=str(path),
                    )
                )
            else:
                output.extend(
                    parse_modprobe_configuration(
                        text,
                        source=str(path),
                    )
                )

            if len(output) >= MAX_ENTRIES:
                return tuple(
                    output[
                        :MAX_ENTRIES
                    ]
                )

    return tuple(output)


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _entry_state(
    entry: LinuxConfigurationEntry,
) -> LinuxState:
    """Map configuration drift to resource state."""

    if entry.active is False:
        return LinuxState.DEGRADED

    if entry.active is True:
        return LinuxState.ACTIVE

    return LinuxState.UNKNOWN


def _entry_attributes(
    entry: LinuxConfigurationEntry,
) -> Mapping[str, Any]:
    """Build configuration resource attributes."""

    return MappingProxyType(
        {
            "namespace": entry.namespace,
            "key": entry.key,
            "value": entry.value,
            "source": entry.source,
            "line_number": (
                entry.line_number
            ),
            "persistent": (
                entry.persistent
            ),
            "active": entry.active,
            "redacted": (
                entry.redacted
            ),
            "section": entry.section,
            **dict(entry.attributes),
        }
    )


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_configuration_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxConfigurationCollection:
    """Collect bounded Linux operational configuration."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    live_sysctl = (
        collect_live_sysctls(
            observed_at=observed_at
        )
    )

    persistent_sysctl = (
        collect_persistent_sysctls(
            observed_at=observed_at
        )
    )

    persistent_sysctl = (
        compare_sysctls(
            live_sysctl,
            persistent_sysctl,
        )
    )

    entries: list[
        LinuxConfigurationEntry
    ] = [
        *live_sysctl,
        *persistent_sysctl,
    ]

    entries.extend(
        collect_identity_configuration(
            observed_at=observed_at
        )
    )

    entries.extend(
        _collect_ini_family(
            main_file=(
                SYSTEMD_SYSTEM_CONF
            ),
            dropin_directory=(
                SYSTEMD_SYSTEM_CONF_D
            ),
            namespace=(
                "systemd.manager"
            ),
            allowed_keys=(
                SYSTEMD_SYSTEM_KEYS
            ),
            observed_at=observed_at,
        )
    )

    entries.extend(
        _collect_ini_family(
            main_file=(
                SYSTEMD_JOURNALD_CONF
            ),
            dropin_directory=(
                SYSTEMD_JOURNALD_CONF_D
            ),
            namespace=(
                "systemd.journal"
            ),
            allowed_keys=(
                SYSTEMD_JOURNAL_KEYS
            ),
            observed_at=observed_at,
        )
    )

    entries.extend(
        _collect_ini_family(
            main_file=(
                SYSTEMD_LOGIND_CONF
            ),
            dropin_directory=(
                SYSTEMD_LOGIND_CONF_D
            ),
            namespace=(
                "systemd.login"
            ),
            allowed_keys=(
                SYSTEMD_LOGIND_KEYS
            ),
            observed_at=observed_at,
        )
    )

    login_defs_text = _read_text(
        ETC_LOGIN_DEFS
    )

    if login_defs_text is not None:
        entries.extend(
            parse_login_defs(
                login_defs_text,
                source=str(
                    ETC_LOGIN_DEFS
                ),
                observed_at=(
                    observed_at
                ),
            )
        )

    entries = entries[
        :MAX_ENTRIES
    ]

    fstab = collect_fstab()
    hosts = collect_hosts()
    limits = collect_limits()
    modules = (
        collect_module_configuration()
    )

    drifted_sysctls = tuple(
        entry
        for entry
        in persistent_sysctl
        if entry.active is False
        and entry.attributes.get(
            "effective_persistent_assignment"
        )
        is True
    )

    redacted_count = sum(
        1
        for entry
        in entries
        if entry.redacted
    )

    if drifted_sysctls:
        issues.append(
            LinuxCollectorIssue(
                domain=(
                    LinuxDomain.CONFIGURATION
                ),
                code=(
                    "persistent_sysctl_drift"
                ),
                message=(
                    f"{len(drifted_sysctls)} "
                    "effective persistent sysctl "
                    "setting(s) differ from live values."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "keys": tuple(
                        entry.key
                        for entry
                        in drifted_sysctls[
                            :1000
                        ]
                    ),
                    "count": len(
                        drifted_sysctls
                    ),
                },
            )
        )

    if len(entries) >= MAX_ENTRIES:
        issues.append(
            LinuxCollectorIssue(
                domain=(
                    LinuxDomain.CONFIGURATION
                ),
                code=(
                    "configuration_limit_reached"
                ),
                message=(
                    "The maximum configuration "
                    "entry limit was reached."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "limit": MAX_ENTRIES,
                },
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

    for entry in entries:
        resource_id = (
            configuration_resource_id(
                identity.host_id,
                entry.namespace,
                entry.key,
                entry.source,
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.CONFIGURATION
                ),
                name=(
                    entry.namespace
                    + ":"
                    + entry.key
                ),
                state=_entry_state(
                    entry
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes=(
                    _entry_attributes(
                        entry
                    )
                ),
                labels={
                    "configuration.namespace": (
                        entry.namespace
                    ),
                    "configuration.key": (
                        entry.key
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
            )
        )

    for item in fstab:
        key = (
            item.mount_point
            + "|"
            + item.source
        )

        resource_id = (
            configuration_resource_id(
                identity.host_id,
                "fstab",
                key,
                str(ETC_FSTAB),
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.CONFIGURATION
                ),
                name=(
                    "fstab:"
                    + item.mount_point
                ),
                state=LinuxState.UNKNOWN,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "namespace": "fstab",
                    "source": item.source,
                    "mount_point": (
                        item.mount_point
                    ),
                    "filesystem_type": (
                        item.filesystem_type
                    ),
                    "options": item.options,
                    "dump": item.dump,
                    "pass_number": (
                        item.pass_number
                    ),
                    "line_number": (
                        item.line_number
                    ),
                },
            )
        )

    for item in hosts:
        resource_id = (
            configuration_resource_id(
                identity.host_id,
                "hosts",
                (
                    item.address
                    + "|"
                    + item.canonical_name
                ),
                str(ETC_HOSTS),
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=(
                    LinuxResourceKind.CONFIGURATION
                ),
                name=(
                    item.canonical_name
                ),
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "namespace": "hosts",
                    "address": item.address,
                    "canonical_name": (
                        item.canonical_name
                    ),
                    "aliases": item.aliases,
                    "line_number": (
                        item.line_number
                    ),
                },
            )
        )

    for item in limits:
        key = "|".join(
            (
                item.domain,
                item.limit_type,
                item.item,
                item.source,
            )
        )

        resources.append(
            LinuxResource(
                resource_id=(
                    configuration_resource_id(
                        identity.host_id,
                        "limits",
                        key,
                        item.source,
                    )
                ),
                kind=(
                    LinuxResourceKind.CONFIGURATION
                ),
                name=(
                    "limit:"
                    + item.domain
                    + ":"
                    + item.item
                ),
                state=LinuxState.UNKNOWN,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "namespace": "limits",
                    "domain": item.domain,
                    "limit_type": (
                        item.limit_type
                    ),
                    "item": item.item,
                    "value": item.value,
                    "source": item.source,
                    "line_number": (
                        item.line_number
                    ),
                },
            )
        )

    for item in modules:
        key = "|".join(
            (
                item.action,
                item.module,
                item.source or "",
            )
        )

        resources.append(
            LinuxResource(
                resource_id=(
                    configuration_resource_id(
                        identity.host_id,
                        "kernel.module",
                        key,
                        item.source or "",
                    )
                ),
                kind=(
                    LinuxResourceKind.CONFIGURATION
                ),
                name=(
                    item.action
                    + ":"
                    + item.module
                ),
                state=LinuxState.UNKNOWN,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "namespace": (
                        "kernel.module"
                    ),
                    "action": item.action,
                    "module": item.module,
                    "value": item.value,
                    "source": item.source,
                    "line_number": (
                        item.line_number
                    ),
                },
            )
        )

    namespace_counts = Counter(
        entry.namespace
        for entry
        in entries
    )

    metrics.extend(
        (
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.entries"
                ),
                value=float(
                    len(entries)
                ),
                unit="{entry}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.sysctl.live"
                ),
                value=float(
                    len(live_sysctl)
                ),
                unit="{setting}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.sysctl.persistent"
                ),
                value=float(
                    len(
                        persistent_sysctl
                    )
                ),
                unit="{setting}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.sysctl.drifted"
                ),
                value=float(
                    len(
                        drifted_sysctls
                    )
                ),
                unit="{setting}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.fstab_entries"
                ),
                value=float(
                    len(fstab)
                ),
                unit="{entry}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.limits"
                ),
                value=float(
                    len(limits)
                ),
                unit="{entry}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.module_rules"
                ),
                value=float(
                    len(modules)
                ),
                unit="{rule}",
                timestamp=observed_at,
            ),
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.redacted"
                ),
                value=float(
                    redacted_count
                ),
                unit="{entry}",
                timestamp=observed_at,
            ),
        )
    )

    for namespace, count in sorted(
        namespace_counts.items()
    ):
        metrics.append(
            LinuxMetric(
                resource_id=(
                    identity.host_id
                ),
                name=(
                    "system.configuration.by_namespace"
                ),
                value=float(count),
                unit="{entry}",
                timestamp=observed_at,
                dimensions={
                    "configuration.namespace": (
                        namespace
                    ),
                },
            )
        )

    return LinuxConfigurationCollection(
        identity=identity,
        entries=tuple(entries),
        fstab=fstab,
        hosts=hosts,
        limits=limits,
        modules=modules,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=tuple(metrics),
        issues=tuple(issues),
        attributes={
            "configuration_entry_count": (
                len(entries)
            ),
            "live_sysctl_count": (
                len(live_sysctl)
            ),
            "persistent_sysctl_count": (
                len(
                    persistent_sysctl
                )
            ),
            "drifted_sysctl_count": (
                len(
                    drifted_sysctls
                )
            ),
            "fstab_entry_count": (
                len(fstab)
            ),
            "host_mapping_count": (
                len(hosts)
            ),
            "limit_entry_count": (
                len(limits)
            ),
            "module_rule_count": (
                len(modules)
            ),
            "redacted_entry_count": (
                redacted_count
            ),
            "namespaces": dict(
                sorted(
                    namespace_counts.items()
                )
            ),
        },
    )


def collect_configuration_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect configuration through the shared domain contract."""

    collected = (
        collect_configuration_domain(
            identity=identity
        )
    )

    return LinuxCollectionResult(
        domain=(
            LinuxDomain.CONFIGURATION
        ),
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
    "LinuxConfigurationCollection",
    "LinuxConfigurationEntry",
    "LinuxFstabEntry",
    "LinuxHostMapping",
    "LinuxLimitEntry",
    "LinuxModuleConfiguration",
    "SYSCTL_ALLOWLIST",
    "collect_configuration_domain",
    "collect_configuration_result",
    "collect_fstab",
    "collect_hosts",
    "collect_identity_configuration",
    "collect_limits",
    "collect_live_sysctls",
    "collect_module_configuration",
    "collect_persistent_sysctls",
    "compare_sysctls",
    "configuration_resource_id",
    "parse_fstab",
    "parse_hosts",
    "parse_ini_configuration",
    "parse_limits",
    "parse_login_defs",
    "parse_modprobe_configuration",
    "parse_modules_load",
    "parse_sysctl_file",
    "sysctl_path",
]
