"""
Linux kernel inventory, posture, and telemetry collector.

Coverage:

- kernel identity and release
- loaded kernel modules
- module sizes, references, dependencies, state, taint, and signatures
- kernel taint mask and decoded taint reasons
- kernel lockdown state
- CPU vulnerability and mitigation status
- Secure Boot state where exposed by EFI variables
- kernel command-line parameters with sensitive values redacted
- entropy availability and pool size
- panic and watchdog posture
- core-dump naming posture
- address-space randomization
- unprivileged BPF posture and BPF JIT state
- kernel pointer and dmesg restrictions
- protected hardlink, symlink, FIFO, and regular-file posture
- perf-event and ptrace restrictions
- module-loading disablement
- SysRq posture
- key kernel limits
- kernel security observations and metrics

Primary sources:

- platform and uname
- /proc/modules
- /proc/cmdline
- /proc/sys
- /proc/sys/kernel/tainted
- /sys/module
- /sys/kernel/security/lockdown
- /sys/devices/system/cpu/vulnerabilities
- /sys/firmware/efi/efivars
- /proc/sys/kernel/random

Security boundary:

This collector reads kernel-generated inventory and configuration posture.
It does not:

- load or unload modules
- change sysctl values
- access /dev/mem or kernel memory
- read kernel keyrings
- read private keys
- execute eBPF programs
- modify lockdown, Secure Boot, watchdog, panic, or audit settings

Kernel command-line values with credential-like names are redacted before
retention.
"""

from __future__ import annotations

import hashlib
import os
import platform
import re
import struct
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
    LinuxMetricType,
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
# Paths and limits
# ---------------------------------------------------------------------------

PROC_MODULES = Path("/proc/modules")
PROC_CMDLINE = Path("/proc/cmdline")
PROC_SYS = Path("/proc/sys")

SYS_MODULE = Path("/sys/module")
SYS_LOCKDOWN = Path("/sys/kernel/security/lockdown")
SYS_VULNERABILITIES = Path(
    "/sys/devices/system/cpu/vulnerabilities"
)
SYS_EFI_VARS = Path("/sys/firmware/efi/efivars")

MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_MODULES = 1_000_000
MAX_VULNERABILITIES = 10_000
MAX_COMMAND_LINE_ARGUMENTS = 16_384
MAX_ARGUMENT_LENGTH = 16 * 1024
MAX_DEPENDENCIES = 100_000

_SECURE_BOOT_VARIABLE_PREFIX = (
    "SecureBoot-"
)

_SENSITIVE_KEY = re.compile(
    r"(?i)(?:"
    r"password|passwd|pwd|secret|token|credential|"
    r"access[_-]?key|secret[_-]?key|private[_-]?key|"
    r"client[_-]?secret|authorization|auth[_-]?token|"
    r"api[_-]?key|session[_-]?key|connection[_-]?string|"
    r"iscsi.*(?:password|secret)|cryptkey|rd.luks.key"
    r")"
)

_REDACTED = "[REDACTED]"


# ---------------------------------------------------------------------------
# Kernel taint definitions
# ---------------------------------------------------------------------------

# Linux kernel taint bits are stable public ABI. Newer kernels may expose
# bits not known to this collector; those remain visible in the raw mask.

_KERNEL_TAINTS = MappingProxyType(
    {
        0: (
            "proprietary_module",
            "A proprietary module was loaded.",
        ),
        1: (
            "forced_module",
            "A module was forcibly loaded.",
        ),
        2: (
            "unsafe_smp",
            "The kernel is running on unsupported SMP hardware.",
        ),
        3: (
            "forced_unload",
            "A module was forcibly unloaded.",
        ),
        4: (
            "machine_check",
            "A machine-check exception occurred.",
        ),
        5: (
            "bad_page",
            "A bad page or page-release condition occurred.",
        ),
        6: (
            "user_requested",
            "The kernel was tainted by user request.",
        ),
        7: (
            "die_or_oops",
            "A kernel die, BUG, or Oops occurred.",
        ),
        8: (
            "acpi_override",
            "An ACPI table was overridden.",
        ),
        9: (
            "warning",
            "A kernel warning occurred.",
        ),
        10: (
            "staging_driver",
            "A staging driver was loaded.",
        ),
        11: (
            "firmware_workaround",
            "A firmware workaround was applied.",
        ),
        12: (
            "out_of_tree_module",
            "An externally built module was loaded.",
        ),
        13: (
            "unsigned_module",
            "An unsigned module was loaded.",
        ),
        14: (
            "soft_lockup",
            "A soft lockup occurred.",
        ),
        15: (
            "live_patch",
            "The kernel was live patched.",
        ),
        16: (
            "auxiliary",
            "An auxiliary taint condition was recorded.",
        ),
        17: (
            "struct_randomization",
            "A struct-randomization plugin was used.",
        ),
        18: (
            "in_kernel_test",
            "An in-kernel test was executed.",
        ),
        19: (
            "userspace_component",
            "A userspace component tainted the kernel.",
        ),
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
class LinuxKernelTaint:
    """One decoded kernel taint bit."""

    bit: int
    name: str
    description: str


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxKernelModule:
    """One loaded Linux kernel module."""

    name: str
    size_bytes: int | None = None
    reference_count: int | None = None
    dependencies: tuple[str, ...] = ()
    state: str | None = None
    address: str | None = None

    version: str | None = None
    source_version: str | None = None

    taint: str | None = None
    signature_id: str | None = None
    signer: str | None = None
    signature_key: str | None = None
    signature_hash: str | None = None

    built_in: bool = False
    parameters: tuple[str, ...] = ()

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxKernelVulnerability:
    """One kernel CPU-vulnerability status."""

    name: str
    status: str
    vulnerable: bool | None
    mitigated: bool | None
    detail: str | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxKernelPosture:
    """Kernel runtime and security posture."""

    kernel_name: str
    kernel_release: str
    kernel_version: str
    architecture: str

    command_line: tuple[str, ...] = ()

    taint_mask: int = 0
    taints: tuple[LinuxKernelTaint, ...] = ()

    lockdown_mode: str | None = None
    secure_boot: bool | None = None

    entropy_available_bits: int | None = None
    entropy_pool_size_bits: int | None = None

    panic_seconds: int | None = None
    panic_on_oops: bool | None = None
    panic_on_warn: bool | None = None
    softlockup_panic: bool | None = None
    hardlockup_panic: bool | None = None
    hung_task_panic: bool | None = None
    nmi_watchdog: bool | None = None
    watchdog: bool | None = None

    address_space_randomization: int | None = None
    dmesg_restrict: bool | None = None
    kptr_restrict: int | None = None
    perf_event_paranoid: int | None = None
    yama_ptrace_scope: int | None = None

    modules_disabled: bool | None = None
    unprivileged_bpf_disabled: int | None = None
    bpf_jit_enabled: bool | None = None
    bpf_jit_harden: int | None = None
    bpf_jit_kallsyms: bool | None = None

    protected_hardlinks: bool | None = None
    protected_symlinks: bool | None = None
    protected_fifos: int | None = None
    protected_regular: int | None = None

    sysrq: int | None = None

    pid_max: int | None = None
    threads_max: int | None = None
    file_max: int | None = None

    core_pattern: str | None = None
    core_uses_pid: bool | None = None
    suid_dumpable: int | None = None

    observed_at: Any = field(
        default_factory=utc_now
    )


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxKernelCollection:
    """Detailed kernel-domain collection."""

    identity: LinuxSystemIdentity

    posture: LinuxKernelPosture
    modules: tuple[LinuxKernelModule, ...] = ()
    vulnerabilities: tuple[
        LinuxKernelVulnerability,
        ...
    ] = ()

    resources: tuple[LinuxResource, ...] = ()
    metrics: tuple[LinuxMetric, ...] = ()
    security: tuple[
        LinuxSecurityObservation,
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
            "modules",
            "vulnerabilities",
            "resources",
            "metrics",
            "security",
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
# File helpers
# ---------------------------------------------------------------------------

def _read_bytes(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> bytes | None:
    """Read one bounded kernel interface."""

    try:
        with path.open("rb") as stream:
            return stream.read(
                maximum_bytes
            )

    except (
        FileNotFoundError,
        PermissionError,
        IsADirectoryError,
        OSError,
    ):
        return None


def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_FILE_BYTES,
) -> str | None:
    """Read one bounded kernel text interface."""

    content = _read_bytes(
        path,
        maximum_bytes=maximum_bytes,
    )

    if content is None:
        return None

    return content.decode(
        "utf-8",
        errors="replace",
    ).strip()


def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    text = str(value).strip()

    return text if text else None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse an optional kernel integer."""

    if value is None:
        return None

    try:
        return int(
            str(value).strip(),
            10,
        )

    except ValueError:
        return None


def _read_int(
    relative_path: str,
) -> int | None:
    """Read an integer below /proc/sys."""

    return _safe_int(
        _read_text(
            PROC_SYS / relative_path,
            maximum_bytes=4096,
        )
    )


def _read_bool(
    relative_path: str,
) -> bool | None:
    """Read a 0/1 boolean below /proc/sys."""

    value = _read_int(
        relative_path
    )

    if value is None:
        return None

    return value != 0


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


# ---------------------------------------------------------------------------
# Resource IDs
# ---------------------------------------------------------------------------

def kernel_resource_id(
    host_id: str,
) -> str:
    """Build the host kernel resource ID."""

    return f"{host_id}/kernel"


def kernel_module_resource_id(
    host_id: str,
    module_name: str,
) -> str:
    """Build a stable module resource ID."""

    return (
        f"{host_id}/kernel-module/"
        f"{_digest(module_name)}"
    )


def vulnerability_resource_id(
    host_id: str,
    vulnerability_name: str,
) -> str:
    """Build a stable vulnerability-status resource ID."""

    return (
        f"{host_id}/kernel-vulnerability/"
        f"{_digest(vulnerability_name)}"
    )


# ---------------------------------------------------------------------------
# Kernel command line
# ---------------------------------------------------------------------------

def redact_kernel_command_line(
    text: str,
) -> tuple[str, ...]:
    """Parse and redact the kernel command line."""

    output: list[str] = []

    for raw_argument in text.split()[
        :MAX_COMMAND_LINE_ARGUMENTS
    ]:
        argument = raw_argument[
            :MAX_ARGUMENT_LENGTH
        ]

        if "=" not in argument:
            output.append(argument)
            continue

        key, value = argument.split(
            "=",
            1,
        )

        if _SENSITIVE_KEY.search(key):
            output.append(
                key
                + "="
                + _REDACTED
            )
        else:
            output.append(
                key
                + "="
                + value
            )

    return tuple(output)


def collect_kernel_command_line(
) -> tuple[str, ...]:
    """Collect filtered boot parameters."""

    text = _read_text(
        PROC_CMDLINE,
        maximum_bytes=1024 * 1024,
    )

    return (
        redact_kernel_command_line(text)
        if text
        else ()
    )


# ---------------------------------------------------------------------------
# Kernel modules
# ---------------------------------------------------------------------------

def parse_proc_modules(
    text: str,
    *,
    observed_at: Any | None = None,
) -> tuple[LinuxKernelModule, ...]:
    """Parse /proc/modules."""

    observed_at = (
        observed_at
        or utc_now()
    )

    output: list[
        LinuxKernelModule
    ] = []

    for line in text.splitlines():
        fields = line.split()

        if len(fields) < 6:
            continue

        name = fields[0]
        size_bytes = _safe_int(
            fields[1]
        )
        reference_count = _safe_int(
            fields[2]
        )

        dependencies = (
            ()
            if fields[3] == "-"
            else tuple(
                value
                for value
                in fields[3].rstrip(
                    ","
                ).split(",")
                if value
            )[
                :MAX_DEPENDENCIES
            ]
        )

        output.append(
            LinuxKernelModule(
                name=name,
                size_bytes=size_bytes,
                reference_count=(
                    reference_count
                ),
                dependencies=dependencies,
                state=_optional_text(
                    fields[4]
                ),
                address=_optional_text(
                    fields[5]
                ),
                built_in=False,
                observed_at=observed_at,
            )
        )

        if len(output) >= MAX_MODULES:
            break

    return tuple(output)


def _module_parameter_names(
    module_path: Path,
) -> tuple[str, ...]:
    """Collect module parameter names without values."""

    parameters_path = (
        module_path
        / "parameters"
    )

    try:
        return tuple(
            sorted(
                path.name
                for path
                in parameters_path.iterdir()
                if path.is_file()
            )
        )

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return ()


def _module_text(
    module_path: Path,
    name: str,
) -> str | None:
    """Read one module metadata field."""

    return _optional_text(
        _read_text(
            module_path / name,
            maximum_bytes=64 * 1024,
        )
    )


def enrich_kernel_modules(
    modules: Sequence[LinuxKernelModule],
) -> tuple[LinuxKernelModule, ...]:
    """Enrich loaded modules from /sys/module."""

    output: list[
        LinuxKernelModule
    ] = []

    for module in modules:
        module_path = (
            SYS_MODULE
            / module.name
        )

        output.append(
            LinuxKernelModule(
                name=module.name,
                size_bytes=(
                    module.size_bytes
                ),
                reference_count=(
                    module.reference_count
                ),
                dependencies=(
                    module.dependencies
                ),
                state=module.state,
                address=module.address,
                version=_module_text(
                    module_path,
                    "version",
                ),
                source_version=_module_text(
                    module_path,
                    "srcversion",
                ),
                taint=_module_text(
                    module_path,
                    "taint",
                ),
                signature_id=_module_text(
                    module_path,
                    "sig_id",
                ),
                signer=_module_text(
                    module_path,
                    "signer",
                ),
                signature_key=_module_text(
                    module_path,
                    "sig_key",
                ),
                signature_hash=_module_text(
                    module_path,
                    "sig_hashalgo",
                ),
                built_in=(
                    not (
                        module_path
                        / "sections"
                    ).exists()
                ),
                parameters=(
                    _module_parameter_names(
                        module_path
                    )
                ),
                observed_at=(
                    module.observed_at
                ),
            )
        )

    return tuple(output)


def collect_kernel_modules(
    *,
    observed_at: Any | None = None,
) -> tuple[LinuxKernelModule, ...]:
    """Collect loaded kernel modules."""

    text = _read_text(
        PROC_MODULES
    )

    if text is None:
        return ()

    return enrich_kernel_modules(
        parse_proc_modules(
            text,
            observed_at=observed_at,
        )
    )


# ---------------------------------------------------------------------------
# Taint state
# ---------------------------------------------------------------------------

def decode_kernel_taints(
    taint_mask: int,
) -> tuple[LinuxKernelTaint, ...]:
    """Decode the kernel taint mask."""

    output: list[
        LinuxKernelTaint
    ] = []

    for bit, (
        name,
        description,
    ) in _KERNEL_TAINTS.items():
        if taint_mask & (
            1 << bit
        ):
            output.append(
                LinuxKernelTaint(
                    bit=bit,
                    name=name,
                    description=description,
                )
            )

    known_mask = sum(
        1 << bit
        for bit
        in _KERNEL_TAINTS
    )

    unknown_mask = (
        taint_mask
        & ~known_mask
    )

    bit = 0

    while unknown_mask:
        if unknown_mask & 1:
            output.append(
                LinuxKernelTaint(
                    bit=bit,
                    name=(
                        "unknown_bit_"
                        + str(bit)
                    ),
                    description=(
                        "The running kernel exposed "
                        "an unknown taint bit."
                    ),
                )
            )

        unknown_mask >>= 1
        bit += 1

    return tuple(
        sorted(
            output,
            key=lambda item: item.bit,
        )
    )


def collect_kernel_taint(
) -> tuple[
    int,
    tuple[LinuxKernelTaint, ...],
]:
    """Collect and decode kernel taint state."""

    mask = (
        _read_int(
            "kernel/tainted"
        )
        or 0
    )

    return (
        mask,
        decode_kernel_taints(mask),
    )


# ---------------------------------------------------------------------------
# Lockdown and Secure Boot
# ---------------------------------------------------------------------------

def parse_lockdown_mode(
    text: str | None,
) -> str | None:
    """Parse the selected lockdown mode."""

    if not text:
        return None

    selected = re.search(
        r"\[([^\]]+)\]",
        text,
    )

    if selected is not None:
        return selected.group(1).strip()

    normalized = text.strip()

    return normalized or None


def collect_lockdown_mode(
) -> str | None:
    """Collect kernel lockdown mode."""

    return parse_lockdown_mode(
        _read_text(
            SYS_LOCKDOWN,
            maximum_bytes=4096,
        )
    )


def collect_secure_boot_state(
) -> bool | None:
    """
    Read Secure Boot state from EFI variables.

    EFI variable data begins with a four-byte attributes field. The first
    payload byte for SecureBoot is 0 or 1.
    """

    try:
        candidates = tuple(
            SYS_EFI_VARS.glob(
                _SECURE_BOOT_VARIABLE_PREFIX
                + "*"
            )
        )

    except OSError:
        return None

    for path in candidates:
        content = _read_bytes(
            path,
            maximum_bytes=64,
        )

        if (
            content is None
            or len(content) < 5
        ):
            continue

        value = content[4]

        if value in {
            0,
            1,
        }:
            return value == 1

    return None


# ---------------------------------------------------------------------------
# Vulnerability status
# ---------------------------------------------------------------------------

_NON_VULNERABLE_PREFIXES = (
    "not affected",
    "mitigation:",
    "mitigated",
)

_VULNERABLE_PREFIXES = (
    "vulnerable",
    "unknown:",
)


def parse_vulnerability_status(
    name: str,
    text: str,
    *,
    observed_at: Any | None = None,
) -> LinuxKernelVulnerability:
    """Parse one kernel vulnerability status."""

    normalized = " ".join(
        text.split()
    ).strip()

    lowered = normalized.lower()

    vulnerable: bool | None
    mitigated: bool | None

    if lowered.startswith(
        _NON_VULNERABLE_PREFIXES
    ):
        vulnerable = False
        mitigated = (
            lowered.startswith(
                "mitigation:"
            )
            or lowered.startswith(
                "mitigated"
            )
        )

    elif lowered.startswith(
        _VULNERABLE_PREFIXES
    ):
        vulnerable = True
        mitigated = False

    else:
        vulnerable = None
        mitigated = None

    status = (
        normalized.split(
            ":",
            1,
        )[0]
        if normalized
        else "unknown"
    )

    return LinuxKernelVulnerability(
        name=name,
        status=status,
        vulnerable=vulnerable,
        mitigated=mitigated,
        detail=normalized or None,
        observed_at=(
            observed_at
            or utc_now()
        ),
    )


def collect_kernel_vulnerabilities(
    *,
    observed_at: Any | None = None,
) -> tuple[
    LinuxKernelVulnerability,
    ...
]:
    """Collect CPU vulnerability and mitigation status."""

    observed_at = (
        observed_at
        or utc_now()
    )

    try:
        paths = tuple(
            SYS_VULNERABILITIES.iterdir()
        )

    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return ()

    output: list[
        LinuxKernelVulnerability
    ] = []

    for path in sorted(
        paths,
        key=lambda item: item.name,
    )[
        :MAX_VULNERABILITIES
    ]:
        if not path.is_file():
            continue

        text = _read_text(
            path,
            maximum_bytes=1024 * 1024,
        )

        if text is None:
            continue

        output.append(
            parse_vulnerability_status(
                path.name,
                text,
                observed_at=observed_at,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Kernel posture
# ---------------------------------------------------------------------------

def collect_kernel_posture(
    *,
    observed_at: Any | None = None,
) -> LinuxKernelPosture:
    """Collect complete kernel posture."""

    observed_at = (
        observed_at
        or utc_now()
    )

    taint_mask, taints = (
        collect_kernel_taint()
    )

    return LinuxKernelPosture(
        kernel_name=platform.system(),
        kernel_release=platform.release(),
        kernel_version=platform.version(),
        architecture=platform.machine(),
        command_line=(
            collect_kernel_command_line()
        ),
        taint_mask=taint_mask,
        taints=taints,
        lockdown_mode=(
            collect_lockdown_mode()
        ),
        secure_boot=(
            collect_secure_boot_state()
        ),
        entropy_available_bits=(
            _read_int(
                "kernel/random/entropy_avail"
            )
        ),
        entropy_pool_size_bits=(
            _read_int(
                "kernel/random/poolsize"
            )
        ),
        panic_seconds=_read_int(
            "kernel/panic"
        ),
        panic_on_oops=_read_bool(
            "kernel/panic_on_oops"
        ),
        panic_on_warn=_read_bool(
            "kernel/panic_on_warn"
        ),
        softlockup_panic=_read_bool(
            "kernel/softlockup_panic"
        ),
        hardlockup_panic=_read_bool(
            "kernel/hardlockup_panic"
        ),
        hung_task_panic=_read_bool(
            "kernel/hung_task_panic"
        ),
        nmi_watchdog=_read_bool(
            "kernel/nmi_watchdog"
        ),
        watchdog=_read_bool(
            "kernel/watchdog"
        ),
        address_space_randomization=(
            _read_int(
                "kernel/randomize_va_space"
            )
        ),
        dmesg_restrict=_read_bool(
            "kernel/dmesg_restrict"
        ),
        kptr_restrict=_read_int(
            "kernel/kptr_restrict"
        ),
        perf_event_paranoid=_read_int(
            "kernel/perf_event_paranoid"
        ),
        yama_ptrace_scope=_read_int(
            "kernel/yama/ptrace_scope"
        ),
        modules_disabled=_read_bool(
            "kernel/modules_disabled"
        ),
        unprivileged_bpf_disabled=(
            _read_int(
                "kernel/unprivileged_bpf_disabled"
            )
        ),
        bpf_jit_enabled=_read_bool(
            "net/core/bpf_jit_enable"
        ),
        bpf_jit_harden=_read_int(
            "net/core/bpf_jit_harden"
        ),
        bpf_jit_kallsyms=_read_bool(
            "net/core/bpf_jit_kallsyms"
        ),
        protected_hardlinks=_read_bool(
            "fs/protected_hardlinks"
        ),
        protected_symlinks=_read_bool(
            "fs/protected_symlinks"
        ),
        protected_fifos=_read_int(
            "fs/protected_fifos"
        ),
        protected_regular=_read_int(
            "fs/protected_regular"
        ),
        sysrq=_read_int(
            "kernel/sysrq"
        ),
        pid_max=_read_int(
            "kernel/pid_max"
        ),
        threads_max=_read_int(
            "kernel/threads-max"
        ),
        file_max=_read_int(
            "fs/file-max"
        ),
        core_pattern=_optional_text(
            _read_text(
                PROC_SYS
                / "kernel"
                / "core_pattern",
                maximum_bytes=64 * 1024,
            )
        ),
        core_uses_pid=_read_bool(
            "kernel/core_uses_pid"
        ),
        suid_dumpable=_read_int(
            "fs/suid_dumpable"
        ),
        observed_at=observed_at,
    )


# ---------------------------------------------------------------------------
# State and security observations
# ---------------------------------------------------------------------------

def _kernel_state(
    posture: LinuxKernelPosture,
    vulnerabilities: Sequence[
        LinuxKernelVulnerability
    ],
) -> LinuxState:
    """Map kernel posture to generic operational state."""

    vulnerable = any(
        item.vulnerable is True
        for item
        in vulnerabilities
    )

    severe_taint = any(
        taint.name
        in {
            "machine_check",
            "bad_page",
            "die_or_oops",
            "soft_lockup",
        }
        for taint
        in posture.taints
    )

    if severe_taint:
        return LinuxState.FAILED

    if vulnerable or posture.taint_mask:
        return LinuxState.DEGRADED

    return LinuxState.ACTIVE


def _security_observations(
    identity: LinuxSystemIdentity,
    posture: LinuxKernelPosture,
    vulnerabilities: Sequence[
        LinuxKernelVulnerability
    ],
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Build kernel security-posture observations."""

    observed_at = posture.observed_at
    kernel_id = kernel_resource_id(
        identity.host_id
    )

    output: list[
        LinuxSecurityObservation
    ] = []

    def add(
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
                    kernel_id
                    + ":"
                    + suffix
                ),
                name=name,
                severity=severity,
                description=description,
                resource_id=kernel_id,
                compliant=compliant,
                observed_at=observed_at,
                attributes=(
                    attributes
                    or {}
                ),
            )
        )

    if posture.taint_mask:
        severe = any(
            taint.name
            in {
                "machine_check",
                "bad_page",
                "die_or_oops",
                "soft_lockup",
            }
            for taint
            in posture.taints
        )

        add(
            "tainted",
            "Kernel taint state",
            (
                LinuxSecuritySeverity.HIGH
                if severe
                else LinuxSecuritySeverity.MEDIUM
            ),
            (
                "The running kernel has one or more "
                "taint conditions."
            ),
            False,
            {
                "taint_mask": (
                    posture.taint_mask
                ),
                "taints": tuple(
                    taint.name
                    for taint
                    in posture.taints
                ),
            },
        )

    lockdown = (
        posture.lockdown_mode
        or ""
    ).lower()

    if lockdown in {
        "none",
        "",
    }:
        add(
            "lockdown",
            "Kernel lockdown mode",
            LinuxSecuritySeverity.LOW,
            (
                "Kernel lockdown is not active or "
                "could not be confirmed."
            ),
            (
                False
                if lockdown == "none"
                else None
            ),
            {
                "mode": (
                    posture.lockdown_mode
                ),
            },
        )

    if posture.secure_boot is False:
        add(
            "secure-boot",
            "UEFI Secure Boot",
            LinuxSecuritySeverity.LOW,
            "UEFI Secure Boot is disabled.",
            False,
        )

    if (
        posture.address_space_randomization
        is not None
        and posture.address_space_randomization
        < 2
    ):
        add(
            "aslr",
            "Address-space randomization",
            LinuxSecuritySeverity.HIGH,
            (
                "Full address-space layout randomization "
                "is not enabled."
            ),
            False,
            {
                "randomize_va_space": (
                    posture.address_space_randomization
                ),
            },
        )

    if posture.dmesg_restrict is False:
        add(
            "dmesg-restrict",
            "Unprivileged kernel log access",
            LinuxSecuritySeverity.MEDIUM,
            (
                "Unprivileged access to kernel logs "
                "is not restricted."
            ),
            False,
        )

    if (
        posture.kptr_restrict
        is not None
        and posture.kptr_restrict < 1
    ):
        add(
            "kptr-restrict",
            "Kernel pointer exposure",
            LinuxSecuritySeverity.MEDIUM,
            (
                "Kernel pointer exposure is not "
                "restricted."
            ),
            False,
            {
                "kptr_restrict": (
                    posture.kptr_restrict
                ),
            },
        )

    if (
        posture.unprivileged_bpf_disabled
        is not None
        and posture.unprivileged_bpf_disabled
        == 0
    ):
        add(
            "unprivileged-bpf",
            "Unprivileged BPF",
            LinuxSecuritySeverity.HIGH,
            (
                "Unprivileged BPF use is enabled."
            ),
            False,
        )

    if posture.protected_hardlinks is False:
        add(
            "protected-hardlinks",
            "Protected hardlinks",
            LinuxSecuritySeverity.MEDIUM,
            "Protected hardlinks are disabled.",
            False,
        )

    if posture.protected_symlinks is False:
        add(
            "protected-symlinks",
            "Protected symlinks",
            LinuxSecuritySeverity.MEDIUM,
            "Protected symlinks are disabled.",
            False,
        )

    if (
        posture.yama_ptrace_scope
        is not None
        and posture.yama_ptrace_scope == 0
    ):
        add(
            "ptrace-scope",
            "Ptrace restriction",
            LinuxSecuritySeverity.MEDIUM,
            (
                "Yama ptrace scope allows classic "
                "same-UID process tracing."
            ),
            False,
            {
                "ptrace_scope": (
                    posture.yama_ptrace_scope
                ),
            },
        )

    for vulnerability in vulnerabilities:
        if vulnerability.vulnerable is not True:
            continue

        add(
            (
                "vulnerability-"
                + vulnerability.name
            ),
            (
                "Kernel vulnerability: "
                + vulnerability.name
            ),
            LinuxSecuritySeverity.HIGH,
            (
                vulnerability.detail
                or (
                    "The running kernel reports "
                    "this CPU vulnerability."
                )
            ),
            False,
            {
                "status": (
                    vulnerability.status
                ),
                "mitigated": (
                    vulnerability.mitigated
                ),
            },
        )

    unsigned_modules = tuple(
        # Populated later through module-specific observations.
        ()
    )

    return tuple(output)


def _module_security_observations(
    identity: LinuxSystemIdentity,
    modules: Sequence[
        LinuxKernelModule
    ],
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Build module-signing and taint observations."""

    output: list[
        LinuxSecurityObservation
    ] = []

    for module in modules:
        module_id = (
            kernel_module_resource_id(
                identity.host_id,
                module.name,
            )
        )

        if module.taint:
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        module_id
                        + ":tainted"
                    ),
                    name=(
                        "Tainted kernel module"
                    ),
                    severity=(
                        LinuxSecuritySeverity.MEDIUM
                    ),
                    description=(
                        f"Kernel module "
                        f"{module.name!r} reports "
                        "a taint condition."
                    ),
                    resource_id=module_id,
                    compliant=False,
                    observed_at=(
                        module.observed_at
                    ),
                    attributes={
                        "module.taint": (
                            module.taint
                        ),
                    },
                )
            )

        # A missing signer cannot always be called non-compliant because
        # built-in modules and kernels without signature metadata may omit it.
        if (
            not module.built_in
            and module.signer is None
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        module_id
                        + ":signer"
                    ),
                    name=(
                        "Kernel module signature"
                    ),
                    severity=(
                        LinuxSecuritySeverity.LOW
                    ),
                    description=(
                        f"No module signer metadata "
                        f"was observed for "
                        f"{module.name!r}."
                    ),
                    resource_id=module_id,
                    compliant=None,
                    observed_at=(
                        module.observed_at
                    ),
                )
            )

    return tuple(output)


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------

def _kernel_metrics(
    identity: LinuxSystemIdentity,
    posture: LinuxKernelPosture,
    modules: Sequence[
        LinuxKernelModule
    ],
    vulnerabilities: Sequence[
        LinuxKernelVulnerability
    ],
) -> tuple[LinuxMetric, ...]:
    """Build host kernel metrics."""

    observed_at = posture.observed_at
    kernel_id = kernel_resource_id(
        identity.host_id
    )

    vulnerable_count = sum(
        1
        for value
        in vulnerabilities
        if value.vulnerable is True
    )

    mitigated_count = sum(
        1
        for value
        in vulnerabilities
        if value.mitigated is True
    )

    signed_module_count = sum(
        1
        for module
        in modules
        if module.signer
    )

    tainted_module_count = sum(
        1
        for module
        in modules
        if module.taint
    )

    output: list[
        LinuxMetric
    ] = [
        LinuxMetric(
            resource_id=kernel_id,
            name="system.kernel.modules",
            value=float(len(modules)),
            unit="{module}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=kernel_id,
            name=(
                "system.kernel.modules.signed"
            ),
            value=float(
                signed_module_count
            ),
            unit="{module}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=kernel_id,
            name=(
                "system.kernel.modules.tainted"
            ),
            value=float(
                tainted_module_count
            ),
            unit="{module}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=kernel_id,
            name=(
                "system.kernel.taint_mask"
            ),
            value=float(
                posture.taint_mask
            ),
            unit="1",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=kernel_id,
            name=(
                "system.kernel.vulnerabilities"
            ),
            value=float(
                len(vulnerabilities)
            ),
            unit="{vulnerability}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=kernel_id,
            name=(
                "system.kernel.vulnerabilities.vulnerable"
            ),
            value=float(
                vulnerable_count
            ),
            unit="{vulnerability}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=kernel_id,
            name=(
                "system.kernel.vulnerabilities.mitigated"
            ),
            value=float(
                mitigated_count
            ),
            unit="{vulnerability}",
            timestamp=observed_at,
        ),
    ]

    scalar_metrics = (
        (
            "system.kernel.entropy.available",
            posture.entropy_available_bits,
            "bit",
            LinuxMetricType.GAUGE,
        ),
        (
            "system.kernel.entropy.pool_size",
            posture.entropy_pool_size_bits,
            "bit",
            LinuxMetricType.GAUGE,
        ),
        (
            "system.kernel.pid_max",
            posture.pid_max,
            "{process}",
            LinuxMetricType.GAUGE,
        ),
        (
            "system.kernel.threads_max",
            posture.threads_max,
            "{thread}",
            LinuxMetricType.GAUGE,
        ),
        (
            "system.kernel.file_max",
            posture.file_max,
            "{file}",
            LinuxMetricType.GAUGE,
        ),
    )

    for (
        name,
        value,
        unit,
        metric_type,
    ) in scalar_metrics:
        if value is None:
            continue

        output.append(
            LinuxMetric(
                resource_id=kernel_id,
                name=name,
                value=float(value),
                unit=unit,
                metric_type=metric_type,
                timestamp=observed_at,
            )
        )

    return tuple(output)


# ---------------------------------------------------------------------------
# Primary collector
# ---------------------------------------------------------------------------

def collect_kernel_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxKernelCollection:
    """Collect Linux kernel inventory, posture, and telemetry."""

    observed_at = utc_now()

    identity = (
        identity
        or collect_system_identity()
    )

    posture = collect_kernel_posture(
        observed_at=observed_at
    )

    modules = collect_kernel_modules(
        observed_at=observed_at
    )

    vulnerabilities = (
        collect_kernel_vulnerabilities(
            observed_at=observed_at
        )
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    if not modules and PROC_MODULES.exists():
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.KERNEL,
                code=(
                    "kernel_modules_unavailable"
                ),
                message=(
                    "Loaded kernel module inventory "
                    "could not be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    if (
        not vulnerabilities
        and SYS_VULNERABILITIES.exists()
    ):
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.KERNEL,
                code=(
                    "kernel_vulnerability_status_unavailable"
                ),
                message=(
                    "Kernel CPU-vulnerability status "
                    "could not be collected."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
                observed_at=observed_at,
            )
        )

    severe_taints = tuple(
        taint.name
        for taint
        in posture.taints
        if taint.name
        in {
            "machine_check",
            "bad_page",
            "die_or_oops",
            "soft_lockup",
        }
    )

    if severe_taints:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.KERNEL,
                code="kernel_severe_taint",
                message=(
                    "The running kernel reports "
                    "one or more severe taint conditions."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.ERROR
                ),
                observed_at=observed_at,
                attributes={
                    "taints": severe_taints,
                    "taint_mask": (
                        posture.taint_mask
                    ),
                },
            )
        )

    vulnerable = tuple(
        item.name
        for item
        in vulnerabilities
        if item.vulnerable is True
    )

    if vulnerable:
        issues.append(
            LinuxCollectorIssue(
                domain=LinuxDomain.KERNEL,
                code=(
                    "kernel_vulnerabilities_reported"
                ),
                message=(
                    f"{len(vulnerable)} kernel/CPU "
                    "vulnerability status file(s) "
                    "report a vulnerable state."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.WARNING
                ),
                observed_at=observed_at,
                attributes={
                    "vulnerabilities": (
                        vulnerable[:1000]
                    ),
                    "count": len(vulnerable),
                },
            )
        )

    resources: list[
        LinuxResource
    ] = []

    kernel_id = kernel_resource_id(
        identity.host_id
    )

    resources.append(
        LinuxResource(
            resource_id=kernel_id,
            kind=(
                LinuxResourceKind.CONFIGURATION
            ),
            name=(
                posture.kernel_name
                + " "
                + posture.kernel_release
            ),
            state=_kernel_state(
                posture,
                vulnerabilities,
            ),
            observed_at=observed_at,
            parent_resource_id=(
                identity.host_id
            ),
            attributes={
                "configuration_type": (
                    "kernel"
                ),
                "kernel_name": (
                    posture.kernel_name
                ),
                "kernel_release": (
                    posture.kernel_release
                ),
                "kernel_version": (
                    posture.kernel_version
                ),
                "architecture": (
                    posture.architecture
                ),
                "command_line": (
                    posture.command_line
                ),
                "taint_mask": (
                    posture.taint_mask
                ),
                "taints": tuple(
                    {
                        "bit": taint.bit,
                        "name": taint.name,
                        "description": (
                            taint.description
                        ),
                    }
                    for taint
                    in posture.taints
                ),
                "lockdown_mode": (
                    posture.lockdown_mode
                ),
                "secure_boot": (
                    posture.secure_boot
                ),
                "entropy_available_bits": (
                    posture.entropy_available_bits
                ),
                "entropy_pool_size_bits": (
                    posture.entropy_pool_size_bits
                ),
                "panic_seconds": (
                    posture.panic_seconds
                ),
                "panic_on_oops": (
                    posture.panic_on_oops
                ),
                "panic_on_warn": (
                    posture.panic_on_warn
                ),
                "softlockup_panic": (
                    posture.softlockup_panic
                ),
                "hardlockup_panic": (
                    posture.hardlockup_panic
                ),
                "hung_task_panic": (
                    posture.hung_task_panic
                ),
                "nmi_watchdog": (
                    posture.nmi_watchdog
                ),
                "watchdog": posture.watchdog,
                "address_space_randomization": (
                    posture.address_space_randomization
                ),
                "dmesg_restrict": (
                    posture.dmesg_restrict
                ),
                "kptr_restrict": (
                    posture.kptr_restrict
                ),
                "perf_event_paranoid": (
                    posture.perf_event_paranoid
                ),
                "yama_ptrace_scope": (
                    posture.yama_ptrace_scope
                ),
                "modules_disabled": (
                    posture.modules_disabled
                ),
                "unprivileged_bpf_disabled": (
                    posture.unprivileged_bpf_disabled
                ),
                "bpf_jit_enabled": (
                    posture.bpf_jit_enabled
                ),
                "bpf_jit_harden": (
                    posture.bpf_jit_harden
                ),
                "bpf_jit_kallsyms": (
                    posture.bpf_jit_kallsyms
                ),
                "protected_hardlinks": (
                    posture.protected_hardlinks
                ),
                "protected_symlinks": (
                    posture.protected_symlinks
                ),
                "protected_fifos": (
                    posture.protected_fifos
                ),
                "protected_regular": (
                    posture.protected_regular
                ),
                "sysrq": posture.sysrq,
                "pid_max": posture.pid_max,
                "threads_max": (
                    posture.threads_max
                ),
                "file_max": posture.file_max,
                "core_pattern": (
                    posture.core_pattern
                ),
                "core_uses_pid": (
                    posture.core_uses_pid
                ),
                "suid_dumpable": (
                    posture.suid_dumpable
                ),
            },
            labels={
                "kernel.release": (
                    posture.kernel_release
                ),
                "kernel.architecture": (
                    posture.architecture
                ),
            },
        )
    )

    module_names = {
        module.name
        for module
        in modules
    }

    for module in modules:
        module_id = (
            kernel_module_resource_id(
                identity.host_id,
                module.name,
            )
        )

        state = (
            LinuxState.DEGRADED
            if module.taint
            else LinuxState.ACTIVE
        )

        resources.append(
            LinuxResource(
                resource_id=module_id,
                kind=(
                    LinuxResourceKind.KERNEL_MODULE
                ),
                name=module.name,
                state=state,
                observed_at=observed_at,
                parent_resource_id=kernel_id,
                attributes={
                    "size_bytes": (
                        module.size_bytes
                    ),
                    "reference_count": (
                        module.reference_count
                    ),
                    "dependencies": (
                        module.dependencies
                    ),
                    "module_state": (
                        module.state
                    ),
                    "address": module.address,
                    "version": module.version,
                    "source_version": (
                        module.source_version
                    ),
                    "taint": module.taint,
                    "signature_id": (
                        module.signature_id
                    ),
                    "signer": module.signer,
                    "signature_key": (
                        module.signature_key
                    ),
                    "signature_hash": (
                        module.signature_hash
                    ),
                    "built_in": (
                        module.built_in
                    ),
                    "parameters": (
                        module.parameters
                    ),
                    "dependencies_observed": tuple(
                        dependency
                        for dependency
                        in module.dependencies
                        if dependency
                        in module_names
                    ),
                },
                labels={
                    "kernel.module.name": (
                        module.name
                    ),
                },
            )
        )

    for vulnerability in vulnerabilities:
        resources.append(
            LinuxResource(
                resource_id=(
                    vulnerability_resource_id(
                        identity.host_id,
                        vulnerability.name,
                    )
                ),
                kind=(
                    LinuxResourceKind.SECURITY_CONTROL
                ),
                name=(
                    "Kernel vulnerability: "
                    + vulnerability.name
                ),
                state=(
                    LinuxState.DEGRADED
                    if vulnerability.vulnerable
                    is True
                    else LinuxState.ACTIVE
                    if vulnerability.vulnerable
                    is False
                    else LinuxState.UNKNOWN
                ),
                observed_at=observed_at,
                parent_resource_id=kernel_id,
                attributes={
                    "vulnerability": (
                        vulnerability.name
                    ),
                    "status": (
                        vulnerability.status
                    ),
                    "vulnerable": (
                        vulnerability.vulnerable
                    ),
                    "mitigated": (
                        vulnerability.mitigated
                    ),
                    "detail": (
                        vulnerability.detail
                    ),
                },
            )
        )

    security = (
        *_security_observations(
            identity,
            posture,
            vulnerabilities,
        ),
        *_module_security_observations(
            identity,
            modules,
        ),
    )

    metrics = _kernel_metrics(
        identity,
        posture,
        modules,
        vulnerabilities,
    )

    module_state_counts = Counter(
        module.state
        or "unknown"
        for module
        in modules
    )

    return LinuxKernelCollection(
        identity=identity,
        posture=posture,
        modules=modules,
        vulnerabilities=(
            vulnerabilities
        ),
        resources=tuple(resources),
        metrics=metrics,
        security=tuple(security),
        issues=tuple(issues),
        attributes={
            "kernel_release": (
                posture.kernel_release
            ),
            "module_count": len(modules),
            "module_states": dict(
                sorted(
                    module_state_counts.items()
                )
            ),
            "taint_mask": (
                posture.taint_mask
            ),
            "taint_count": len(
                posture.taints
            ),
            "vulnerability_count": len(
                vulnerabilities
            ),
            "vulnerable_count": len(
                vulnerable
            ),
            "lockdown_mode": (
                posture.lockdown_mode
            ),
            "secure_boot": (
                posture.secure_boot
            ),
        },
    )


def collect_kernel_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect kernel data through the shared domain contract."""

    collected = collect_kernel_domain(
        identity=identity
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.KERNEL,
        resources=collected.resources,
        metrics=collected.metrics,
        security=collected.security,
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
    "LinuxKernelCollection",
    "LinuxKernelModule",
    "LinuxKernelPosture",
    "LinuxKernelTaint",
    "LinuxKernelVulnerability",
    "collect_kernel_command_line",
    "collect_kernel_domain",
    "collect_kernel_modules",
    "collect_kernel_posture",
    "collect_kernel_result",
    "collect_kernel_taint",
    "collect_kernel_vulnerabilities",
    "collect_lockdown_mode",
    "collect_secure_boot_state",
    "decode_kernel_taints",
    "enrich_kernel_modules",
    "kernel_module_resource_id",
    "kernel_resource_id",
    "parse_lockdown_mode",
    "parse_proc_modules",
    "parse_vulnerability_status",
    "redact_kernel_command_line",
    "vulnerability_resource_id",
]
