"""
Linux user, group, session, and account-posture collector.

Collection coverage:

- local users from the system account database
- local groups and supplementary memberships
- primary group relationships
- interactive versus system account classification
- login shell and home-directory posture
- administrator and sudo-capable group membership
- active login sessions through loginctl or who
- account-lock and password-aging metadata where safely available
- SSH authorized-key metadata and fingerprints without retaining key bodies

Primary data sources:

- pwd and grp through Python's standard library
- /etc/login.defs
- /etc/shells
- /etc/shadow when readable
- loginctl --no-pager
- who
- user home-directory authorized_keys files

Security boundary:

This collector must not retain:

- password hashes
- password values
- private SSH keys
- public SSH key bodies
- PAM credentials
- Kerberos tickets
- session cookies
- authentication tokens
- arbitrary home-directory contents

For authorized_keys, the collector retains only:

- algorithm
- SHA-256 fingerprint
- optional bounded comment
- source filename
- line number

Access to account and home-directory metadata is best effort. Permission
failures become collector issues rather than failing the entire host
collection.
"""

from __future__ import annotations

import base64
import binascii
import grp
import hashlib
import os
import pwd
import re
import shlex
import shutil
import stat
import subprocess
from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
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

ETC_LOGIN_DEFS = Path("/etc/login.defs")
ETC_SHELLS = Path("/etc/shells")
ETC_SHADOW = Path("/etc/shadow")
ETC_SUDOERS = Path("/etc/sudoers")
ETC_SUDOERS_D = Path("/etc/sudoers.d")

MAX_SYSTEM_FILE_BYTES = 4 * 1024 * 1024
MAX_AUTHORIZED_KEYS_BYTES = 8 * 1024 * 1024
MAX_AUTHORIZED_KEYS_PER_USER = 10_000
MAX_SESSION_COMMAND_SECONDS = 10.0
MAX_SESSION_OUTPUT_BYTES = 8 * 1024 * 1024
MAX_COMMENT_LENGTH = 512

DEFAULT_SYSTEM_UID_MAX = 999

_NON_LOGIN_SHELLS = frozenset(
    {
        "",
        "/bin/false",
        "/usr/bin/false",
        "/sbin/nologin",
        "/usr/sbin/nologin",
        "/bin/nologin",
    }
)

_DEFAULT_ADMIN_GROUPS = frozenset(
    {
        "sudo",
        "wheel",
        "admin",
        "root",
    }
)

_AUTHORIZED_KEYS_NAMES = (
    ".ssh/authorized_keys",
    ".ssh/authorized_keys2",
)

_PUBLIC_KEY_ALGORITHM = re.compile(
    r"^(?:"
    r"ssh-rsa|ssh-dss|ssh-ed25519|"
    r"ecdsa-sha2-[A-Za-z0-9._+-]+|"
    r"sk-ssh-ed25519@[A-Za-z0-9._+-]+|"
    r"sk-ecdsa-sha2-[A-Za-z0-9._+-]+"
    r")$"
)


# ---------------------------------------------------------------------------
# Detailed models
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxUserAccount:
    """Safe local-user account metadata."""

    username: str
    uid: int
    gid: int
    gecos: str | None = None
    home: str | None = None
    shell: str | None = None
    primary_group: str | None = None
    supplementary_groups: tuple[str, ...] = ()
    system_account: bool = False
    interactive: bool = False
    administrator: bool = False
    locked: bool | None = None
    password_set: bool | None = None
    password_last_changed: datetime | None = None
    password_minimum_days: int | None = None
    password_maximum_days: int | None = None
    password_warning_days: int | None = None
    password_inactive_days: int | None = None
    account_expires_at: datetime | None = None
    home_exists: bool | None = None
    home_owner_uid: int | None = None
    home_mode: int | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxGroupAccount:
    """Safe local-group metadata."""

    name: str
    gid: int
    members: tuple[str, ...] = ()
    administrator_group: bool = False


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxLoginSession:
    """One active Linux login session."""

    session_id: str
    username: str
    uid: int | None = None
    seat: str | None = None
    tty: str | None = None
    remote_host: str | None = None
    service: str | None = None
    session_type: str | None = None
    session_class: str | None = None
    state: str | None = None
    leader_pid: int | None = None
    started_at: datetime | None = None


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxAuthorizedKey:
    """SSH public-key metadata without the key body."""

    username: str
    algorithm: str
    fingerprint_sha256: str
    comment: str | None
    source_path: str
    line_number: int
    options_present: bool = False


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class LinuxUsersCollection:
    """Detailed users-domain collection."""

    identity: LinuxSystemIdentity
    users: tuple[LinuxUserAccount, ...] = ()
    groups: tuple[LinuxGroupAccount, ...] = ()
    sessions: tuple[LinuxLoginSession, ...] = ()
    authorized_keys: tuple[LinuxAuthorizedKey, ...] = ()
    resources: tuple[LinuxResource, ...] = ()
    relationships: tuple[LinuxRelationship, ...] = ()
    metrics: tuple[LinuxMetric, ...] = ()
    security: tuple[LinuxSecurityObservation, ...] = ()
    issues: tuple[LinuxCollectorIssue, ...] = ()
    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "users",
            "groups",
            "sessions",
            "authorized_keys",
            "resources",
            "relationships",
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
            MappingProxyType(dict(self.attributes)),
        )


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _read_text(
    path: Path,
    *,
    maximum_bytes: int = MAX_SYSTEM_FILE_BYTES,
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
    return text if text else None


def _safe_int(
    value: Any,
) -> int | None:
    """Parse optional integer."""

    if value in {
        None,
        "",
        "-",
    }:
        return None

    try:
        return int(str(value), 10)
    except ValueError:
        return None


def _days_from_epoch(
    value: int | None,
) -> datetime | None:
    """Convert shadow day count to UTC datetime."""

    if value is None or value < 0:
        return None

    try:
        return (
            datetime(
                1970,
                1,
                1,
                tzinfo=timezone.utc,
            )
            + timedelta(days=value)
        )
    except OverflowError:
        return None


def _resource_component(
    value: Any,
) -> str:
    """Create stable URI-like resource component."""

    text = str(value).strip()

    return "".join(
        character
        if character.isalnum()
        or character in {
            ".",
            "_",
            "-",
        }
        else "_"
        for character in text
    ) or "unknown"


def user_resource_id(
    host_id: str,
    uid: int,
) -> str:
    """Build stable user resource ID."""

    return f"{host_id}/user/{uid}"


def group_resource_id(
    host_id: str,
    gid: int,
) -> str:
    """Build stable group resource ID."""

    return f"{host_id}/group/{gid}"


def session_resource_id(
    host_id: str,
    session_id: str,
) -> str:
    """Build stable session resource ID."""

    return (
        f"{host_id}/session/"
        f"{_resource_component(session_id)}"
    )


# ---------------------------------------------------------------------------
# Login policy
# ---------------------------------------------------------------------------

def parse_login_defs(
    text: str,
) -> Mapping[str, str]:
    """Parse uncomplicated /etc/login.defs assignments."""

    output: dict[str, str] = {}

    for raw_line in text.splitlines():
        line = raw_line.strip()

        if (
            not line
            or line.startswith("#")
        ):
            continue

        parts = line.split()

        if len(parts) < 2:
            continue

        key = parts[0]

        if not re.fullmatch(
            r"[A-Z0-9_]+",
            key,
        ):
            continue

        output[key] = parts[1]

    return MappingProxyType(output)


def collect_login_defs() -> Mapping[str, str]:
    """Read account defaults."""

    text = _read_text(ETC_LOGIN_DEFS)

    if text is None:
        return MappingProxyType({})

    return parse_login_defs(text)


def system_uid_max(
    login_defs: Mapping[str, str],
) -> int:
    """Resolve maximum system-account UID."""

    value = _safe_int(
        login_defs.get("SYS_UID_MAX")
    )

    return (
        value
        if value is not None
        else DEFAULT_SYSTEM_UID_MAX
    )


def collect_valid_shells() -> frozenset[str]:
    """Read configured valid login shells."""

    text = _read_text(
        ETC_SHELLS,
        maximum_bytes=256 * 1024,
    )

    if text is None:
        return frozenset()

    return frozenset(
        line.strip()
        for line in text.splitlines()
        if (
            line.strip()
            and not line.lstrip().startswith("#")
        )
    )


# ---------------------------------------------------------------------------
# Shadow posture
# ---------------------------------------------------------------------------

def collect_shadow_posture(
) -> tuple[
    Mapping[str, Mapping[str, Any]],
    LinuxCollectorIssue | None,
]:
    """
    Read safe account-lock and password-aging posture.

    Password hash strings are inspected only enough to determine state and
    are never returned.
    """

    try:
        import spwd
    except ImportError:
        spwd = None

    output: dict[
        str,
        Mapping[str, Any],
    ] = {}

    try:
        if spwd is not None:
            entries = spwd.getspall()

            for entry in entries:
                raw_password = (
                    entry.sp_pwdp
                    or ""
                )

                output[entry.sp_nam] = (
                    MappingProxyType(
                        {
                            "locked": (
                                raw_password.startswith(
                                    (
                                        "!",
                                        "*",
                                    )
                                )
                            ),
                            "password_set": (
                                bool(raw_password)
                                and raw_password
                                not in {
                                    "!",
                                    "!!",
                                    "*",
                                    "!*",
                                    "x",
                                }
                                and not raw_password.startswith(
                                    (
                                        "!",
                                        "*",
                                    )
                                )
                            ),
                            "last_change_days": (
                                entry.sp_lstchg
                                if entry.sp_lstchg >= 0
                                else None
                            ),
                            "minimum_days": (
                                entry.sp_min
                                if entry.sp_min >= 0
                                else None
                            ),
                            "maximum_days": (
                                entry.sp_max
                                if entry.sp_max >= 0
                                else None
                            ),
                            "warning_days": (
                                entry.sp_warn
                                if entry.sp_warn >= 0
                                else None
                            ),
                            "inactive_days": (
                                entry.sp_inact
                                if entry.sp_inact >= 0
                                else None
                            ),
                            "expire_days": (
                                entry.sp_expire
                                if entry.sp_expire >= 0
                                else None
                            ),
                        }
                    )
                )

            return (
                MappingProxyType(output),
                None,
            )

        text = ETC_SHADOW.read_text(
            encoding="utf-8",
            errors="replace",
        )

    except PermissionError:
        return (
            MappingProxyType({}),
            LinuxCollectorIssue(
                domain=LinuxDomain.USER,
                code="shadow_unavailable",
                message=(
                    "Password lock and aging posture "
                    "was unavailable because /etc/shadow "
                    "could not be read."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
            ),
        )

    except (
        FileNotFoundError,
        OSError,
    ):
        return (
            MappingProxyType({}),
            LinuxCollectorIssue(
                domain=LinuxDomain.USER,
                code="shadow_unavailable",
                message=(
                    "Password lock and aging posture "
                    "was unavailable."
                ),
                severity=(
                    LinuxCollectorIssueSeverity.INFO
                ),
            ),
        )

    for line in text.splitlines():
        fields = line.split(":")

        if len(fields) < 8:
            continue

        username = fields[0]
        raw_password = fields[1]

        output[username] = MappingProxyType(
            {
                "locked": raw_password.startswith(
                    (
                        "!",
                        "*",
                    )
                ),
                "password_set": (
                    bool(raw_password)
                    and raw_password
                    not in {
                        "!",
                        "!!",
                        "*",
                        "!*",
                        "x",
                    }
                    and not raw_password.startswith(
                        (
                            "!",
                            "*",
                        )
                    )
                ),
                "last_change_days": (
                    _safe_int(fields[2])
                ),
                "minimum_days": (
                    _safe_int(fields[3])
                ),
                "maximum_days": (
                    _safe_int(fields[4])
                ),
                "warning_days": (
                    _safe_int(fields[5])
                ),
                "inactive_days": (
                    _safe_int(fields[6])
                ),
                "expire_days": (
                    _safe_int(fields[7])
                ),
            }
        )

    return (
        MappingProxyType(output),
        None,
    )


# ---------------------------------------------------------------------------
# Users and groups
# ---------------------------------------------------------------------------

def _safe_home_metadata(
    path_text: str,
) -> tuple[
    bool,
    int | None,
    int | None,
]:
    """Return safe home-directory existence, owner, and mode."""

    if not path_text:
        return (
            False,
            None,
            None,
        )

    path = Path(path_text)

    try:
        metadata = path.stat()
    except (
        FileNotFoundError,
        PermissionError,
        OSError,
    ):
        return (
            path.exists(),
            None,
            None,
        )

    return (
        True,
        metadata.st_uid,
        stat.S_IMODE(
            metadata.st_mode
        ),
    )


def collect_groups(
    *,
    admin_groups: frozenset[str] = _DEFAULT_ADMIN_GROUPS,
) -> tuple[
    LinuxGroupAccount,
    ...
]:
    """Collect system groups."""

    output: list[LinuxGroupAccount] = []

    for entry in grp.getgrall():
        output.append(
            LinuxGroupAccount(
                name=entry.gr_name,
                gid=entry.gr_gid,
                members=tuple(
                    sorted(
                        set(entry.gr_mem)
                    )
                ),
                administrator_group=(
                    entry.gr_name
                    in admin_groups
                    or entry.gr_gid == 0
                ),
            )
        )

    return tuple(
        sorted(
            output,
            key=lambda item: (
                item.gid,
                item.name,
            ),
        )
    )


def collect_users(
    *,
    groups: Sequence[LinuxGroupAccount],
    login_defs: Mapping[str, str],
    valid_shells: frozenset[str],
    shadow: Mapping[str, Mapping[str, Any]],
) -> tuple[
    LinuxUserAccount,
    ...
]:
    """Collect local users and group membership."""

    groups_by_gid = {
        group.gid: group
        for group in groups
    }

    supplementary: defaultdict[
        str,
        set[str],
    ] = defaultdict(set)

    administrator_users: set[str] = set()

    for group in groups:
        for username in group.members:
            supplementary[username].add(
                group.name
            )

            if group.administrator_group:
                administrator_users.add(
                    username
                )

    uid_max = system_uid_max(
        login_defs
    )

    output: list[LinuxUserAccount] = []

    for entry in pwd.getpwall():
        primary_group = groups_by_gid.get(
            entry.pw_gid
        )

        group_names = set(
            supplementary.get(
                entry.pw_name,
                set(),
            )
        )

        if primary_group is not None:
            group_names.add(
                primary_group.name
            )

        shell = entry.pw_shell or ""
        interactive = (
            shell not in _NON_LOGIN_SHELLS
            and (
                not valid_shells
                or shell in valid_shells
            )
        )

        system_account = (
            entry.pw_uid != 0
            and entry.pw_uid <= uid_max
        )

        administrator = (
            entry.pw_uid == 0
            or entry.pw_gid == 0
            or entry.pw_name
            in administrator_users
            or any(
                group_name
                in _DEFAULT_ADMIN_GROUPS
                for group_name
                in group_names
            )
        )

        posture = shadow.get(
            entry.pw_name,
            {},
        )

        (
            home_exists,
            home_owner_uid,
            home_mode,
        ) = _safe_home_metadata(
            entry.pw_dir
        )

        output.append(
            LinuxUserAccount(
                username=entry.pw_name,
                uid=entry.pw_uid,
                gid=entry.pw_gid,
                gecos=_optional_text(
                    entry.pw_gecos
                ),
                home=_optional_text(
                    entry.pw_dir
                ),
                shell=_optional_text(
                    entry.pw_shell
                ),
                primary_group=(
                    primary_group.name
                    if primary_group
                    else None
                ),
                supplementary_groups=tuple(
                    sorted(group_names)
                ),
                system_account=(
                    system_account
                ),
                interactive=interactive,
                administrator=administrator,
                locked=posture.get(
                    "locked"
                ),
                password_set=posture.get(
                    "password_set"
                ),
                password_last_changed=(
                    _days_from_epoch(
                        posture.get(
                            "last_change_days"
                        )
                    )
                ),
                password_minimum_days=(
                    posture.get(
                        "minimum_days"
                    )
                ),
                password_maximum_days=(
                    posture.get(
                        "maximum_days"
                    )
                ),
                password_warning_days=(
                    posture.get(
                        "warning_days"
                    )
                ),
                password_inactive_days=(
                    posture.get(
                        "inactive_days"
                    )
                ),
                account_expires_at=(
                    _days_from_epoch(
                        posture.get(
                            "expire_days"
                        )
                    )
                ),
                home_exists=home_exists,
                home_owner_uid=(
                    home_owner_uid
                ),
                home_mode=home_mode,
            )
        )

    return tuple(
        sorted(
            output,
            key=lambda item: (
                item.uid,
                item.username,
            ),
        )
    )


# ---------------------------------------------------------------------------
# SSH authorized keys
# ---------------------------------------------------------------------------

def _authorized_key_fields(
    line: str,
) -> tuple[
    str,
    str,
    str | None,
    bool,
] | None:
    """Extract algorithm, key blob, comment, and options presence."""

    try:
        parts = shlex.split(
            line,
            comments=False,
            posix=True,
        )
    except ValueError:
        return None

    if len(parts) < 2:
        return None

    algorithm_index: int | None = None

    for index, part in enumerate(parts):
        if _PUBLIC_KEY_ALGORITHM.fullmatch(
            part
        ):
            algorithm_index = index
            break

    if (
        algorithm_index is None
        or algorithm_index + 1
        >= len(parts)
    ):
        return None

    algorithm = parts[
        algorithm_index
    ]

    key_blob = parts[
        algorithm_index + 1
    ]

    comment = (
        " ".join(
            parts[
                algorithm_index + 2:
            ]
        ).strip()
        or None
    )

    return (
        algorithm,
        key_blob,
        (
            comment[
                :MAX_COMMENT_LENGTH
            ]
            if comment
            else None
        ),
        algorithm_index > 0,
    )


def _key_fingerprint(
    encoded_key: str,
) -> str | None:
    """Return OpenSSH-style SHA-256 public-key fingerprint."""

    try:
        decoded = base64.b64decode(
            encoded_key,
            validate=True,
        )
    except (
        binascii.Error,
        ValueError,
    ):
        return None

    if not decoded:
        return None

    digest = base64.b64encode(
        hashlib.sha256(
            decoded
        ).digest()
    ).decode(
        "ascii"
    ).rstrip("=")

    return "SHA256:" + digest


def collect_authorized_keys(
    users: Sequence[LinuxUserAccount],
) -> tuple[
    tuple[LinuxAuthorizedKey, ...],
    tuple[LinuxCollectorIssue, ...],
]:
    """Collect safe authorized-key fingerprints."""

    output: list[LinuxAuthorizedKey] = []
    issues: list[LinuxCollectorIssue] = []

    for user in users:
        if (
            not user.home
            or not user.home_exists
        ):
            continue

        collected_for_user = 0

        for relative_name in _AUTHORIZED_KEYS_NAMES:
            path = Path(
                user.home
            ) / relative_name

            try:
                with path.open(
                    "rb"
                ) as stream:
                    content = stream.read(
                        MAX_AUTHORIZED_KEYS_BYTES
                        + 1
                    )

            except FileNotFoundError:
                continue

            except PermissionError:
                issues.append(
                    LinuxCollectorIssue(
                        domain=LinuxDomain.USER,
                        code=(
                            "authorized_keys_unreadable"
                        ),
                        message=(
                            "SSH authorized-key metadata "
                            f"could not be read for user "
                            f"{user.username!r}."
                        ),
                        severity=(
                            LinuxCollectorIssueSeverity.INFO
                        ),
                        attributes={
                            "username": (
                                user.username
                            ),
                            "path": str(path),
                        },
                    )
                )
                continue

            except OSError as exc:
                issues.append(
                    LinuxCollectorIssue(
                        domain=LinuxDomain.USER,
                        code=(
                            "authorized_keys_error"
                        ),
                        message=(
                            "SSH authorized-key metadata "
                            f"could not be collected for "
                            f"user {user.username!r}: "
                            f"{type(exc).__name__}."
                        ),
                        severity=(
                            LinuxCollectorIssueSeverity.INFO
                        ),
                        attributes={
                            "username": (
                                user.username
                            ),
                            "path": str(path),
                        },
                    )
                )
                continue

            if (
                len(content)
                > MAX_AUTHORIZED_KEYS_BYTES
            ):
                issues.append(
                    LinuxCollectorIssue(
                        domain=LinuxDomain.USER,
                        code=(
                            "authorized_keys_truncated"
                        ),
                        message=(
                            "SSH authorized-key file "
                            f"was truncated while reading "
                            f"metadata for user "
                            f"{user.username!r}."
                        ),
                        severity=(
                            LinuxCollectorIssueSeverity.WARNING
                        ),
                        attributes={
                            "username": (
                                user.username
                            ),
                            "path": str(path),
                        },
                    )
                )

            text = content[
                :MAX_AUTHORIZED_KEYS_BYTES
            ].decode(
                "utf-8",
                errors="replace",
            )

            for line_number, raw_line in enumerate(
                text.splitlines(),
                start=1,
            ):
                line = raw_line.strip()

                if (
                    not line
                    or line.startswith("#")
                ):
                    continue

                fields = _authorized_key_fields(
                    line
                )

                if fields is None:
                    continue

                (
                    algorithm,
                    key_blob,
                    comment,
                    options_present,
                ) = fields

                fingerprint = _key_fingerprint(
                    key_blob
                )

                if fingerprint is None:
                    continue

                output.append(
                    LinuxAuthorizedKey(
                        username=(
                            user.username
                        ),
                        algorithm=algorithm,
                        fingerprint_sha256=(
                            fingerprint
                        ),
                        comment=comment,
                        source_path=str(path),
                        line_number=(
                            line_number
                        ),
                        options_present=(
                            options_present
                        ),
                    )
                )

                collected_for_user += 1

                if (
                    collected_for_user
                    >= MAX_AUTHORIZED_KEYS_PER_USER
                ):
                    issues.append(
                        LinuxCollectorIssue(
                            domain=LinuxDomain.USER,
                            code=(
                                "authorized_keys_limit"
                            ),
                            message=(
                                "SSH authorized-key metadata "
                                f"limit reached for user "
                                f"{user.username!r}."
                            ),
                            severity=(
                                LinuxCollectorIssueSeverity.WARNING
                            ),
                            attributes={
                                "username": (
                                    user.username
                                ),
                                "limit": (
                                    MAX_AUTHORIZED_KEYS_PER_USER
                                ),
                            },
                        )
                    )
                    break

            if (
                collected_for_user
                >= MAX_AUTHORIZED_KEYS_PER_USER
            ):
                break

    return (
        tuple(output),
        tuple(issues),
    )


# ---------------------------------------------------------------------------
# Sessions
# ---------------------------------------------------------------------------

def _run_command(
    arguments: Sequence[str],
) -> str | None:
    """Run one bounded optional system command."""

    executable = shutil.which(
        arguments[0]
    )

    if executable is None:
        return None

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
                MAX_SESSION_COMMAND_SECONDS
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
    except (
        OSError,
        subprocess.TimeoutExpired,
    ):
        return None

    return result.stdout[
        :MAX_SESSION_OUTPUT_BYTES
    ].decode(
        "utf-8",
        errors="replace",
    )


def _parse_login_timestamp(
    value: str | None,
) -> datetime | None:
    """Parse loginctl timestamps."""

    if not value:
        return None

    value = value.strip()

    try:
        numeric = int(value)

        if numeric > 0:
            return datetime.fromtimestamp(
                numeric / 1_000_000,
                tz=timezone.utc,
            )
    except ValueError:
        pass

    for format_string in (
        "%a %Y-%m-%d %H:%M:%S %Z",
        "%Y-%m-%d %H:%M:%S %Z",
        "%Y-%m-%d %H:%M",
    ):
        try:
            parsed = datetime.strptime(
                value,
                format_string,
            )

            return parsed.replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            continue

    return None


def _loginctl_properties(
    session_id: str,
) -> Mapping[str, str]:
    """Read safe loginctl session properties."""

    text = _run_command(
        (
            "loginctl",
            "show-session",
            session_id,
            "--no-pager",
            "--property=Id",
            "--property=Name",
            "--property=User",
            "--property=Seat",
            "--property=TTY",
            "--property=Remote",
            "--property=RemoteHost",
            "--property=Service",
            "--property=Type",
            "--property=Class",
            "--property=State",
            "--property=Leader",
            "--property=TimestampUSec",
        )
    )

    if text is None:
        return MappingProxyType({})

    output: dict[str, str] = {}

    for line in text.splitlines():
        if "=" not in line:
            continue

        key, value = line.split(
            "=",
            1,
        )

        output[key] = value

    return MappingProxyType(output)


def collect_loginctl_sessions(
) -> tuple[LinuxLoginSession, ...]:
    """Collect active sessions using systemd-logind."""

    text = _run_command(
        (
            "loginctl",
            "list-sessions",
            "--no-legend",
            "--no-pager",
        )
    )

    if text is None:
        return ()

    output: list[LinuxLoginSession] = []

    for line in text.splitlines():
        parts = line.split()

        if not parts:
            continue

        session_id = parts[0]
        properties = _loginctl_properties(
            session_id
        )

        username = (
            properties.get("Name")
            or (
                parts[2]
                if len(parts) >= 3
                else None
            )
        )

        if not username:
            continue

        output.append(
            LinuxLoginSession(
                session_id=session_id,
                username=username,
                uid=_safe_int(
                    properties.get("User")
                ),
                seat=_optional_text(
                    properties.get("Seat")
                ),
                tty=_optional_text(
                    properties.get("TTY")
                ),
                remote_host=_optional_text(
                    properties.get(
                        "RemoteHost"
                    )
                ),
                service=_optional_text(
                    properties.get("Service")
                ),
                session_type=_optional_text(
                    properties.get("Type")
                ),
                session_class=_optional_text(
                    properties.get("Class")
                ),
                state=_optional_text(
                    properties.get("State")
                ),
                leader_pid=_safe_int(
                    properties.get("Leader")
                ),
                started_at=(
                    _parse_login_timestamp(
                        properties.get(
                            "TimestampUSec"
                        )
                    )
                ),
            )
        )

    return tuple(output)


def collect_who_sessions(
) -> tuple[LinuxLoginSession, ...]:
    """Fallback active-session collection using who."""

    text = _run_command(
        (
            "who",
            "--ips",
        )
    )

    if text is None:
        text = _run_command(
            (
                "who",
            )
        )

    if text is None:
        return ()

    output: list[LinuxLoginSession] = []

    for index, line in enumerate(
        text.splitlines(),
        start=1,
    ):
        parts = line.split()

        if len(parts) < 2:
            continue

        username = parts[0]
        tty = parts[1]

        started_at: datetime | None = None

        if len(parts) >= 4:
            timestamp_text = (
                parts[2]
                + " "
                + parts[3]
            )

            try:
                started_at = datetime.strptime(
                    timestamp_text,
                    "%Y-%m-%d %H:%M",
                ).replace(
                    tzinfo=timezone.utc
                )
            except ValueError:
                pass

        remote_host = None

        if len(parts) >= 5:
            remote_host = parts[-1].strip(
                "()"
            )

        try:
            uid = pwd.getpwnam(
                username
            ).pw_uid
        except KeyError:
            uid = None

        session_id = (
            "who:"
            + hashlib.sha256(
                (
                    username
                    + "|"
                    + tty
                    + "|"
                    + str(index)
                ).encode(
                    "utf-8"
                )
            ).hexdigest()[:16]
        )

        output.append(
            LinuxLoginSession(
                session_id=session_id,
                username=username,
                uid=uid,
                tty=tty,
                remote_host=(
                    _optional_text(
                        remote_host
                    )
                ),
                service="who",
                session_type="tty",
                state="active",
                started_at=started_at,
            )
        )

    return tuple(output)


def collect_sessions(
) -> tuple[LinuxLoginSession, ...]:
    """Collect active sessions using the best available source."""

    sessions = collect_loginctl_sessions()

    if sessions:
        return sessions

    return collect_who_sessions()


# ---------------------------------------------------------------------------
# Security observations
# ---------------------------------------------------------------------------

def _security_observations(
    identity: LinuxSystemIdentity,
    users: Sequence[LinuxUserAccount],
    keys: Sequence[LinuxAuthorizedKey],
    *,
    observed_at: datetime,
) -> tuple[
    LinuxSecurityObservation,
    ...
]:
    """Build account security-posture observations."""

    output: list[LinuxSecurityObservation] = []

    keys_by_user: CounterLike = defaultdict(int)

    for key in keys:
        keys_by_user[
            key.username
        ] += 1

    for user in users:
        resource_id = user_resource_id(
            identity.host_id,
            user.uid,
        )

        if (
            user.interactive
            and user.home_exists
            and user.home_owner_uid
            is not None
            and user.home_owner_uid
            != user.uid
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        f"{resource_id}:home-owner"
                    ),
                    name=(
                        "User home directory ownership"
                    ),
                    severity=(
                        LinuxSecuritySeverity.HIGH
                    ),
                    description=(
                        f"Home directory for user "
                        f"{user.username!r} is not "
                        "owned by that user's UID."
                    ),
                    resource_id=resource_id,
                    compliant=False,
                    observed_at=observed_at,
                    attributes={
                        "expected_uid": user.uid,
                        "actual_uid": (
                            user.home_owner_uid
                        ),
                    },
                )
            )

        if (
            user.interactive
            and user.home_mode
            is not None
            and (
                user.home_mode
                & stat.S_IWOTH
            )
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        f"{resource_id}:home-world-writable"
                    ),
                    name=(
                        "World-writable user home directory"
                    ),
                    severity=(
                        LinuxSecuritySeverity.HIGH
                    ),
                    description=(
                        f"Home directory for user "
                        f"{user.username!r} is "
                        "world writable."
                    ),
                    resource_id=resource_id,
                    compliant=False,
                    observed_at=observed_at,
                    attributes={
                        "mode": oct(
                            user.home_mode
                        ),
                    },
                )
            )

        if (
            user.uid == 0
            and user.username != "root"
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        f"{resource_id}:additional-uid-zero"
                    ),
                    name=(
                        "Additional UID 0 account"
                    ),
                    severity=(
                        LinuxSecuritySeverity.CRITICAL
                    ),
                    description=(
                        f"Account {user.username!r} "
                        "has UID 0."
                    ),
                    resource_id=resource_id,
                    compliant=False,
                    observed_at=observed_at,
                )
            )

        if (
            user.interactive
            and user.locked is False
            and user.password_set is False
            and keys_by_user[
                user.username
            ] == 0
        ):
            output.append(
                LinuxSecurityObservation(
                    observation_id=(
                        f"{resource_id}:auth-posture"
                    ),
                    name=(
                        "Interactive account without "
                        "observed password or SSH key"
                    ),
                    severity=(
                        LinuxSecuritySeverity.MEDIUM
                    ),
                    description=(
                        f"Interactive account "
                        f"{user.username!r} has no "
                        "observed password and no "
                        "authorized SSH key metadata."
                    ),
                    resource_id=resource_id,
                    compliant=None,
                    observed_at=observed_at,
                )
            )

    return tuple(output)


# Python 3.11-compatible type alias for the local counter-like mapping.
CounterLike = defaultdict[str, int]


# ---------------------------------------------------------------------------
# Resource transformation
# ---------------------------------------------------------------------------

def _user_state(
    user: LinuxUserAccount,
) -> LinuxState:
    """Map account posture to generic resource state."""

    if user.locked is True:
        return LinuxState.INACTIVE

    return LinuxState.ACTIVE


def _session_state(
    session: LinuxLoginSession,
) -> LinuxState:
    """Map session state."""

    normalized = (
        session.state
        or ""
    ).lower()

    if normalized in {
        "active",
        "online",
    }:
        return LinuxState.ACTIVE

    if normalized in {
        "closing",
        "failed",
    }:
        return LinuxState.DEGRADED

    return LinuxState.UNKNOWN


# ---------------------------------------------------------------------------
# Primary collection
# ---------------------------------------------------------------------------

def collect_users_domain(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxUsersCollection:
    """Collect users, groups, sessions, and account posture."""

    observed_at = utc_now()
    identity = (
        identity
        or collect_system_identity()
    )

    issues: list[
        LinuxCollectorIssue
    ] = []

    login_defs = collect_login_defs()
    valid_shells = collect_valid_shells()

    shadow, shadow_issue = (
        collect_shadow_posture()
    )

    if shadow_issue is not None:
        issues.append(shadow_issue)

    groups = collect_groups()

    users = collect_users(
        groups=groups,
        login_defs=login_defs,
        valid_shells=valid_shells,
        shadow=shadow,
    )

    authorized_keys, key_issues = (
        collect_authorized_keys(
            users
        )
    )

    issues.extend(key_issues)

    sessions = collect_sessions()

    users_by_name = {
        user.username: user
        for user in users
    }

    groups_by_name = {
        group.name: group
        for group in groups
    }

    resources: list[
        LinuxResource
    ] = []

    relationships: list[
        LinuxRelationship
    ] = []

    for group in groups:
        resource_id = group_resource_id(
            identity.host_id,
            group.gid,
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=LinuxResourceKind.GROUP,
                name=group.name,
                state=LinuxState.ACTIVE,
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "gid": group.gid,
                    "member_count": len(
                        group.members
                    ),
                    "members": group.members,
                    "administrator_group": (
                        group.administrator_group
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

    keys_by_user: defaultdict[
        str,
        list[LinuxAuthorizedKey],
    ] = defaultdict(list)

    for key in authorized_keys:
        keys_by_user[
            key.username
        ].append(key)

    for user in users:
        resource_id = user_resource_id(
            identity.host_id,
            user.uid,
        )

        user_keys = tuple(
            keys_by_user.get(
                user.username,
                (),
            )
        )

        resources.append(
            LinuxResource(
                resource_id=resource_id,
                kind=LinuxResourceKind.USER,
                name=user.username,
                state=_user_state(user),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "uid": user.uid,
                    "gid": user.gid,
                    "gecos": user.gecos,
                    "home": user.home,
                    "shell": user.shell,
                    "primary_group": (
                        user.primary_group
                    ),
                    "groups": (
                        user.supplementary_groups
                    ),
                    "system_account": (
                        user.system_account
                    ),
                    "interactive": (
                        user.interactive
                    ),
                    "administrator": (
                        user.administrator
                    ),
                    "locked": user.locked,
                    "password_set": (
                        user.password_set
                    ),
                    "password_last_changed": (
                        user.password_last_changed
                    ),
                    "password_minimum_days": (
                        user.password_minimum_days
                    ),
                    "password_maximum_days": (
                        user.password_maximum_days
                    ),
                    "password_warning_days": (
                        user.password_warning_days
                    ),
                    "password_inactive_days": (
                        user.password_inactive_days
                    ),
                    "account_expires_at": (
                        user.account_expires_at
                    ),
                    "home_exists": (
                        user.home_exists
                    ),
                    "home_owner_uid": (
                        user.home_owner_uid
                    ),
                    "home_mode": (
                        oct(user.home_mode)
                        if user.home_mode
                        is not None
                        else None
                    ),
                    "authorized_key_count": (
                        len(user_keys)
                    ),
                    "authorized_keys": tuple(
                        {
                            "algorithm": (
                                key.algorithm
                            ),
                            "fingerprint_sha256": (
                                key.fingerprint_sha256
                            ),
                            "comment": key.comment,
                            "source_path": (
                                key.source_path
                            ),
                            "line_number": (
                                key.line_number
                            ),
                            "options_present": (
                                key.options_present
                            ),
                        }
                        for key in user_keys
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

        for group_name in (
            user.supplementary_groups
        ):
            group = groups_by_name.get(
                group_name
            )

            if group is None:
                continue

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        resource_id
                    ),
                    target_resource_id=(
                        group_resource_id(
                            identity.host_id,
                            group.gid,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.MEMBER_OF
                    ),
                    observed_at=observed_at,
                    attributes={
                        "primary": (
                            group.gid == user.gid
                        ),
                    },
                )
            )

    active_session_users: set[str] = set()

    for session in sessions:
        session_id = session_resource_id(
            identity.host_id,
            session.session_id,
        )

        resources.append(
            LinuxResource(
                resource_id=session_id,
                kind=LinuxResourceKind.SESSION,
                name=session.session_id,
                state=_session_state(
                    session
                ),
                observed_at=observed_at,
                parent_resource_id=(
                    identity.host_id
                ),
                attributes={
                    "username": (
                        session.username
                    ),
                    "uid": session.uid,
                    "seat": session.seat,
                    "tty": session.tty,
                    "remote_host": (
                        session.remote_host
                    ),
                    "service": session.service,
                    "session_type": (
                        session.session_type
                    ),
                    "session_class": (
                        session.session_class
                    ),
                    "session_state": (
                        session.state
                    ),
                    "leader_pid": (
                        session.leader_pid
                    ),
                    "started_at": (
                        session.started_at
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
                    session_id
                ),
                relationship=(
                    LinuxRelationshipType.CONTAINS
                ),
                observed_at=observed_at,
            )
        )

        user = users_by_name.get(
            session.username
        )

        if user is not None:
            active_session_users.add(
                user.username
            )

            relationships.append(
                LinuxRelationship(
                    source_resource_id=(
                        session_id
                    ),
                    target_resource_id=(
                        user_resource_id(
                            identity.host_id,
                            user.uid,
                        )
                    ),
                    relationship=(
                        LinuxRelationshipType.RUNS_AS
                    ),
                    observed_at=observed_at,
                )
            )

    interactive_users = sum(
        1
        for user in users
        if user.interactive
    )

    administrator_users = sum(
        1
        for user in users
        if user.administrator
    )

    locked_users = sum(
        1
        for user in users
        if user.locked is True
    )

    metrics = (
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.users.total",
            value=float(len(users)),
            unit="{user}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.users.interactive",
            value=float(
                interactive_users
            ),
            unit="{user}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.users.administrators",
            value=float(
                administrator_users
            ),
            unit="{user}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.users.locked",
            value=float(
                locked_users
            ),
            unit="{user}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.sessions.active",
            value=float(len(sessions)),
            unit="{session}",
            timestamp=observed_at,
        ),
        LinuxMetric(
            resource_id=identity.host_id,
            name="system.ssh.authorized_keys",
            value=float(
                len(authorized_keys)
            ),
            unit="{key}",
            timestamp=observed_at,
        ),
    )

    security = _security_observations(
        identity,
        users,
        authorized_keys,
        observed_at=observed_at,
    )

    return LinuxUsersCollection(
        identity=identity,
        users=users,
        groups=groups,
        sessions=sessions,
        authorized_keys=authorized_keys,
        resources=tuple(resources),
        relationships=tuple(
            relationships
        ),
        metrics=metrics,
        security=security,
        issues=tuple(issues),
        attributes={
            "login_defs_available": bool(
                login_defs
            ),
            "valid_shell_count": len(
                valid_shells
            ),
            "shadow_posture_available": bool(
                shadow
            ),
            "active_session_user_count": (
                len(active_session_users)
            ),
        },
    )


def collect_users_result(
    *,
    identity: LinuxSystemIdentity | None = None,
) -> LinuxCollectionResult:
    """Collect users through the shared domain contract."""

    collected = collect_users_domain(
        identity=identity
    )

    return LinuxCollectionResult(
        domain=LinuxDomain.USER,
        resources=collected.resources,
        relationships=(
            collected.relationships
        ),
        metrics=collected.metrics,
        security=collected.security,
        issues=collected.issues,
        attributes={
            "host_id": (
                collected.identity.host_id
            ),
            "user_count": len(
                collected.users
            ),
            "group_count": len(
                collected.groups
            ),
            "session_count": len(
                collected.sessions
            ),
            "authorized_key_count": len(
                collected.authorized_keys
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
    "LinuxAuthorizedKey",
    "LinuxGroupAccount",
    "LinuxLoginSession",
    "LinuxUserAccount",
    "LinuxUsersCollection",
    "collect_authorized_keys",
    "collect_groups",
    "collect_login_defs",
    "collect_loginctl_sessions",
    "collect_sessions",
    "collect_shadow_posture",
    "collect_users",
    "collect_users_domain",
    "collect_users_result",
    "collect_valid_shells",
    "collect_who_sessions",
    "group_resource_id",
    "parse_login_defs",
    "session_resource_id",
    "system_uid_max",
    "user_resource_id",
]
