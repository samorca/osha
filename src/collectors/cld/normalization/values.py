"""
Provider-value normalization for the OSHA cloud collector.

This module centralizes conservative conversion of provider-native values
into stable Python values used by OSHA's canonical models.

Supported normalization includes:

- strings
- optional strings
- booleans
- integers
- floating-point numbers
- percentages
- timestamps
- durations
- bytes and byte-unit conversion
- mappings
- tags and labels
- string tuples
- enum values
- null-like provider values

Design goals:

- deterministic behavior
- conservative coercion
- explicit handling of malformed values
- no provider SDK dependencies
- warnings instead of silent guessing where appropriate
- preservation of unknown values when useful

This module must never normalize secrets into logs or warning metadata.
Callers are responsible for ensuring sensitive provider fields are not
passed as native_value when warnings are retained.
"""

from __future__ import annotations

import math
from collections.abc import (
    Iterable,
    Mapping,
    Sequence,
)
from datetime import (
    datetime,
    timedelta,
    timezone,
)
from enum import Enum
from types import MappingProxyType
from typing import (
    Any,
    TypeVar,
)

from .context import (
    NormalizationContext,
    NormalizationWarningCode,
)


# ---------------------------------------------------------------------------
# Types
# ---------------------------------------------------------------------------

EnumT = TypeVar(
    "EnumT",
    bound=Enum,
)


# ---------------------------------------------------------------------------
# Null-like values
# ---------------------------------------------------------------------------

DEFAULT_NULL_STRINGS: frozenset[str] = frozenset(
    {
        "",
        "null",
        "none",
        "nil",
        "n/a",
        "na",
        "unknown",
        "undefined",
        "not set",
        "not_set",
        "-",
    }
)

TRUE_STRINGS: frozenset[str] = frozenset(
    {
        "true",
        "yes",
        "y",
        "1",
        "on",
        "enabled",
        "enable",
        "active",
    }
)

FALSE_STRINGS: frozenset[str] = frozenset(
    {
        "false",
        "no",
        "n",
        "0",
        "off",
        "disabled",
        "disable",
        "inactive",
    }
)


# ---------------------------------------------------------------------------
# Byte units
# ---------------------------------------------------------------------------

BYTE_MULTIPLIERS: Mapping[
    str,
    int,
] = MappingProxyType(
    {
        "b": 1,
        "byte": 1,
        "bytes": 1,

        "kb": 1000,
        "kbyte": 1000,
        "kbytes": 1000,

        "mb": 1000 ** 2,
        "mbyte": 1000 ** 2,
        "mbytes": 1000 ** 2,

        "gb": 1000 ** 3,
        "gbyte": 1000 ** 3,
        "gbytes": 1000 ** 3,

        "tb": 1000 ** 4,
        "tbyte": 1000 ** 4,
        "tbytes": 1000 ** 4,

        "pb": 1000 ** 5,

        "kib": 1024,
        "kibibyte": 1024,

        "mib": 1024 ** 2,
        "mebibyte": 1024 ** 2,

        "gib": 1024 ** 3,
        "gibibyte": 1024 ** 3,

        "tib": 1024 ** 4,
        "tebibyte": 1024 ** 4,

        "pib": 1024 ** 5,
    }
)


# ---------------------------------------------------------------------------
# Duration units
# ---------------------------------------------------------------------------

DURATION_MULTIPLIERS: Mapping[
    str,
    float,
] = MappingProxyType(
    {
        "ns": 1e-9,
        "nanosecond": 1e-9,
        "nanoseconds": 1e-9,

        "us": 1e-6,
        "microsecond": 1e-6,
        "microseconds": 1e-6,

        "ms": 1e-3,
        "millisecond": 1e-3,
        "milliseconds": 1e-3,

        "s": 1.0,
        "sec": 1.0,
        "second": 1.0,
        "seconds": 1.0,

        "m": 60.0,
        "min": 60.0,
        "minute": 60.0,
        "minutes": 60.0,

        "h": 3600.0,
        "hr": 3600.0,
        "hour": 3600.0,
        "hours": 3600.0,

        "d": 86400.0,
        "day": 86400.0,
        "days": 86400.0,
    }
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _field_name(
    field: str | None,
) -> str:
    """Return diagnostic field label."""

    return (
        field
        if field
        else "value"
    )


def _normalized_string(
    value: str,
) -> str:
    """Return normalized comparison string."""

    return " ".join(
        value.strip().lower().split()
    )


def is_null_like(
    value: Any,
    *,
    null_strings: Iterable[str] = (
        DEFAULT_NULL_STRINGS
    ),
) -> bool:
    """Return whether a provider value should be treated as absent."""

    if value is None:
        return True

    if isinstance(
        value,
        str,
    ):
        normalized = (
            _normalized_string(
                value
            )
        )

        expected = {
            _normalized_string(
                item
            )
            for item
            in null_strings
        }

        return (
            normalized
            in expected
        )

    return False


def _warn(
    context: NormalizationContext | None,
    code: NormalizationWarningCode,
    message: str,
    *,
    field: str | None = None,
    native_value: Any = None,
    attributes: Mapping[
        str,
        Any
    ] | None = None,
) -> NormalizationContext | None:
    """Add warning when a context was supplied."""

    if context is None:
        return None

    return context.warn(
        code,
        message,
        field=field,
        native_value=native_value,
        attributes=(
            attributes
            or {}
        ),
    )


# ---------------------------------------------------------------------------
# String
# ---------------------------------------------------------------------------

def normalize_string(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: str | None = None,
    required: bool = False,
    strip: bool = True,
    lower: bool = False,
    upper: bool = False,
    max_length: int | None = None,
) -> tuple[
    str | None,
    NormalizationContext | None,
]:
    """Normalize provider-native value into string."""

    if is_null_like(
        value
    ):
        if required:
            context = _warn(
                context,
                NormalizationWarningCode.MISSING_FIELD,
                (
                    f"Required {_field_name(field)} "
                    "is missing."
                ),
                field=field,
            )

        return (
            default,
            context,
        )

    if isinstance(
        value,
        bytes,
    ):
        try:
            result = value.decode(
                "utf-8"
            )

        except UnicodeDecodeError:
            context = _warn(
                context,
                NormalizationWarningCode.INVALID_VALUE,
                (
                    f"{_field_name(field)} could "
                    "not be decoded as UTF-8."
                ),
                field=field,
            )

            return (
                default,
                context,
            )

    elif isinstance(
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
        )

    else:
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} could "
                "not be normalized as text."
            ),
            field=field,
            attributes={
                "native_type": (
                    type(
                        value
                    ).__name__
                ),
            },
        )

        return (
            default,
            context,
        )

    if strip:
        result = result.strip()

    if lower:
        result = result.lower()

    if upper:
        result = result.upper()

    if (
        max_length is not None
        and len(
            result
        )
        > max_length
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} exceeded "
                f"maximum length {max_length}."
            ),
            field=field,
            attributes={
                "actual_length": (
                    len(
                        result
                    )
                ),
                "maximum_length": (
                    max_length
                ),
            },
        )

        result = result[
            :max_length
        ]

    if (
        required
        and not result
    ):
        context = _warn(
            context,
            NormalizationWarningCode.MISSING_FIELD,
            (
                f"Required {_field_name(field)} "
                "is empty."
            ),
            field=field,
        )

        return (
            default,
            context,
        )

    return (
        result,
        context,
    )


# ---------------------------------------------------------------------------
# Boolean
# ---------------------------------------------------------------------------

def normalize_bool(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: bool | None = None,
) -> tuple[
    bool | None,
    NormalizationContext | None,
]:
    """Normalize provider-native boolean."""

    if is_null_like(
        value
    ):
        return (
            default,
            context,
        )

    if isinstance(
        value,
        bool,
    ):
        return (
            value,
            context,
        )

    if isinstance(
        value,
        int,
    ):
        if value == 1:
            return (
                True,
                context,
            )

        if value == 0:
            return (
                False,
                context,
            )

    if isinstance(
        value,
        float,
    ):
        if value == 1.0:
            return (
                True,
                context,
            )

        if value == 0.0:
            return (
                False,
                context,
            )

    if isinstance(
        value,
        str,
    ):
        normalized = (
            _normalized_string(
                value
            )
        )

        if normalized in TRUE_STRINGS:
            return (
                True,
                context,
            )

        if normalized in FALSE_STRINGS:
            return (
                False,
                context,
            )

    context = _warn(
        context,
        NormalizationWarningCode.INVALID_VALUE,
        (
            f"{_field_name(field)} could "
            "not be normalized as boolean."
        ),
        field=field,
        native_value=value,
    )

    return (
        default,
        context,
    )


# ---------------------------------------------------------------------------
# Integer
# ---------------------------------------------------------------------------

def normalize_int(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: int | None = None,
    minimum: int | None = None,
    maximum: int | None = None,
) -> tuple[
    int | None,
    NormalizationContext | None,
]:
    """Normalize provider-native integer."""

    if is_null_like(
        value
    ):
        return (
            default,
            context,
        )

    try:
        if isinstance(
            value,
            bool,
        ):
            raise ValueError

        if isinstance(
            value,
            int,
        ):
            result = value

        elif isinstance(
            value,
            float,
        ):
            if (
                not math.isfinite(
                    value
                )
                or not value.is_integer()
            ):
                raise ValueError

            result = int(
                value
            )

        elif isinstance(
            value,
            str,
        ):
            text = (
                value.strip()
                .replace(
                    ",",
                    "",
                )
                .replace(
                    "_",
                    "",
                )
            )

            result = int(
                text,
                10,
            )

        else:
            raise ValueError

    except (
        TypeError,
        ValueError,
        OverflowError,
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} could "
                "not be normalized as integer."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    if (
        minimum is not None
        and result < minimum
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} is below "
                f"minimum {minimum}."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    if (
        maximum is not None
        and result > maximum
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} exceeds "
                f"maximum {maximum}."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    return (
        result,
        context,
    )


# ---------------------------------------------------------------------------
# Float
# ---------------------------------------------------------------------------

def normalize_float(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: float | None = None,
    minimum: float | None = None,
    maximum: float | None = None,
) -> tuple[
    float | None,
    NormalizationContext | None,
]:
    """Normalize provider-native finite floating-point value."""

    if is_null_like(
        value
    ):
        return (
            default,
            context,
        )

    try:
        if isinstance(
            value,
            bool,
        ):
            raise ValueError

        if isinstance(
            value,
            str,
        ):
            value = (
                value.strip()
                .replace(
                    ",",
                    "",
                )
                .replace(
                    "_",
                    "",
                )
            )

        result = float(
            value
        )

        if not math.isfinite(
            result
        ):
            raise ValueError

    except (
        TypeError,
        ValueError,
        OverflowError,
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} could "
                "not be normalized as a finite number."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    if (
        minimum is not None
        and result < minimum
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} is below "
                f"minimum {minimum}."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    if (
        maximum is not None
        and result > maximum
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} exceeds "
                f"maximum {maximum}."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    return (
        result,
        context,
    )


# ---------------------------------------------------------------------------
# Percentage
# ---------------------------------------------------------------------------

def normalize_percentage(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: float | None = None,
    ratio: bool = False,
    clamp: bool = False,
) -> tuple[
    float | None,
    NormalizationContext | None,
]:
    """
    Normalize value into 0..100 percentage.

    ratio=True interprets 0..1 input as a ratio.

    Examples:
        0.95, ratio=True  -> 95.0
        "95%"             -> 95.0
        95                -> 95.0
    """

    if is_null_like(
        value
    ):
        return (
            default,
            context,
        )

    percent_text = False

    if isinstance(
        value,
        str,
    ):
        text = value.strip()

        if text.endswith(
            "%"
        ):
            percent_text = True

            value = text[
                :-1
            ].strip()

    normalized, context = (
        normalize_float(
            value,
            context=context,
            field=field,
            default=None,
        )
    )

    if normalized is None:
        return (
            default,
            context,
        )

    if (
        ratio
        and not percent_text
    ):
        normalized *= 100.0

    if not (
        0.0
        <= normalized
        <= 100.0
    ):
        if clamp:
            original = normalized

            normalized = max(
                0.0,
                min(
                    100.0,
                    normalized,
                ),
            )

            context = _warn(
                context,
                NormalizationWarningCode.INVALID_VALUE,
                (
                    f"{_field_name(field)} was "
                    "clamped to percentage range."
                ),
                field=field,
                native_value=original,
            )

        else:
            context = _warn(
                context,
                NormalizationWarningCode.INVALID_VALUE,
                (
                    f"{_field_name(field)} must "
                    "be between 0 and 100."
                ),
                field=field,
                native_value=normalized,
            )

            return (
                default,
                context,
            )

    return (
        normalized,
        context,
    )


# ---------------------------------------------------------------------------
# Timestamp
# ---------------------------------------------------------------------------

def normalize_datetime(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: datetime | None = None,
    unix_unit: str = "s",
    assume_timezone: timezone | None = (
        timezone.utc
    ),
) -> tuple[
    datetime | None,
    NormalizationContext | None,
]:
    """
    Normalize datetime into timezone-aware UTC.

    Supported inputs:

    - datetime
    - ISO 8601 strings
    - numeric Unix timestamps

    unix_unit:
        s
        ms
        us
        ns
    """

    if is_null_like(
        value
    ):
        return (
            default,
            context,
        )

    result: datetime | None = None

    try:
        if isinstance(
            value,
            datetime,
        ):
            result = value

        elif isinstance(
            value,
            (
                int,
                float,
            ),
        ) and not isinstance(
            value,
            bool,
        ):
            divisor = {
                "s": 1.0,
                "ms": 1000.0,
                "us": 1_000_000.0,
                "ns": 1_000_000_000.0,
            }.get(
                unix_unit.lower()
            )

            if divisor is None:
                raise ValueError(
                    "unsupported Unix timestamp unit"
                )

            timestamp = (
                float(
                    value
                )
                / divisor
            )

            result = (
                datetime.fromtimestamp(
                    timestamp,
                    tz=timezone.utc,
                )
            )

        elif isinstance(
            value,
            str,
        ):
            text = value.strip()

            if text.endswith(
                "Z"
            ):
                text = (
                    text[:-1]
                    + "+00:00"
                )

            result = (
                datetime.fromisoformat(
                    text
                )
            )

        else:
            raise ValueError

        if (
            result.tzinfo is None
            or result.utcoffset() is None
        ):
            if assume_timezone is None:
                raise ValueError(
                    "naive datetime has no timezone"
                )

            result = result.replace(
                tzinfo=assume_timezone
            )

            context = _warn(
                context,
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    f"{_field_name(field)} had no "
                    "timezone; configured timezone "
                    "was assumed."
                ),
                field=field,
            )

        result = result.astimezone(
            timezone.utc
        )

    except (
        TypeError,
        ValueError,
        OverflowError,
        OSError,
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} could not "
                "be normalized as datetime."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    return (
        result,
        context,
    )


# ---------------------------------------------------------------------------
# Duration
# ---------------------------------------------------------------------------

def normalize_duration_seconds(
    value: Any,
    *,
    unit: str = "s",
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: float | None = None,
    minimum: float | None = 0.0,
) -> tuple[
    float | None,
    NormalizationContext | None,
]:
    """Normalize duration into seconds."""

    if isinstance(
        value,
        timedelta,
    ):
        result = (
            value.total_seconds()
        )

    else:
        result, context = (
            normalize_float(
                value,
                context=context,
                field=field,
                default=None,
            )
        )

        if result is None:
            return (
                default,
                context,
            )

        multiplier = (
            DURATION_MULTIPLIERS.get(
                unit.strip().lower()
            )
        )

        if multiplier is None:
            context = _warn(
                context,
                NormalizationWarningCode.UNKNOWN_UNIT,
                (
                    f"Unknown duration unit "
                    f"for {_field_name(field)}."
                ),
                field=field,
                native_value=unit,
            )

            return (
                default,
                context,
            )

        result *= (
            multiplier
        )

    if (
        minimum is not None
        and result < minimum
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} duration "
                "is below minimum."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    return (
        result,
        context,
    )


# ---------------------------------------------------------------------------
# Bytes
# ---------------------------------------------------------------------------

def normalize_bytes(
    value: Any,
    *,
    unit: str = "b",
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: int | None = None,
    minimum: int | None = 0,
) -> tuple[
    int | None,
    NormalizationContext | None,
]:
    """Normalize storage/memory quantity into bytes."""

    numeric, context = (
        normalize_float(
            value,
            context=context,
            field=field,
            default=None,
        )
    )

    if numeric is None:
        return (
            default,
            context,
        )

    normalized_unit = (
        unit.strip().lower()
    )

    multiplier = (
        BYTE_MULTIPLIERS.get(
            normalized_unit
        )
    )

    if multiplier is None:
        context = _warn(
            context,
            NormalizationWarningCode.UNKNOWN_UNIT,
            (
                f"Unknown byte unit "
                f"for {_field_name(field)}."
            ),
            field=field,
            native_value=unit,
        )

        return (
            default,
            context,
        )

    result_float = (
        numeric
        * multiplier
    )

    if not math.isfinite(
        result_float
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} byte "
                "conversion overflowed."
            ),
            field=field,
        )

        return (
            default,
            context,
        )

    result = int(
        round(
            result_float
        )
    )

    if (
        minimum is not None
        and result < minimum
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} byte "
                "quantity is below minimum."
            ),
            field=field,
            native_value=value,
        )

        return (
            default,
            context,
        )

    if normalized_unit not in {
        "b",
        "byte",
        "bytes",
    }:
        context = _warn(
            context,
            NormalizationWarningCode.UNIT_CONVERSION,
            (
                f"{_field_name(field)} was "
                "converted to bytes."
            ),
            field=field,
            attributes={
                "source_unit": (
                    unit
                ),
                "target_unit": "bytes",
            },
        )

    return (
        result,
        context,
    )


# ---------------------------------------------------------------------------
# Enum
# ---------------------------------------------------------------------------

def normalize_enum(
    value: Any,
    enum_type: type[
        EnumT
    ],
    *,
    aliases: Mapping[
        str,
        EnumT | str
    ] | None = None,
    context: NormalizationContext | None = None,
    field: str | None = None,
    default: EnumT | None = None,
    case_sensitive: bool = False,
) -> tuple[
    EnumT | None,
    NormalizationContext | None,
]:
    """Normalize provider value into target enum."""

    if value is None:
        return (
            default,
            context,
        )

    if isinstance(
        value,
        enum_type,
    ):
        return (
            value,
            context,
        )

    raw = str(
        value
    ).strip()

    compare = (
        raw
        if case_sensitive
        else raw.lower()
    )

    for member in enum_type:
        candidate = str(
            member.value
        )

        candidate_compare = (
            candidate
            if case_sensitive
            else candidate.lower()
        )

        if (
            compare
            == candidate_compare
        ):
            return (
                member,
                context,
            )

        name_compare = (
            member.name
            if case_sensitive
            else member.name.lower()
        )

        if compare == name_compare:
            return (
                member,
                context,
            )

    if aliases:
        for alias, mapped in (
            aliases.items()
        ):
            alias_compare = (
                alias
                if case_sensitive
                else alias.lower()
            )

            if (
                compare
                != alias_compare
            ):
                continue

            if isinstance(
                mapped,
                enum_type,
            ):
                return (
                    mapped,
                    context,
                )

            try:
                return (
                    enum_type(
                        mapped
                    ),
                    context,
                )

            except ValueError:
                break

    context = _warn(
        context,
        NormalizationWarningCode.UNKNOWN_VALUE,
        (
            f"Unknown {_field_name(field)} "
            f"value for {enum_type.__name__}."
        ),
        field=field,
        native_value=value,
        attributes={
            "enum": (
                enum_type.__name__
            ),
        },
    )

    return (
        default,
        context,
    )


# ---------------------------------------------------------------------------
# String sequence
# ---------------------------------------------------------------------------

def normalize_string_tuple(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    separator: str | None = None,
    lower: bool = False,
    unique: bool = True,
) -> tuple[
    tuple[
        str,
        ...
    ],
    NormalizationContext | None,
]:
    """Normalize provider value into immutable string tuple."""

    if is_null_like(
        value
    ):
        return (
            (),
            context,
        )

    if isinstance(
        value,
        str,
    ):
        if separator is not None:
            items = value.split(
                separator
            )

        else:
            items = [
                value
            ]

    elif isinstance(
        value,
        Mapping,
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} cannot "
                "be normalized as a string list "
                "from a mapping."
            ),
            field=field,
        )

        return (
            (),
            context,
        )

    else:
        try:
            items = list(
                value
            )

        except TypeError:
            items = [
                value
            ]

    result: list[str] = []

    for item in items:
        if is_null_like(
            item
        ):
            continue

        if not isinstance(
            item,
            (
                str,
                int,
                float,
                bool,
            ),
        ):
            context = _warn(
                context,
                NormalizationWarningCode.INVALID_VALUE,
                (
                    f"{_field_name(field)} "
                    "contained a non-scalar item."
                ),
                field=field,
                attributes={
                    "native_type": (
                        type(
                            item
                        ).__name__
                    ),
                },
            )

            continue

        text = str(
            item
        ).strip()

        if lower:
            text = text.lower()

        if text:
            result.append(
                text
            )

    if unique:
        result = list(
            dict.fromkeys(
                result
            )
        )

    return (
        tuple(
            result
        ),
        context,
    )


# ---------------------------------------------------------------------------
# String mapping
# ---------------------------------------------------------------------------

def normalize_string_mapping(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = None,
    lower_keys: bool = False,
    strip_values: bool = True,
    drop_null_values: bool = True,
) -> tuple[
    Mapping[str, str],
    NormalizationContext | None,
]:
    """Normalize provider mapping into immutable string mapping."""

    if value is None:
        return (
            MappingProxyType({}),
            context,
        )

    if not isinstance(
        value,
        Mapping,
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} must "
                "be a mapping."
            ),
            field=field,
            attributes={
                "native_type": (
                    type(
                        value
                    ).__name__
                ),
            },
        )

        return (
            MappingProxyType({}),
            context,
        )

    result: dict[
        str,
        str,
    ] = {}

    for raw_key, raw_value in (
        value.items()
    ):
        if is_null_like(
            raw_key
        ):
            continue

        key = str(
            raw_key
        ).strip()

        if lower_keys:
            key = key.lower()

        if not key:
            continue

        if (
            drop_null_values
            and is_null_like(
                raw_value
            )
        ):
            continue

        if isinstance(
            raw_value,
            (
                str,
                int,
                float,
                bool,
            ),
        ):
            text = str(
                raw_value
            )

            if strip_values:
                text = text.strip()

            result[
                key
            ] = text

        else:
            context = _warn(
                context,
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    f"{_field_name(field)} "
                    "contained a non-scalar value "
                    "that was omitted."
                ),
                field=field,
                attributes={
                    "key": (
                        key
                    ),
                    "native_type": (
                        type(
                            raw_value
                        ).__name__
                    ),
                },
            )

    return (
        MappingProxyType(
            result
        ),
        context,
    )


# ---------------------------------------------------------------------------
# Provider tags
# ---------------------------------------------------------------------------

def normalize_tags(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = "tags",
    lower_keys: bool = False,
) -> tuple[
    Mapping[str, str],
    NormalizationContext | None,
]:
    """
    Normalize common provider tag structures.

    Supports:

    Mapping:
        {"Environment": "prod"}

    AWS-style sequence:
        [{"Key": "Environment", "Value": "prod"}]

    Generic sequence:
        [{"key": "Environment", "value": "prod"}]
    """

    if value is None:
        return (
            MappingProxyType({}),
            context,
        )

    if isinstance(
        value,
        Mapping,
    ):
        return normalize_string_mapping(
            value,
            context=context,
            field=field,
            lower_keys=lower_keys,
        )

    if isinstance(
        value,
        (
            str,
            bytes,
        ),
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} must "
                "be a mapping or sequence."
            ),
            field=field,
        )

        return (
            MappingProxyType({}),
            context,
        )

    try:
        items = list(
            value
        )

    except TypeError:
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} must "
                "be a mapping or sequence."
            ),
            field=field,
        )

        return (
            MappingProxyType({}),
            context,
        )

    result: dict[
        str,
        str,
    ] = {}

    for item in items:
        if not isinstance(
            item,
            Mapping,
        ):
            context = _warn(
                context,
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    f"{_field_name(field)} contained "
                    "an unsupported tag item."
                ),
                field=field,
            )

            continue

        key = (
            item.get(
                "Key"
            )
            if "Key"
            in item
            else item.get(
                "key"
            )
        )

        tag_value = (
            item.get(
                "Value"
            )
            if "Value"
            in item
            else item.get(
                "value"
            )
        )

        if is_null_like(
            key
        ):
            continue

        normalized_key = str(
            key
        ).strip()

        if lower_keys:
            normalized_key = (
                normalized_key.lower()
            )

        if is_null_like(
            tag_value
        ):
            normalized_value = ""

        elif isinstance(
            tag_value,
            (
                str,
                int,
                float,
                bool,
            ),
        ):
            normalized_value = str(
                tag_value
            ).strip()

        else:
            context = _warn(
                context,
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    f"Tag {normalized_key} "
                    "contained a non-scalar value "
                    "and was omitted."
                ),
                field=field,
            )

            continue

        result[
            normalized_key
        ] = normalized_value

    return (
        MappingProxyType(
            result
        ),
        context,
    )


# ---------------------------------------------------------------------------
# Safe attributes
# ---------------------------------------------------------------------------

DEFAULT_SENSITIVE_KEY_FRAGMENTS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "secret",
        "token",
        "private_key",
        "privatekey",
        "access_key_secret",
        "client_secret",
        "authorization",
        "cookie",
        "refresh_token",
        "session_token",
        "mfa_seed",
        "recovery_code",
    }
)


def is_sensitive_key(
    key: str,
    *,
    sensitive_fragments: Iterable[str] = (
        DEFAULT_SENSITIVE_KEY_FRAGMENTS
    ),
) -> bool:
    """Return whether an attribute key appears sensitive."""

    normalized = (
        key.strip()
        .lower()
        .replace(
            "-",
            "_",
        )
        .replace(
            ".",
            "_",
        )
    )

    return any(
        fragment.lower()
        in normalized
        for fragment
        in sensitive_fragments
    )


def normalize_safe_attributes(
    value: Any,
    *,
    context: NormalizationContext | None = None,
    field: str | None = "attributes",
    sensitive_fragments: Iterable[str] = (
        DEFAULT_SENSITIVE_KEY_FRAGMENTS
    ),
    max_string_length: int = 4096,
) -> tuple[
    Mapping[str, Any],
    NormalizationContext | None,
]:
    """
    Normalize safe shallow provider attributes.

    Keys that appear to contain secrets are omitted.

    Nested maps and sequences are retained only when they contain simple
    JSON-like values. This function is intentionally conservative.
    """

    if value is None:
        return (
            MappingProxyType({}),
            context,
        )

    if not isinstance(
        value,
        Mapping,
    ):
        context = _warn(
            context,
            NormalizationWarningCode.INVALID_VALUE,
            (
                f"{_field_name(field)} must "
                "be a mapping."
            ),
            field=field,
        )

        return (
            MappingProxyType({}),
            context,
        )

    sensitive = tuple(
        sensitive_fragments
    )

    result: dict[
        str,
        Any,
    ] = {}

    for raw_key, raw_value in (
        value.items()
    ):
        key = str(
            raw_key
        ).strip()

        if not key:
            continue

        if is_sensitive_key(
            key,
            sensitive_fragments=sensitive,
        ):
            context = _warn(
                context,
                NormalizationWarningCode.PROVIDER_EXTENSION,
                (
                    "Potentially sensitive provider "
                    "attribute was omitted."
                ),
                field=field,
                attributes={
                    "key": (
                        key
                    ),
                },
            )

            continue

        normalized, accepted = (
            _normalize_safe_value(
                raw_value,
                max_string_length=(
                    max_string_length
                ),
                sensitive_fragments=(
                    sensitive
                ),
            )
        )

        if not accepted:
            context = _warn(
                context,
                NormalizationWarningCode.PARTIAL_DATA,
                (
                    f"Provider attribute {key} "
                    "contained unsupported data "
                    "and was omitted."
                ),
                field=field,
                attributes={
                    "key": (
                        key
                    ),
                    "native_type": (
                        type(
                            raw_value
                        ).__name__
                    ),
                },
            )

            continue

        result[
            key
        ] = normalized

    return (
        MappingProxyType(
            result
        ),
        context,
    )


def _normalize_safe_value(
    value: Any,
    *,
    max_string_length: int,
    sensitive_fragments: Sequence[str],
    depth: int = 0,
) -> tuple[
    Any,
    bool,
]:
    """Recursively normalize bounded JSON-like attribute values."""

    if depth > 4:
        return (
            None,
            False,
        )

    if value is None:
        return (
            None,
            True,
        )

    if isinstance(
        value,
        bool,
    ):
        return (
            value,
            True,
        )

    if isinstance(
        value,
        int,
    ):
        return (
            value,
            True,
        )

    if isinstance(
        value,
        float,
    ):
        if not math.isfinite(
            value
        ):
            return (
                None,
                False,
            )

        return (
            value,
            True,
        )

    if isinstance(
        value,
        str,
    ):
        if (
            len(
                value
            )
            > max_string_length
        ):
            return (
                value[
                    :max_string_length
                ],
                True,
            )

        return (
            value,
            True,
        )

    if isinstance(
        value,
        datetime,
    ):
        if (
            value.tzinfo is None
            or value.utcoffset() is None
        ):
            value = value.replace(
                tzinfo=timezone.utc
            )

        return (
            value.astimezone(
                timezone.utc
            ).isoformat(),
            True,
        )

    if isinstance(
        value,
        Mapping,
    ):
        result: dict[
            str,
            Any,
        ] = {}

        for raw_key, raw_item in (
            value.items()
        ):
            key = str(
                raw_key
            ).strip()

            if (
                not key
                or is_sensitive_key(
                    key,
                    sensitive_fragments=(
                        sensitive_fragments
                    ),
                )
            ):
                continue

            normalized, accepted = (
                _normalize_safe_value(
                    raw_item,
                    max_string_length=(
                        max_string_length
                    ),
                    sensitive_fragments=(
                        sensitive_fragments
                    ),
                    depth=(
                        depth + 1
                    ),
                )
            )

            if accepted:
                result[
                    key
                ] = normalized

        return (
            result,
            True,
        )

    if isinstance(
        value,
        (
            list,
            tuple,
            set,
            frozenset,
        ),
    ):
        result: list[
            Any
        ] = []

        for item in value:
            normalized, accepted = (
                _normalize_safe_value(
                    item,
                    max_string_length=(
                        max_string_length
                    ),
                    sensitive_fragments=(
                        sensitive_fragments
                    ),
                    depth=(
                        depth + 1
                    ),
                )
            )

            if accepted:
                result.append(
                    normalized
                )

        return (
            result,
            True,
        )

    return (
        None,
        False,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "BYTE_MULTIPLIERS",
    "DEFAULT_NULL_STRINGS",
    "DEFAULT_SENSITIVE_KEY_FRAGMENTS",
    "DURATION_MULTIPLIERS",
    "FALSE_STRINGS",
    "TRUE_STRINGS",
    "is_null_like",
    "is_sensitive_key",
    "normalize_bool",
    "normalize_bytes",
    "normalize_datetime",
    "normalize_duration_seconds",
    "normalize_enum",
    "normalize_float",
    "normalize_int",
    "normalize_percentage",
    "normalize_safe_attributes",
    "normalize_string",
    "normalize_string_mapping",
    "normalize_string_tuple",
    "normalize_tags",
]
