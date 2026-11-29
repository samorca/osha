"""
Pydantic schemas for OSHA General Settings.

These models represent operator-editable General Settings.

Server-owned metadata such as:

    tenant_id
    version
    updated_at
    updated_by

does not belong inside GeneralSettings itself.

The authoritative version is carried by the surrounding
request/response contract.
"""

from __future__ import annotations

from datetime import datetime
from typing import Literal
from uuid import UUID
from zoneinfo import ZoneInfo
from zoneinfo import ZoneInfoNotFoundError

from pydantic import EmailStr
from pydantic import Field
from pydantic import field_validator

from ..schemas import StrictModel


# ============================================================
# General Settings Types
# ============================================================

DateFormat = Literal[
    "locale",
    "yyyy-mm-dd",
    "dd-mmm-yyyy",
    "mm-dd-yyyy",
]


TimeFormat = Literal[
    "locale",
    "12-hour",
    "24-hour",
]


ConsoleTheme = Literal[
    "system",
    "dark",
    "light",
]


ConsoleDensity = Literal[
    "comfortable",
    "compact",
]


LandingPage = Literal[
    "overview",
    "security",
    "findings",
    "incidents",
    "models",
    "audit",
]


# ============================================================
# Editable General Settings
# ============================================================


class GeneralSettings(StrictModel):
    """
    Authoritative editable General Settings document.

    Field names use Python snake_case internally.

    The frontend can map these names directly or an API
    serialization layer can introduce camelCase aliases later.
    """

    console_name: str = Field(
        min_length=1,
        max_length=80,
    )

    environment_label: str = Field(
        min_length=1,
        max_length=60,
    )

    support_email: EmailStr | None = None

    time_zone: str = Field(
        min_length=1,
        max_length=100,
    )

    locale: str = Field(
        min_length=2,
        max_length=35,
    )

    date_format: DateFormat = "locale"

    time_format: TimeFormat = "locale"

    theme: ConsoleTheme = "system"

    density: ConsoleDensity = "comfortable"

    landing_page: LandingPage = "overview"

    reduced_motion: bool = False

    default_environment: str = Field(
        default="production",
        max_length=80,
    )

    default_region: str = Field(
        default="",
        max_length=100,
    )

    table_page_size: int = Field(
        default=25,
        ge=10,
        le=100,
    )

    refresh_interval_seconds: int = Field(
        default=60,
        ge=0,
        le=3600,
    )

    relative_timestamps: bool = True


    # ========================================================
    # Validators
    # ========================================================

    @field_validator(
        "console_name",
        "environment_label",
    )
    @classmethod
    def validate_required_text(
        cls,
        value: str,
    ) -> str:
        """
        Prevent whitespace-only required values.

        StrictModel strips surrounding whitespace before this
        validator runs.
        """

        if not value:
            raise ValueError(
                "Value must not be empty."
            )

        return value


    @field_validator(
        "time_zone",
    )
    @classmethod
    def validate_time_zone(
        cls,
        value: str,
    ) -> str:
        """
        Require a valid IANA time-zone identifier.

        Valid examples:

            UTC
            America/New_York
            America/Los_Angeles
            Europe/London
            Europe/Paris
            Asia/Tokyo
        """

        try:
            ZoneInfo(value)

        except ZoneInfoNotFoundError as error:
            raise ValueError(
                "Unknown IANA time zone."
            ) from error


        return value


    @field_validator(
        "locale",
    )
    @classmethod
    def validate_locale(
        cls,
        value: str,
    ) -> str:
        """
        Perform conservative BCP-47-style validation.

        Full locale support should ultimately be restricted to
        the locales actually supported by the console.

        Examples:

            en-US
            en-GB
            fr-FR
            de-DE
            es-ES
            ja-JP
        """

        parts = value.split("-")


        if not parts:
            raise ValueError(
                "Locale is required."
            )


        language = parts[0]


        if (
            len(language) < 2
            or len(language) > 8
            or not language.isalpha()
        ):
            raise ValueError(
                "Locale must begin with a valid language code."
            )


        for part in parts[1:]:
            if (
                not part
                or len(part) > 8
                or not part.isalnum()
            ):
                raise ValueError(
                    "Locale contains an invalid subtag."
                )


        return value


    @field_validator(
        "default_environment",
        "default_region",
    )
    @classmethod
    def validate_context_value(
        cls,
        value: str,
    ) -> str:
        """
        Prevent control characters in organizational filter
        defaults while still allowing ordinary provider names,
        region identifiers, spaces, underscores, and hyphens.
        """

        if any(
            ord(character) < 32
            for character in value
        ):
            raise ValueError(
                "Value contains an invalid control character."
            )


        return value


# ============================================================
# Update Request
# ============================================================


class UpdateGeneralSettingsRequest(StrictModel):
    """
    General Settings PUT request.

    expected_version provides optimistic concurrency.

    The router may additionally accept:

        If-Match: "<version>"

    If both values are supplied they should agree.
    """

    expected_version: int = Field(
        ge=1,
    )

    settings: GeneralSettings


# ============================================================
# General Settings Response
# ============================================================


class GeneralSettingsResponse(StrictModel):
    """
    Authoritative General Settings response.

    The frontend should replace its local authoritative copy
    with this normalized server response after every save.
    """

    namespace: Literal["general"] = "general"

    version: int = Field(
        ge=1,
    )

    settings: GeneralSettings

    updated_at: datetime

    updated_by: UUID


# ============================================================
# Preview Response
# ============================================================


class GeneralSettingsPreview(StrictModel):
    """
    Optional normalized preview model.

    This can later be used by a validation/preview endpoint if
    the console needs to inspect normalized values without
    committing them.
    """

    valid: bool = True

    settings: GeneralSettings

    restart_required: bool = False

    warnings: list[str] = Field(
        default_factory=list,
    )
