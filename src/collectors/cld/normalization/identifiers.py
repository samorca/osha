"""
Canonical resource identifiers for the OSHA cloud collector.

This module converts provider-native resource identifiers into deterministic
provider-neutral OSHA resource IDs.

Design goals:

- deterministic
- stable across repeated collection runs
- collision resistant across providers/accounts/regions
- safe for logs, APIs, keys, and topology edges
- independent of provider SDK objects
- preserves native identifiers separately
- reversible enough for debugging and inspection

Canonical IDs use an OSHA URI-like format:

    osha://<provider>/<account>/<kind>/<encoded-native-id>

Regional resources may optionally include region scope:

    osha://aws/123456789012/us-east-1/compute.instance/i-0123456789abcdef0

Examples:

AWS EC2:
    osha://aws/123456789012/us-east-1/compute.instance/i-0123456789abcdef0

Azure:
    osha://azure/<subscription>/eastus/compute.instance/%2Fsubscriptions%2F...

Google Cloud:
    osha://gcp/my-project/us-central1/compute.instance/projects%2F...

Global IAM resource:
    osha://aws/123456789012/identity.user/alice

The original native identifier must always remain available separately in
CloudResource.native_id.

Credentials, tokens, secret values, URLs containing credentials, and other
authentication material must never be used as resource identifiers.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from types import MappingProxyType
from collections.abc import Mapping
from typing import Any
from urllib.parse import quote, unquote, urlsplit

from ..core.models import (
    CloudProvider,
    ResourceKind,
)
from .context import (
    NormalizationContext,
    NormalizationWarningCode,
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

CANONICAL_SCHEME = "osha"

CANONICAL_PREFIX = (
    CANONICAL_SCHEME
    + "://"
)

DEFAULT_HASH_LENGTH = 16

MAX_CANONICAL_ID_LENGTH = 2048


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _require_text(
    name: str,
    value: str,
) -> str:
    """Validate required non-empty text."""

    value = value.strip()

    if not value:
        raise ValueError(
            f"{name} must not be empty"
        )

    return value


def _optional_text(
    value: str | None,
) -> str | None:
    """Normalize optional text."""

    if value is None:
        return None

    value = value.strip()

    return (
        value
        if value
        else None
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(values)
    )


def _provider_value(
    provider: CloudProvider | str,
) -> str:
    """Return stable provider identifier."""

    if isinstance(
        provider,
        CloudProvider,
    ):
        value = (
            provider.value
        )

    else:
        value = str(
            provider
        )

    value = _require_text(
        "provider",
        value,
    )

    return value.lower()


def _kind_value(
    kind: ResourceKind | str,
) -> str:
    """Return stable resource-kind identifier."""

    if isinstance(
        kind,
        ResourceKind,
    ):
        value = (
            kind.value
        )

    else:
        value = str(
            kind
        )

    return _require_text(
        "kind",
        value,
    ).lower()


# ---------------------------------------------------------------------------
# Encoding
# ---------------------------------------------------------------------------

def encode_component(
    value: str,
) -> str:
    """
    Percent-encode one canonical ID component.

    Only RFC 3986 unreserved characters remain unescaped.
    """

    value = _require_text(
        "identifier component",
        value,
    )

    return quote(
        value,
        safe="-._~",
    )


def decode_component(
    value: str,
) -> str:
    """Decode one canonical ID component."""

    return unquote(
        _require_text(
            "identifier component",
            value,
        )
    )


# ---------------------------------------------------------------------------
# Identifier scope
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class ResourceIdentityScope:
    """Stable resource-identity namespace."""

    provider: CloudProvider | str

    account_id: str

    region: str | None = None

    availability_zone: str | None = None

    tenant_id: str | None = None

    organization_id: str | None = None

    attributes: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        for name in (
            "region",
            "availability_zone",
            "tenant_id",
            "organization_id",
        ):
            object.__setattr__(
                self,
                name,
                _optional_text(
                    getattr(
                        self,
                        name,
                    )
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )

    @property
    def provider_value(
        self,
    ) -> str:
        """Return normalized provider text."""

        return _provider_value(
            self.provider
        )

    @classmethod
    def from_context(
        cls,
        context: NormalizationContext,
    ) -> ResourceIdentityScope:
        """Construct identity scope from normalization context."""

        return cls(
            provider=(
                context.provider
            ),
            account_id=(
                context.account_id
            ),
            region=(
                context.region
            ),
            availability_zone=(
                context.availability_zone
            ),
            tenant_id=(
                context.scope.tenant_id
            ),
            organization_id=(
                context.scope.organization_id
            ),
        )


# ---------------------------------------------------------------------------
# Canonical identifier
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class CanonicalResourceIdentifier:
    """Parsed canonical OSHA resource identifier."""

    provider: str

    account_id: str

    kind: str

    native_id: str

    region: str | None = None

    digest: str | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "provider",
            _require_text(
                "provider",
                self.provider,
            ).lower(),
        )

        object.__setattr__(
            self,
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        object.__setattr__(
            self,
            "kind",
            _require_text(
                "kind",
                self.kind,
            ).lower(),
        )

        object.__setattr__(
            self,
            "native_id",
            _require_text(
                "native_id",
                self.native_id,
            ),
        )

        object.__setattr__(
            self,
            "region",
            _optional_text(
                self.region
            ),
        )

        object.__setattr__(
            self,
            "digest",
            _optional_text(
                self.digest
            ),
        )

    def __str__(
        self,
    ) -> str:
        """Return canonical resource ID."""

        return build_resource_id(
            provider=self.provider,
            account_id=self.account_id,
            kind=self.kind,
            native_id=self.native_id,
            region=self.region,
        )


# ---------------------------------------------------------------------------
# Canonical builder
# ---------------------------------------------------------------------------

def build_resource_id(
    *,
    provider: CloudProvider | str,
    account_id: str,
    kind: ResourceKind | str,
    native_id: str,
    region: str | None = None,
    include_region: bool | None = None,
) -> str:
    """
    Build deterministic OSHA canonical resource identifier.

    Region inclusion defaults to True when a non-empty region is provided.
    """

    provider_value = (
        _provider_value(
            provider
        )
    )

    account = _require_text(
        "account_id",
        account_id,
    )

    kind_value = (
        _kind_value(
            kind
        )
    )

    native = _require_text(
        "native_id",
        native_id,
    )

    region = (
        _optional_text(
            region
        )
    )

    if include_region is None:
        include_region = (
            region is not None
        )

    components = [
        encode_component(
            provider_value
        ),
        encode_component(
            account
        ),
    ]

    if (
        include_region
        and region is not None
    ):
        components.append(
            encode_component(
                region
            )
        )

    components.extend(
        (
            encode_component(
                kind_value
            ),
            encode_component(
                native
            ),
        )
    )

    resource_id = (
        CANONICAL_PREFIX
        + "/".join(
            components
        )
    )

    if (
        len(
            resource_id
        )
        > MAX_CANONICAL_ID_LENGTH
    ):
        raise ValueError(
            "canonical resource identifier "
            "exceeds maximum length"
        )

    return resource_id


def build_resource_id_from_context(
    context: NormalizationContext,
    *,
    kind: ResourceKind | str,
    native_id: str,
    region: str | None = None,
    include_region: bool | None = None,
) -> str:
    """Build canonical resource ID using normalization context."""

    return build_resource_id(
        provider=(
            context.provider
        ),
        account_id=(
            context.account_id
        ),
        kind=kind,
        native_id=native_id,
        region=(
            region
            if region is not None
            else context.region
        ),
        include_region=(
            include_region
        ),
    )


# ---------------------------------------------------------------------------
# Global identifiers
# ---------------------------------------------------------------------------

def build_global_resource_id(
    *,
    provider: CloudProvider | str,
    account_id: str,
    kind: ResourceKind | str,
    native_id: str,
) -> str:
    """
    Build globally-scoped canonical resource identifier.

    Useful for IAM users, accounts, global distributions, policies, and
    other resources whose identity should not depend on region.
    """

    return build_resource_id(
        provider=provider,
        account_id=account_id,
        kind=kind,
        native_id=native_id,
        include_region=False,
    )


# ---------------------------------------------------------------------------
# Zone identifiers
# ---------------------------------------------------------------------------

def build_zonal_resource_id(
    *,
    provider: CloudProvider | str,
    account_id: str,
    region: str,
    availability_zone: str,
    kind: ResourceKind | str,
    native_id: str,
) -> str:
    """
    Build canonical ID incorporating explicit zone identity.

    Zone becomes part of the native identity payload so the base canonical
    layout remains stable.
    """

    zone = _require_text(
        "availability_zone",
        availability_zone,
    )

    native = _require_text(
        "native_id",
        native_id,
    )

    scoped_native = (
        zone
        + "/"
        + native
    )

    return build_resource_id(
        provider=provider,
        account_id=account_id,
        region=region,
        kind=kind,
        native_id=scoped_native,
    )


# ---------------------------------------------------------------------------
# Opaque fallback identifiers
# ---------------------------------------------------------------------------

def stable_digest(
    value: str,
    *,
    length: int = DEFAULT_HASH_LENGTH,
) -> str:
    """Return stable lowercase SHA-256 prefix."""

    value = _require_text(
        "value",
        value,
    )

    if not (
        8
        <= length
        <= 64
    ):
        raise ValueError(
            "digest length must be "
            "between 8 and 64"
        )

    return hashlib.sha256(
        value.encode(
            "utf-8"
        )
    ).hexdigest()[
        :length
    ]


def build_opaque_resource_id(
    *,
    provider: CloudProvider | str,
    account_id: str,
    kind: ResourceKind | str,
    identity_material: str,
    region: str | None = None,
    hash_length: int = DEFAULT_HASH_LENGTH,
) -> str:
    """
    Build stable identifier when provider input has no usable native ID.

    identity_material should contain non-secret stable provider metadata.

    Never use secrets, tokens, credentials, passwords, or customer payloads
    as identity material.
    """

    digest = stable_digest(
        identity_material,
        length=hash_length,
    )

    return build_resource_id(
        provider=provider,
        account_id=account_id,
        kind=kind,
        native_id=(
            "opaque:"
            + digest
        ),
        region=region,
    )


# ---------------------------------------------------------------------------
# Parsing
# ---------------------------------------------------------------------------

def parse_resource_id(
    resource_id: str,
) -> CanonicalResourceIdentifier:
    """Parse canonical OSHA resource identifier."""

    resource_id = _require_text(
        "resource_id",
        resource_id,
    )

    parsed = urlsplit(
        resource_id
    )

    if parsed.scheme != CANONICAL_SCHEME:
        raise ValueError(
            "resource_id is not an OSHA "
            "canonical identifier"
        )

    provider = (
        decode_component(
            parsed.netloc
        )
    )

    parts = [
        decode_component(
            part
        )
        for part
        in parsed.path.split(
            "/"
        )
        if part
    ]

    # Global:
    #   account / kind / native
    #
    # Regional:
    #   account / region / kind / native
    if len(parts) == 3:
        account_id, kind, native_id = (
            parts
        )

        region = None

    elif len(parts) == 4:
        (
            account_id,
            region,
            kind,
            native_id,
        ) = parts

    else:
        raise ValueError(
            "invalid OSHA canonical "
            "resource identifier"
        )

    digest = None

    if native_id.startswith(
        "opaque:"
    ):
        digest = native_id[
            len(
                "opaque:"
            ):
        ]

    return CanonicalResourceIdentifier(
        provider=provider,
        account_id=account_id,
        region=region,
        kind=kind,
        native_id=native_id,
        digest=digest,
    )


def is_canonical_resource_id(
    value: str,
) -> bool:
    """Return whether value is a valid canonical OSHA resource ID."""

    try:
        parse_resource_id(
            value
        )

    except (
        TypeError,
        ValueError,
    ):
        return False

    return True


# ---------------------------------------------------------------------------
# Provider-native identifier helpers
# ---------------------------------------------------------------------------

AWS_ARN_RE = re.compile(
    r"^arn:"
    r"(?P<partition>[^:]+):"
    r"(?P<service>[^:]*):"
    r"(?P<region>[^:]*):"
    r"(?P<account>[^:]*):"
    r"(?P<resource>.+)$"
)


@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSArn:
    """Parsed AWS ARN metadata."""

    partition: str

    service: str

    region: str | None

    account_id: str | None

    resource: str


def parse_aws_arn(
    value: str,
) -> AWSArn | None:
    """Parse AWS ARN when value is ARN-shaped."""

    match = AWS_ARN_RE.match(
        value.strip()
    )

    if match is None:
        return None

    return AWSArn(
        partition=(
            match.group(
                "partition"
            )
        ),
        service=(
            match.group(
                "service"
            )
        ),
        region=(
            match.group(
                "region"
            )
            or None
        ),
        account_id=(
            match.group(
                "account"
            )
            or None
        ),
        resource=(
            match.group(
                "resource"
            )
        ),
    )


def normalize_azure_resource_id(
    value: str,
) -> str:
    """
    Normalize Azure Resource Manager ID.

    Azure ARM identifiers are case-insensitive in practical resource
    identity contexts, so canonical comparison uses lowercase normalized
    path form.
    """

    value = _require_text(
        "azure resource id",
        value,
    )

    value = (
        "/"
        + value.strip(
            "/"
        )
    )

    value = re.sub(
        r"/+",
        "/",
        value,
    )

    return value.lower()


def normalize_gcp_resource_name(
    value: str,
) -> str:
    """Normalize Google Cloud hierarchical resource name."""

    value = _require_text(
        "gcp resource name",
        value,
    )

    value = value.strip()

    if value.startswith(
        "//"
    ):
        value = value[
            2:
        ]

    return re.sub(
        r"/+",
        "/",
        value,
    ).rstrip(
        "/"
    )


def normalize_openstack_id(
    value: str,
) -> str:
    """Normalize OpenStack UUID/native identifier."""

    value = _require_text(
        "openstack resource id",
        value,
    )

    return value.strip().lower()


# ---------------------------------------------------------------------------
# Generic native normalization
# ---------------------------------------------------------------------------

def normalize_native_id(
    *,
    provider: CloudProvider | str,
    native_id: str,
) -> str:
    """Apply conservative provider-specific native-ID normalization."""

    provider_value = (
        _provider_value(
            provider
        )
    )

    native_id = _require_text(
        "native_id",
        native_id,
    )

    if provider_value in {
        "azure",
        "microsoft_azure",
    }:
        if (
            "/subscriptions/"
            in native_id.lower()
            or native_id.lower().startswith(
                "subscriptions/"
            )
        ):
            return normalize_azure_resource_id(
                native_id
            )

    if provider_value in {
        "gcp",
        "google",
        "google_cloud",
    }:
        return normalize_gcp_resource_name(
            native_id
        )

    if provider_value in {
        "openstack",
    }:
        return normalize_openstack_id(
            native_id
        )

    return native_id.strip()


# ---------------------------------------------------------------------------
# Resource identity builder
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class NormalizedResourceIdentity:
    """Canonical and provider-native identity pair."""

    resource_id: str

    native_id: str

    provider: str

    account_id: str

    kind: str

    region: str | None

    opaque: bool = False

    attributes: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resource_id",
            _require_text(
                "resource_id",
                self.resource_id,
            ),
        )

        object.__setattr__(
            self,
            "native_id",
            _require_text(
                "native_id",
                self.native_id,
            ),
        )

        object.__setattr__(
            self,
            "provider",
            _require_text(
                "provider",
                self.provider,
            ),
        )

        object.__setattr__(
            self,
            "account_id",
            _require_text(
                "account_id",
                self.account_id,
            ),
        )

        object.__setattr__(
            self,
            "kind",
            _require_text(
                "kind",
                self.kind,
            ),
        )

        object.__setattr__(
            self,
            "region",
            _optional_text(
                self.region
            ),
        )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


def normalize_resource_identity(
    context: NormalizationContext,
    *,
    kind: ResourceKind | str,
    native_id: str | None = None,
    identity_material: str | None = None,
    region: str | None = None,
    global_resource: bool = False,
) -> tuple[
    NormalizedResourceIdentity,
    NormalizationContext,
]:
    """
    Normalize resource identity and return updated context.

    If native_id is missing, non-secret identity_material may be used to
    construct a stable opaque fallback identifier.
    """

    selected_region = (
        None
        if global_resource
        else (
            region
            if region is not None
            else context.region
        )
    )

    opaque = False

    if native_id is not None:
        normalized_native = (
            normalize_native_id(
                provider=(
                    context.provider
                ),
                native_id=native_id,
            )
        )

        resource_id = (
            build_resource_id(
                provider=(
                    context.provider
                ),
                account_id=(
                    context.account_id
                ),
                kind=kind,
                native_id=(
                    normalized_native
                ),
                region=(
                    selected_region
                ),
                include_region=(
                    not global_resource
                    and selected_region
                    is not None
                ),
            )
        )

    else:
        if identity_material is None:
            raise ValueError(
                "native_id or identity_material "
                "is required"
            )

        digest = stable_digest(
            identity_material
        )

        normalized_native = (
            "opaque:"
            + digest
        )

        resource_id = (
            build_resource_id(
                provider=(
                    context.provider
                ),
                account_id=(
                    context.account_id
                ),
                kind=kind,
                native_id=(
                    normalized_native
                ),
                region=(
                    selected_region
                ),
                include_region=(
                    not global_resource
                    and selected_region
                    is not None
                ),
            )
        )

        opaque = True

        context = context.warn(
            NormalizationWarningCode.MISSING_FIELD,
            (
                "Provider resource did not contain "
                "a usable native identifier; a "
                "stable opaque identifier was used."
            ),
            field="native_id",
            attributes={
                "resource_id": (
                    resource_id
                ),
            },
        )

    context = context.child(
        resource_id=resource_id,
        native_resource_id=(
            normalized_native
        ),
    )

    return (
        NormalizedResourceIdentity(
            resource_id=resource_id,
            native_id=(
                normalized_native
            ),
            provider=(
                _provider_value(
                    context.provider
                )
            ),
            account_id=(
                context.account_id
            ),
            kind=(
                _kind_value(
                    kind
                )
            ),
            region=(
                selected_region
            ),
            opaque=opaque,
        ),
        context,
    )


# ---------------------------------------------------------------------------
# Equality
# ---------------------------------------------------------------------------

def same_resource_identity(
    left: str,
    right: str,
) -> bool:
    """Compare canonical resource identifiers."""

    try:
        left_id = parse_resource_id(
            left
        )

        right_id = parse_resource_id(
            right
        )

    except ValueError:
        return False

    return (
        left_id.provider
        == right_id.provider
        and left_id.account_id
        == right_id.account_id
        and left_id.region
        == right_id.region
        and left_id.kind
        == right_id.kind
        and left_id.native_id
        == right_id.native_id
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWSArn",
    "CANONICAL_PREFIX",
    "CANONICAL_SCHEME",
    "CanonicalResourceIdentifier",
    "MAX_CANONICAL_ID_LENGTH",
    "NormalizedResourceIdentity",
    "ResourceIdentityScope",
    "build_global_resource_id",
    "build_opaque_resource_id",
    "build_resource_id",
    "build_resource_id_from_context",
    "build_zonal_resource_id",
    "decode_component",
    "encode_component",
    "is_canonical_resource_id",
    "normalize_azure_resource_id",
    "normalize_gcp_resource_name",
    "normalize_native_id",
    "normalize_openstack_id",
    "normalize_resource_identity",
    "parse_aws_arn",
    "parse_resource_id",
    "same_resource_identity",
    "stable_digest",
]
