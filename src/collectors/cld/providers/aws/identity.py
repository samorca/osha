"""
AWS IAM inventory collection for the OSHA cloud collector.

Coverage:

- IAM users
- IAM groups
- IAM roles
- IAM managed policies
- IAM instance profiles
- user/group membership
- managed-policy attachments
- instance-profile role membership
- access-key posture without secret values
- MFA posture
- login-profile posture
- signing-certificate metadata
- SSH public-key metadata
- account password-policy posture
- role trust-policy summaries

This module returns normalization inputs only. Canonical resource and
relationship construction occurs in normalization/.

Security boundary:

This collector must never retain:

- AWS secret access keys
- session tokens
- console passwords
- MFA seed material
- raw policy documents
- raw role trust-policy documents
- SSH public-key bodies
- signing-certificate bodies
- access-token values
- credential-report contents beyond explicitly selected posture fields

Access-key IDs are authentication identifiers rather than secret values, but
this collector avoids retaining them by default. It records counts, status,
creation time, and last-used metadata instead.
"""

from __future__ import annotations

import asyncio
import base64
import csv
import io
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import datetime, timezone
from types import MappingProxyType
from typing import Any
from urllib.parse import unquote

from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.relationships import (
    RelationshipEndpoint,
    RelationshipNormalizationInput,
    RelationshipSemantic,
)
from ...normalization.resources import (
    ResourceNormalizationInput,
)
from ..base import (
    ProviderCollectionPhase,
    ProviderCollectionRequest,
)
from ..errors import (
    CloudProviderError,
    ProviderErrorCategory,
)
from .provider import (
    AWSCollectorRegistration,
    AWSProviderAdapter,
)


# ---------------------------------------------------------------------------
# Resource kinds
# ---------------------------------------------------------------------------

AWS_IAM_USER_KIND = "identity.user"

AWS_IAM_GROUP_KIND = "identity.group"

AWS_IAM_ROLE_KIND = "identity.role"

AWS_IAM_POLICY_KIND = "identity.policy"

AWS_IAM_INSTANCE_PROFILE_KIND = (
    "identity.instance_profile"
)

AWS_IAM_ACCOUNT_POLICY_KIND = (
    "identity.account_policy"
)


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AWS_GLOBAL_REGION = "aws-global"

AWS_CREDENTIAL_REPORT_COMPLETE = (
    "COMPLETE"
)

AWS_CREDENTIAL_REPORT_IN_PROGRESS = (
    "INPROGRESS"
)

AWS_CREDENTIAL_REPORT_STARTED = (
    "STARTED"
)

AWS_CREDENTIAL_REPORT_NOT_PRESENT = (
    "NOT_PRESENT"
)


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def _optional_text(
    value: Any,
) -> str | None:
    """Normalize optional AWS text."""

    if value is None:
        return None

    text = str(
        value
    ).strip()

    return text if text else None


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable shallow mapping."""

    return MappingProxyType(
        dict(
            values
            or {}
        )
    )


def _records(
    value: Any,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Return mapping records from an AWS sequence."""

    if not isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return ()

    return tuple(
        item
        for item
        in value
        if isinstance(
            item,
            Mapping,
        )
    )


def _safe_tags(
    value: Any,
) -> tuple[
    dict[str, str],
    ...
]:
    """Normalize IAM tag records."""

    result: list[
        dict[str, str]
    ] = []

    for item in _records(
        value
    ):
        key = _optional_text(
            item.get(
                "Key"
            )
        )

        if key is None:
            continue

        result.append(
            {
                "Key": key,
                "Value": (
                    _optional_text(
                        item.get(
                            "Value"
                        )
                    )
                    or ""
                ),
            }
        )

    return tuple(
        result
    )


def _relationship(
    source: str,
    target: str,
    semantic: RelationshipSemantic,
    evidence: str,
    *,
    relationship_name: str,
    attributes: Mapping[
        str,
        Any
    ] | None = None,
) -> RelationshipNormalizationInput:
    """Construct one IAM relationship input."""

    return RelationshipNormalizationInput(
        source=RelationshipEndpoint(
            identifier=source,
        ),
        target=RelationshipEndpoint(
            identifier=target,
        ),
        relationship=semantic,
        evidence=(
            evidence,
        ),
        attributes={
            "aws.relationship": (
                relationship_name
            ),
            **dict(
                attributes
                or {}
            ),
        },
    )


def _global_region(
    request: ProviderCollectionRequest,
) -> str:
    """Return global IAM scope marker."""

    if request.scope.region == AWS_GLOBAL_REGION:
        return AWS_GLOBAL_REGION

    return request.scope.region or AWS_GLOBAL_REGION


def _account_root_id(
    request: ProviderCollectionRequest,
) -> str:
    """Return AWS account-root ARN."""

    partition = (
        request.scope.partition
        or "aws"
    )

    return (
        f"arn:{partition}:iam::"
        f"{request.scope.account_id}:root"
    )


def _parse_aws_datetime(
    value: str | None,
) -> datetime | None:
    """Parse credential-report timestamp."""

    if value is None:
        return None

    normalized = value.strip()

    if normalized in {
        "",
        "N/A",
        "no_information",
        "not_supported",
    }:
        return None

    if normalized.endswith(
        "Z"
    ):
        normalized = (
            normalized[:-1]
            + "+00:00"
        )

    try:
        result = datetime.fromisoformat(
            normalized
        )

    except ValueError:
        return None

    if (
        result.tzinfo is None
        or result.utcoffset() is None
    ):
        result = result.replace(
            tzinfo=timezone.utc
        )

    return result.astimezone(
        timezone.utc
    )


def _report_bool(
    value: str | None,
) -> bool | None:
    """Parse credential-report boolean."""

    if value is None:
        return None

    normalized = (
        value.strip()
        .lower()
    )

    if normalized == "true":
        return True

    if normalized == "false":
        return False

    return None


# ---------------------------------------------------------------------------
# Pagination
# ---------------------------------------------------------------------------

async def _paginate(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    operation: str,
    result_key: str,
    parameters: Mapping[str, Any] | None = None,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Page through an IAM Marker API."""

    records: list[
        Mapping[str, Any]
    ] = []

    marker: str | None = None

    while True:
        kwargs = dict(
            parameters
            or {}
        )

        if marker is not None:
            kwargs[
                "Marker"
            ] = marker

        response = await adapter.invoke(
            "iam",
            operation,
            region=None,
            phase=(
                ProviderCollectionPhase.IDENTITY
            ),
            account_id=(
                request.scope.account_id
            ),
            **kwargs,
        )

        records.extend(
            _records(
                response.get(
                    result_key
                )
            )
        )

        truncated = bool(
            response.get(
                "IsTruncated"
            )
        )

        marker = _optional_text(
            response.get(
                "Marker"
            )
        )

        if (
            not truncated
            or marker is None
        ):
            break

    return tuple(
        records
    )


async def _optional_call(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    operation: str,
    **kwargs: Any,
) -> Mapping[str, Any]:
    """Run optional IAM API without losing base inventory."""

    try:
        response = await adapter.invoke(
            "iam",
            operation,
            region=None,
            phase=(
                ProviderCollectionPhase.IDENTITY
            ),
            account_id=(
                request.scope.account_id
            ),
            **kwargs,
        )

        return (
            response
            if isinstance(
                response,
                Mapping,
            )
            else {}
        )

    except CloudProviderError as exc:
        if exc.info.category in {
            ProviderErrorCategory.AUTHORISATION,
            ProviderErrorCategory.NOT_FOUND,
            ProviderErrorCategory.UNSUPPORTED,
        }:
            return {}

        raise


# ---------------------------------------------------------------------------
# Trust policy summary
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class IAMTrustSummary:
    """Safe summary of a role trust policy."""

    services: tuple[
        str,
        ...
    ] = ()

    aws_principals: tuple[
        str,
        ...
    ] = ()

    federated_principals: tuple[
        str,
        ...
    ] = ()

    allows_web_identity: bool = False

    allows_saml: bool = False

    allows_role_assumption: bool = False

    external_id_condition_present: bool = False

    source_identity_condition_present: bool = False

    mfa_condition_present: bool = False

    statement_count: int = 0


def _decode_policy_document(
    value: Any,
) -> Mapping[str, Any]:
    """Decode URL-encoded SDK policy mapping if necessary."""

    if isinstance(
        value,
        Mapping,
    ):
        return value

    text = _optional_text(
        value
    )

    if text is None:
        return MappingProxyType({})

    # IAM APIs can return URL-encoded JSON in some SDK representations.
    # This module does not preserve the resulting raw document.
    try:
        import json

        decoded = unquote(
            text
        )

        result = json.loads(
            decoded
        )

        if isinstance(
            result,
            Mapping,
        ):
            return result

    except (
        TypeError,
        ValueError,
    ):
        pass

    return MappingProxyType({})


def _string_tuple(
    value: Any,
) -> tuple[str, ...]:
    """Normalize scalar/list policy values."""

    if isinstance(
        value,
        str,
    ):
        return (
            value,
        )

    if isinstance(
        value,
        (
            list,
            tuple,
        ),
    ):
        return tuple(
            text
            for item in value
            if (
                text := _optional_text(
                    item
                )
            )
        )

    return ()


def _trust_summary(
    document: Any,
) -> IAMTrustSummary:
    """Return a safe summary without retaining the trust document."""

    policy = _decode_policy_document(
        document
    )

    statements = policy.get(
        "Statement",
        (),
    )

    if isinstance(
        statements,
        Mapping,
    ):
        statements = (
            statements,
        )

    if not isinstance(
        statements,
        (
            list,
            tuple,
        ),
    ):
        statements = ()

    services: set[str] = set()

    aws_principals: set[str] = set()

    federated: set[str] = set()

    allows_web_identity = False

    allows_saml = False

    allows_role_assumption = False

    external_id = False

    source_identity = False

    mfa = False

    count = 0

    for statement in statements:
        if not isinstance(
            statement,
            Mapping,
        ):
            continue

        count += 1

        actions = set(
            _string_tuple(
                statement.get(
                    "Action"
                )
            )
        )

        allows_role_assumption = (
            allows_role_assumption
            or "sts:AssumeRole"
            in actions
        )

        allows_web_identity = (
            allows_web_identity
            or "sts:AssumeRoleWithWebIdentity"
            in actions
        )

        allows_saml = (
            allows_saml
            or "sts:AssumeRoleWithSAML"
            in actions
        )

        principal = statement.get(
            "Principal"
        )

        if principal == "*":
            aws_principals.add(
                "*"
            )

        elif isinstance(
            principal,
            Mapping,
        ):
            services.update(
                _string_tuple(
                    principal.get(
                        "Service"
                    )
                )
            )

            aws_principals.update(
                _string_tuple(
                    principal.get(
                        "AWS"
                    )
                )
            )

            federated.update(
                _string_tuple(
                    principal.get(
                        "Federated"
                    )
                )
            )

        condition = statement.get(
            "Condition"
        )

        if isinstance(
            condition,
            Mapping,
        ):
            serialized_keys = {
                str(
                    key
                ).lower()
                for operator in condition.values()
                if isinstance(
                    operator,
                    Mapping,
                )
                for key in operator
            }

            external_id = (
                external_id
                or "sts:externalid"
                in serialized_keys
            )

            source_identity = (
                source_identity
                or "sts:sourceidentity"
                in serialized_keys
            )

            mfa = (
                mfa
                or "aws:multifactorauthpresent"
                in serialized_keys
            )

    return IAMTrustSummary(
        services=tuple(
            sorted(
                services
            )
        ),
        aws_principals=tuple(
            sorted(
                aws_principals
            )
        ),
        federated_principals=tuple(
            sorted(
                federated
            )
        ),
        allows_web_identity=(
            allows_web_identity
        ),
        allows_saml=allows_saml,
        allows_role_assumption=(
            allows_role_assumption
        ),
        external_id_condition_present=(
            external_id
        ),
        source_identity_condition_present=(
            source_identity
        ),
        mfa_condition_present=mfa,
        statement_count=count,
    )


# ---------------------------------------------------------------------------
# Inventory
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSIdentityInventory:
    """AWS IAM normalization inputs."""

    resources: tuple[
        ResourceNormalizationInput,
        ...
    ] = ()

    relationships: tuple[
        RelationshipNormalizationInput,
        ...
    ] = ()

    metadata: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "resources",
            tuple(
                self.resources
            ),
        )

        object.__setattr__(
            self,
            "relationships",
            tuple(
                self.relationships
            ),
        )

        object.__setattr__(
            self,
            "metadata",
            _freeze_mapping(
                self.metadata
            ),
        )


# ---------------------------------------------------------------------------
# Credential report
# ---------------------------------------------------------------------------

async def _credential_report(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Mapping[
    str,
    Mapping[str, str],
]:
    """Generate and retrieve a safe IAM credential report."""

    generation = await _optional_call(
        adapter,
        request,
        "generate_credential_report",
    )

    state = _optional_text(
        generation.get(
            "State"
        )
    )

    if state in {
        AWS_CREDENTIAL_REPORT_STARTED,
        AWS_CREDENTIAL_REPORT_IN_PROGRESS,
    }:
        for attempt in range(
            5
        ):
            await asyncio.sleep(
                min(
                    0.25
                    * (
                        2 ** attempt
                    ),
                    2.0,
                )
            )

            generation = await _optional_call(
                adapter,
                request,
                "generate_credential_report",
            )

            state = _optional_text(
                generation.get(
                    "State"
                )
            )

            if (
                state
                == AWS_CREDENTIAL_REPORT_COMPLETE
            ):
                break

    response = await _optional_call(
        adapter,
        request,
        "get_credential_report",
    )

    content = response.get(
        "Content"
    )

    if isinstance(
        content,
        bytes,
    ):
        decoded = content.decode(
            "utf-8",
            errors="replace",
        )

    elif isinstance(
        content,
        str,
    ):
        # Some wrappers may expose base64 text rather than bytes.
        try:
            decoded = base64.b64decode(
                content
            ).decode(
                "utf-8",
                errors="replace",
            )

        except (
            ValueError,
            TypeError,
        ):
            decoded = content

    else:
        return MappingProxyType({})

    reader = csv.DictReader(
        io.StringIO(
            decoded
        )
    )

    result: dict[
        str,
        Mapping[str, str],
    ] = {}

    for row in reader:
        user = _optional_text(
            row.get(
                "user"
            )
        )

        if user is None:
            continue

        result[
            user
        ] = MappingProxyType(
            dict(
                row
            )
        )

    return MappingProxyType(
        result
    )


def _credential_posture(
    report: Mapping[str, str] | None,
) -> Mapping[str, Any]:
    """Select safe posture fields from one credential-report row."""

    if not report:
        return MappingProxyType({})

    return MappingProxyType(
        {
            "password_enabled": _report_bool(
                report.get(
                    "password_enabled"
                )
            ),
            "password_last_used": _parse_aws_datetime(
                report.get(
                    "password_last_used"
                )
            ),
            "password_last_changed": _parse_aws_datetime(
                report.get(
                    "password_last_changed"
                )
            ),
            "password_next_rotation": _parse_aws_datetime(
                report.get(
                    "password_next_rotation"
                )
            ),
            "mfa_active": _report_bool(
                report.get(
                    "mfa_active"
                )
            ),
            "access_key_1_active": _report_bool(
                report.get(
                    "access_key_1_active"
                )
            ),
            "access_key_1_last_rotated": _parse_aws_datetime(
                report.get(
                    "access_key_1_last_rotated"
                )
            ),
            "access_key_1_last_used_date": _parse_aws_datetime(
                report.get(
                    "access_key_1_last_used_date"
                )
            ),
            "access_key_1_last_used_region": _optional_text(
                report.get(
                    "access_key_1_last_used_region"
                )
            ),
            "access_key_1_last_used_service": _optional_text(
                report.get(
                    "access_key_1_last_used_service"
                )
            ),
            "access_key_2_active": _report_bool(
                report.get(
                    "access_key_2_active"
                )
            ),
            "access_key_2_last_rotated": _parse_aws_datetime(
                report.get(
                    "access_key_2_last_rotated"
                )
            ),
            "access_key_2_last_used_date": _parse_aws_datetime(
                report.get(
                    "access_key_2_last_used_date"
                )
            ),
            "access_key_2_last_used_region": _optional_text(
                report.get(
                    "access_key_2_last_used_region"
                )
            ),
            "access_key_2_last_used_service": _optional_text(
                report.get(
                    "access_key_2_last_used_service"
                )
            ),
            "cert_1_active": _report_bool(
                report.get(
                    "cert_1_active"
                )
            ),
            "cert_2_active": _report_bool(
                report.get(
                    "cert_2_active"
                )
            ),
        }
    )


# ---------------------------------------------------------------------------
# Users
# ---------------------------------------------------------------------------

async def collect_iam_users(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    credential_report: Mapping[
        str,
        Mapping[str, str],
    ] | None = None,
) -> AWSIdentityInventory:
    """Collect IAM users and credential-posture metadata."""

    users = await _paginate(
        adapter,
        request,
        operation="list_users",
        result_key="Users",
    )

    semaphore = asyncio.Semaphore(
        adapter.config.max_concurrency
    )

    async def collect_user(
        item: Mapping[str, Any],
    ) -> tuple[
        ResourceNormalizationInput | None,
        tuple[
            RelationshipNormalizationInput,
            ...
        ],
    ]:
        user_name = _optional_text(
            item.get(
                "UserName"
            )
        )

        user_arn = _optional_text(
            item.get(
                "Arn"
            )
        )

        if user_name is None:
            return (
                None,
                (),
            )

        native_id = (
            user_arn
            or user_name
        )

        async with semaphore:
            (
                tags_response,
                mfa_response,
                key_response,
                profile_response,
                groups_response,
                policies_response,
                inline_response,
            ) = await asyncio.gather(
                _optional_call(
                    adapter,
                    request,
                    "list_user_tags",
                    UserName=user_name,
                ),
                _optional_call(
                    adapter,
                    request,
                    "list_mfa_devices",
                    UserName=user_name,
                ),
                _optional_call(
                    adapter,
                    request,
                    "list_access_keys",
                    UserName=user_name,
                ),
                _optional_call(
                    adapter,
                    request,
                    "get_login_profile",
                    UserName=user_name,
                ),
                _optional_call(
                    adapter,
                    request,
                    "list_groups_for_user",
                    UserName=user_name,
                ),
                _optional_call(
                    adapter,
                    request,
                    "list_attached_user_policies",
                    UserName=user_name,
                ),
                _optional_call(
                    adapter,
                    request,
                    "list_user_policies",
                    UserName=user_name,
                ),
            )

        mfa_devices = _records(
            mfa_response.get(
                "MFADevices"
            )
        )

        access_keys = _records(
            key_response.get(
                "AccessKeyMetadata"
            )
        )

        posture = _credential_posture(
            (
                credential_report
                or {}
            ).get(
                user_name
            )
        )

        resource = ResourceNormalizationInput(
            kind=AWS_IAM_USER_KIND,
            native_id=native_id,
            name=user_name,
            region=AWS_GLOBAL_REGION,
            global_resource=True,
            state="active",
            created_at=(
                item.get(
                    "CreateDate"
                )
            ),
            tags=_safe_tags(
                tags_response.get(
                    "Tags"
                )
            ),
            attributes={
                "aws.user_id": (
                    item.get(
                        "UserId"
                    )
                ),
                "aws.path": (
                    item.get(
                        "Path"
                    )
                ),
                "aws.permissions_boundary_arn": (
                    item.get(
                        "PermissionsBoundary",
                        {},
                    ).get(
                        "PermissionsBoundaryArn"
                    )
                    if isinstance(
                        item.get(
                            "PermissionsBoundary"
                        ),
                        Mapping,
                    )
                    else None
                ),
                "aws.login_profile_present": bool(
                    profile_response.get(
                        "LoginProfile"
                    )
                ),
                "aws.mfa_device_count": len(
                    mfa_devices
                ),
                "aws.mfa_active": (
                    posture.get(
                        "mfa_active"
                    )
                    if posture
                    else bool(
                        mfa_devices
                    )
                ),
                "aws.access_key_count": len(
                    access_keys
                ),
                "aws.active_access_key_count": sum(
                    1
                    for key in access_keys
                    if key.get(
                        "Status"
                    )
                    == "Active"
                ),
                "aws.access_key_created_dates": tuple(
                    key.get(
                        "CreateDate"
                    )
                    for key in access_keys
                    if key.get(
                        "CreateDate"
                    )
                    is not None
                ),
                "aws.inline_policy_names": tuple(
                    inline_response.get(
                        "PolicyNames",
                        (),
                    )
                ),
                "aws.password_enabled": (
                    posture.get(
                        "password_enabled"
                    )
                    if posture
                    else None
                ),
                "aws.password_last_used": (
                    posture.get(
                        "password_last_used"
                    )
                    if posture
                    else item.get(
                        "PasswordLastUsed"
                    )
                ),
                "aws.password_last_changed": (
                    posture.get(
                        "password_last_changed"
                    )
                    if posture
                    else None
                ),
                "aws.password_next_rotation": (
                    posture.get(
                        "password_next_rotation"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_1_active": (
                    posture.get(
                        "access_key_1_active"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_1_last_rotated": (
                    posture.get(
                        "access_key_1_last_rotated"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_1_last_used_date": (
                    posture.get(
                        "access_key_1_last_used_date"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_1_last_used_service": (
                    posture.get(
                        "access_key_1_last_used_service"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_2_active": (
                    posture.get(
                        "access_key_2_active"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_2_last_rotated": (
                    posture.get(
                        "access_key_2_last_rotated"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_2_last_used_date": (
                    posture.get(
                        "access_key_2_last_used_date"
                    )
                    if posture
                    else None
                ),
                "aws.access_key_2_last_used_service": (
                    posture.get(
                        "access_key_2_last_used_service"
                    )
                    if posture
                    else None
                ),
            },
            source_resource_type=(
                "AWS::IAM::User"
            ),
        )

        relationships: list[
            RelationshipNormalizationInput
        ] = []

        boundary = (
            item.get(
                "PermissionsBoundary"
            )
        )

        if isinstance(
            boundary,
            Mapping,
        ):
            boundary_arn = _optional_text(
                boundary.get(
                    "PermissionsBoundaryArn"
                )
            )

            if boundary_arn is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        boundary_arn,
                        RelationshipSemantic.GOVERNED_BY,
                        "IAM user permissions boundary",
                        relationship_name=(
                            "iam_user_permissions_boundary"
                        ),
                    )
                )

        for group in _records(
            groups_response.get(
                "Groups"
            )
        ):
            group_id = (
                _optional_text(
                    group.get(
                        "Arn"
                    )
                )
                or _optional_text(
                    group.get(
                        "GroupName"
                    )
                )
            )

            if group_id is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        group_id,
                        RelationshipSemantic.MEMBER_OF,
                        "IAM user group membership",
                        relationship_name=(
                            "iam_user_group"
                        ),
                    )
                )

        for policy in _records(
            policies_response.get(
                "AttachedPolicies"
            )
        ):
            policy_arn = _optional_text(
                policy.get(
                    "PolicyArn"
                )
            )

            if policy_arn is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        policy_arn,
                        RelationshipSemantic.GOVERNED_BY,
                        "IAM user managed policy",
                        relationship_name=(
                            "iam_user_policy"
                        ),
                    )
                )

        return (
            resource,
            tuple(
                relationships
            ),
        )

    collected = await asyncio.gather(
        *(
            collect_user(
                item
            )
            for item in users
        )
    )

    return AWSIdentityInventory(
        resources=tuple(
            resource
            for resource, _
            in collected
            if resource is not None
        ),
        relationships=tuple(
            relationship
            for _, group
            in collected
            for relationship
            in group
        ),
        metadata={
            "iam_user_count": len(
                users
            ),
        },
    )


# ---------------------------------------------------------------------------
# Groups
# ---------------------------------------------------------------------------

async def collect_iam_groups(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSIdentityInventory:
    """Collect IAM groups and policy attachments."""

    groups = await _paginate(
        adapter,
        request,
        operation="list_groups",
        result_key="Groups",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in groups:
        group_name = _optional_text(
            item.get(
                "GroupName"
            )
        )

        group_arn = _optional_text(
            item.get(
                "Arn"
            )
        )

        if group_name is None:
            continue

        native_id = (
            group_arn
            or group_name
        )

        attached = await _optional_call(
            adapter,
            request,
            "list_attached_group_policies",
            GroupName=group_name,
        )

        inline = await _optional_call(
            adapter,
            request,
            "list_group_policies",
            GroupName=group_name,
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_IAM_GROUP_KIND,
                native_id=native_id,
                name=group_name,
                region=AWS_GLOBAL_REGION,
                global_resource=True,
                state="active",
                created_at=(
                    item.get(
                        "CreateDate"
                    )
                ),
                attributes={
                    "aws.group_id": (
                        item.get(
                            "GroupId"
                        )
                    ),
                    "aws.path": (
                        item.get(
                            "Path"
                        )
                    ),
                    "aws.inline_policy_names": tuple(
                        inline.get(
                            "PolicyNames",
                            (),
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::IAM::Group"
                ),
            )
        )

        for policy in _records(
            attached.get(
                "AttachedPolicies"
            )
        ):
            policy_arn = _optional_text(
                policy.get(
                    "PolicyArn"
                )
            )

            if policy_arn is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        policy_arn,
                        RelationshipSemantic.GOVERNED_BY,
                        "IAM group managed policy",
                        relationship_name=(
                            "iam_group_policy"
                        ),
                    )
                )

    return AWSIdentityInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "iam_group_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# Roles
# ---------------------------------------------------------------------------

async def collect_iam_roles(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSIdentityInventory:
    """Collect IAM roles and safe trust summaries."""

    roles = await _paginate(
        adapter,
        request,
        operation="list_roles",
        result_key="Roles",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in roles:
        role_name = _optional_text(
            item.get(
                "RoleName"
            )
        )

        role_arn = _optional_text(
            item.get(
                "Arn"
            )
        )

        if role_name is None:
            continue

        native_id = (
            role_arn
            or role_name
        )

        (
            tags_response,
            attached_response,
            inline_response,
        ) = await asyncio.gather(
            _optional_call(
                adapter,
                request,
                "list_role_tags",
                RoleName=role_name,
            ),
            _optional_call(
                adapter,
                request,
                "list_attached_role_policies",
                RoleName=role_name,
            ),
            _optional_call(
                adapter,
                request,
                "list_role_policies",
                RoleName=role_name,
            ),
        )

        trust = _trust_summary(
            item.get(
                "AssumeRolePolicyDocument"
            )
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_IAM_ROLE_KIND,
                native_id=native_id,
                name=role_name,
                region=AWS_GLOBAL_REGION,
                global_resource=True,
                state="active",
                created_at=(
                    item.get(
                        "CreateDate"
                    )
                ),
                tags=_safe_tags(
                    tags_response.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.role_id": (
                        item.get(
                            "RoleId"
                        )
                    ),
                    "aws.path": (
                        item.get(
                            "Path"
                        )
                    ),
                    "aws.description": (
                        item.get(
                            "Description"
                        )
                    ),
                    "aws.max_session_duration": (
                        item.get(
                            "MaxSessionDuration"
                        )
                    ),
                    "aws.permissions_boundary_arn": (
                        item.get(
                            "PermissionsBoundary",
                            {},
                        ).get(
                            "PermissionsBoundaryArn"
                        )
                        if isinstance(
                            item.get(
                                "PermissionsBoundary"
                            ),
                            Mapping,
                        )
                        else None
                    ),
                    "aws.inline_policy_names": tuple(
                        inline_response.get(
                            "PolicyNames",
                            (),
                        )
                    ),
                    "aws.trust_services": (
                        trust.services
                    ),
                    "aws.trust_aws_principals": (
                        trust.aws_principals
                    ),
                    "aws.trust_federated_principals": (
                        trust.federated_principals
                    ),
                    "aws.trust_allows_role_assumption": (
                        trust.allows_role_assumption
                    ),
                    "aws.trust_allows_web_identity": (
                        trust.allows_web_identity
                    ),
                    "aws.trust_allows_saml": (
                        trust.allows_saml
                    ),
                    "aws.trust_external_id_condition": (
                        trust.external_id_condition_present
                    ),
                    "aws.trust_source_identity_condition": (
                        trust.source_identity_condition_present
                    ),
                    "aws.trust_mfa_condition": (
                        trust.mfa_condition_present
                    ),
                    "aws.trust_statement_count": (
                        trust.statement_count
                    ),
                    "aws.last_used_date": (
                        item.get(
                            "RoleLastUsed",
                            {},
                        ).get(
                            "LastUsedDate"
                        )
                        if isinstance(
                            item.get(
                                "RoleLastUsed"
                            ),
                            Mapping,
                        )
                        else None
                    ),
                    "aws.last_used_region": (
                        item.get(
                            "RoleLastUsed",
                            {},
                        ).get(
                            "Region"
                        )
                        if isinstance(
                            item.get(
                                "RoleLastUsed"
                            ),
                            Mapping,
                        )
                        else None
                    ),
                },
                source_resource_type=(
                    "AWS::IAM::Role"
                ),
            )
        )

        boundary = item.get(
            "PermissionsBoundary"
        )

        if isinstance(
            boundary,
            Mapping,
        ):
            boundary_arn = _optional_text(
                boundary.get(
                    "PermissionsBoundaryArn"
                )
            )

            if boundary_arn is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        boundary_arn,
                        RelationshipSemantic.GOVERNED_BY,
                        "IAM role permissions boundary",
                        relationship_name=(
                            "iam_role_permissions_boundary"
                        ),
                    )
                )

        for policy in _records(
            attached_response.get(
                "AttachedPolicies"
            )
        ):
            policy_arn = _optional_text(
                policy.get(
                    "PolicyArn"
                )
            )

            if policy_arn is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        policy_arn,
                        RelationshipSemantic.GOVERNED_BY,
                        "IAM role managed policy",
                        relationship_name=(
                            "iam_role_policy"
                        ),
                    )
                )

        for principal in (
            *trust.aws_principals,
            *trust.federated_principals,
        ):
            relationships.append(
                _relationship(
                    principal,
                    native_id,
                    RelationshipSemantic.TRUSTS,
                    "IAM role trust principal",
                    relationship_name=(
                        "iam_role_trust"
                    ),
                )
            )

    return AWSIdentityInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "iam_role_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# Managed policies
# ---------------------------------------------------------------------------

async def collect_iam_policies(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSIdentityInventory:
    """Collect customer-managed IAM policy metadata."""

    policies = await _paginate(
        adapter,
        request,
        operation="list_policies",
        result_key="Policies",
        parameters={
            "Scope": "Local",
            "OnlyAttached": False,
        },
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    for item in policies:
        policy_name = _optional_text(
            item.get(
                "PolicyName"
            )
        )

        policy_arn = _optional_text(
            item.get(
                "Arn"
            )
        )

        if (
            policy_name is None
            or policy_arn is None
        ):
            continue

        tags_response = await _optional_call(
            adapter,
            request,
            "list_policy_tags",
            PolicyArn=policy_arn,
        )

        resources.append(
            ResourceNormalizationInput(
                kind=AWS_IAM_POLICY_KIND,
                native_id=policy_arn,
                name=policy_name,
                region=AWS_GLOBAL_REGION,
                global_resource=True,
                state="active",
                created_at=(
                    item.get(
                        "CreateDate"
                    )
                ),
                updated_at=(
                    item.get(
                        "UpdateDate"
                    )
                ),
                tags=_safe_tags(
                    tags_response.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.policy_id": (
                        item.get(
                            "PolicyId"
                        )
                    ),
                    "aws.path": (
                        item.get(
                            "Path"
                        )
                    ),
                    "aws.default_version_id": (
                        item.get(
                            "DefaultVersionId"
                        )
                    ),
                    "aws.attachment_count": (
                        item.get(
                            "AttachmentCount"
                        )
                    ),
                    "aws.permissions_boundary_usage_count": (
                        item.get(
                            "PermissionsBoundaryUsageCount"
                        )
                    ),
                    "aws.attachable": (
                        item.get(
                            "IsAttachable"
                        )
                    ),
                    "aws.description": (
                        item.get(
                            "Description"
                        )
                    ),
                },
                # Raw policy documents are intentionally not collected.
                source_resource_type=(
                    "AWS::IAM::ManagedPolicy"
                ),
            )
        )

    return AWSIdentityInventory(
        resources=tuple(
            resources
        ),
        metadata={
            "iam_managed_policy_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# Instance profiles
# ---------------------------------------------------------------------------

async def collect_instance_profiles(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSIdentityInventory:
    """Collect IAM instance profiles and role membership."""

    profiles = await _paginate(
        adapter,
        request,
        operation="list_instance_profiles",
        result_key="InstanceProfiles",
    )

    resources: list[
        ResourceNormalizationInput
    ] = []

    relationships: list[
        RelationshipNormalizationInput
    ] = []

    for item in profiles:
        name = _optional_text(
            item.get(
                "InstanceProfileName"
            )
        )

        arn = _optional_text(
            item.get(
                "Arn"
            )
        )

        if name is None:
            continue

        native_id = arn or name

        tags_response = await _optional_call(
            adapter,
            request,
            "list_instance_profile_tags",
            InstanceProfileName=name,
        )

        resources.append(
            ResourceNormalizationInput(
                kind=(
                    AWS_IAM_INSTANCE_PROFILE_KIND
                ),
                native_id=native_id,
                name=name,
                region=AWS_GLOBAL_REGION,
                global_resource=True,
                state="active",
                created_at=(
                    item.get(
                        "CreateDate"
                    )
                ),
                tags=_safe_tags(
                    tags_response.get(
                        "Tags"
                    )
                ),
                attributes={
                    "aws.instance_profile_id": (
                        item.get(
                            "InstanceProfileId"
                        )
                    ),
                    "aws.path": (
                        item.get(
                            "Path"
                        )
                    ),
                    "aws.role_count": len(
                        _records(
                            item.get(
                                "Roles"
                            )
                        )
                    ),
                },
                source_resource_type=(
                    "AWS::IAM::InstanceProfile"
                ),
            )
        )

        for role in _records(
            item.get(
                "Roles"
            )
        ):
            role_id = (
                _optional_text(
                    role.get(
                        "Arn"
                    )
                )
                or _optional_text(
                    role.get(
                        "RoleName"
                    )
                )
            )

            if role_id is not None:
                relationships.append(
                    _relationship(
                        native_id,
                        role_id,
                        RelationshipSemantic.CONTAINS,
                        "IAM instance-profile role",
                        relationship_name=(
                            "iam_instance_profile_role"
                        ),
                    )
                )

    return AWSIdentityInventory(
        resources=tuple(
            resources
        ),
        relationships=tuple(
            relationships
        ),
        metadata={
            "iam_instance_profile_count": len(
                resources
            ),
        },
    )


# ---------------------------------------------------------------------------
# Account password policy
# ---------------------------------------------------------------------------

async def collect_account_password_policy(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSIdentityInventory:
    """Collect account-level IAM password-policy posture."""

    response = await _optional_call(
        adapter,
        request,
        "get_account_password_policy",
    )

    policy = response.get(
        "PasswordPolicy"
    )

    if not isinstance(
        policy,
        Mapping,
    ):
        policy = {}

    account_id = _account_root_id(
        request
    )

    policy_id = (
        account_id
        + "/password-policy"
    )

    resource = ResourceNormalizationInput(
        kind=AWS_IAM_ACCOUNT_POLICY_KIND,
        native_id=policy_id,
        name="IAM account password policy",
        region=AWS_GLOBAL_REGION,
        global_resource=True,
        state=(
            "configured"
            if policy
            else "not_configured"
        ),
        attributes={
            "aws.minimum_password_length": (
                policy.get(
                    "MinimumPasswordLength"
                )
            ),
            "aws.require_symbols": (
                policy.get(
                    "RequireSymbols"
                )
            ),
            "aws.require_numbers": (
                policy.get(
                    "RequireNumbers"
                )
            ),
            "aws.require_uppercase": (
                policy.get(
                    "RequireUppercaseCharacters"
                )
            ),
            "aws.require_lowercase": (
                policy.get(
                    "RequireLowercaseCharacters"
                )
            ),
            "aws.allow_users_to_change_password": (
                policy.get(
                    "AllowUsersToChangePassword"
                )
            ),
            "aws.expire_passwords": (
                policy.get(
                    "ExpirePasswords"
                )
            ),
            "aws.max_password_age": (
                policy.get(
                    "MaxPasswordAge"
                )
            ),
            "aws.password_reuse_prevention": (
                policy.get(
                    "PasswordReusePrevention"
                )
            ),
            "aws.hard_expiry": (
                policy.get(
                    "HardExpiry"
                )
            ),
        },
        source_resource_type=(
            "AWS::IAM::AccountPasswordPolicy"
        ),
    )

    relationship = _relationship(
        policy_id,
        account_id,
        RelationshipSemantic.GOVERNS
        if hasattr(
            RelationshipSemantic,
            "GOVERNS",
        )
        else RelationshipSemantic.GOVERNED_BY,
        "IAM account password policy",
        relationship_name=(
            "iam_account_password_policy"
        ),
    )

    return AWSIdentityInventory(
        resources=(
            resource,
        ),
        relationships=(
            relationship,
        ),
        metadata={
            "iam_password_policy_configured": bool(
                policy
            ),
        },
    )


# ---------------------------------------------------------------------------
# Combined collection
# ---------------------------------------------------------------------------

async def collect_aws_identity_inventory(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> AWSIdentityInventory:
    """Collect complete AWS IAM inventory."""

    cached = adapter.collection_cache_get(
        account_id=(
            request.scope.account_id
        ),
        region=AWS_GLOBAL_REGION,
        key="aws.identity.inventory",
    )

    if isinstance(
        cached,
        AWSIdentityInventory,
    ):
        return cached

    credential_report = await _credential_report(
        adapter,
        request,
    )

    parts = await asyncio.gather(
        collect_iam_users(
            adapter,
            request,
            credential_report=(
                credential_report
            ),
        ),
        collect_iam_groups(
            adapter,
            request,
        ),
        collect_iam_roles(
            adapter,
            request,
        ),
        collect_iam_policies(
            adapter,
            request,
        ),
        collect_instance_profiles(
            adapter,
            request,
        ),
        collect_account_password_policy(
            adapter,
            request,
        ),
    )

    inventory = AWSIdentityInventory(
        resources=tuple(
            resource
            for part in parts
            for resource
            in part.resources
        ),
        relationships=tuple(
            relationship
            for part in parts
            for relationship
            in part.relationships
        ),
        metadata={
            key: value
            for part in parts
            for key, value
            in part.metadata.items()
        },
    )

    adapter.collection_cache_set(
        account_id=(
            request.scope.account_id
        ),
        region=AWS_GLOBAL_REGION,
        key="aws.identity.inventory",
        value=inventory,
    )

    return inventory


# ---------------------------------------------------------------------------
# Plugin functions
# ---------------------------------------------------------------------------

async def collect_aws_identity_resources(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    ResourceNormalizationInput
]:
    """Return AWS identity resource inputs."""

    return (
        await collect_aws_identity_inventory(
            adapter,
            request,
        )
    ).resources


async def collect_aws_identity_relationships(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    RelationshipNormalizationInput
]:
    """Return AWS identity relationship inputs."""

    return (
        await collect_aws_identity_inventory(
            adapter,
            request,
        )
    ).relationships


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------

def register_aws_identity_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register AWS IAM collectors."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="identity",
            phase=(
                ProviderCollectionPhase.RESOURCES
            ),
            domains=frozenset(
                {
                    NormalizationDomain.IDENTITY,
                    NormalizationDomain.SECURITY,
                }
            ),
            collector=(
                collect_aws_identity_resources
            ),
        )
    )

    adapter.register_collector(
        AWSCollectorRegistration(
            service="identity",
            phase=(
                ProviderCollectionPhase.RELATIONSHIPS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.IDENTITY,
                    NormalizationDomain.SECURITY,
                }
            ),
            collector=(
                collect_aws_identity_relationships
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWS_CREDENTIAL_REPORT_COMPLETE",
    "AWS_CREDENTIAL_REPORT_IN_PROGRESS",
    "AWS_CREDENTIAL_REPORT_NOT_PRESENT",
    "AWS_CREDENTIAL_REPORT_STARTED",
    "AWS_GLOBAL_REGION",
    "AWS_IAM_ACCOUNT_POLICY_KIND",
    "AWS_IAM_GROUP_KIND",
    "AWS_IAM_INSTANCE_PROFILE_KIND",
    "AWS_IAM_POLICY_KIND",
    "AWS_IAM_ROLE_KIND",
    "AWS_IAM_USER_KIND",
    "AWSIdentityInventory",
    "IAMTrustSummary",
    "collect_account_password_policy",
    "collect_aws_identity_inventory",
    "collect_aws_identity_relationships",
    "collect_aws_identity_resources",
    "collect_iam_groups",
    "collect_iam_policies",
    "collect_iam_roles",
    "collect_iam_users",
    "collect_instance_profiles",
    "register_aws_identity_collectors",
]
