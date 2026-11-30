"""
AWS event collection for the OSHA cloud collector.

Provider event sources:

- AWS CloudTrail
    Audit, identity, configuration, lifecycle, security, and service activity.

- AWS Health
    Provider health events, scheduled changes, degradations, and account
    notifications.

Collection flow:

    CloudTrail LookupEvents
              |
              +---- safe field extraction
              |
              v
    EventNormalizationInput

    AWS Health DescribeEvents
              |
              +---- affected entity lookup
              |
              v
    EventNormalizationInput

Security boundary:

CloudTrailEvent contains raw JSON that may include request parameters,
response elements, identity/session context, network metadata, and customer
data.

Raw CloudTrail JSON must never leave this provider module.

This collector deliberately excludes:

- requestParameters payloads
- responseElements payloads
- authorization headers
- session tokens
- credentials
- raw policy documents
- request/response bodies
- CloudTrail additionalEventData blobs
- arbitrary userIdentity session context
- AWS Health descriptions that may contain unnecessary customer detail

Only explicitly selected identifiers and classification fields are emitted.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import (
    Mapping,
    Sequence,
)
from dataclasses import dataclass, field
from datetime import datetime
from types import MappingProxyType
from typing import Any

from ...normalization.context import (
    NormalizationDomain,
)
from ...normalization.events import (
    CloudEventAction,
    CloudEventCategory,
    CloudEventOutcome,
    CloudEventSeverity,
    CloudEventSourceType,
    EventActorInput,
    EventNormalizationInput,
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
# Constants
# ---------------------------------------------------------------------------

DEFAULT_MAX_CLOUDTRAIL_EVENTS = 10_000

DEFAULT_MAX_HEALTH_EVENTS = 2_000

DEFAULT_MAX_HEALTH_ENTITIES = 10_000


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

    return (
        text
        if text
        else None
    )


def _freeze_mapping(
    values: Mapping[str, Any] | None,
) -> Mapping[str, Any]:
    """Return immutable mapping."""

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
    """Return mapping records."""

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


def _safe_json_mapping(
    value: Any,
) -> Mapping[str, Any]:
    """Decode provider JSON for local field extraction only."""

    if isinstance(
        value,
        Mapping,
    ):
        return value

    if not isinstance(
        value,
        str,
    ):
        return MappingProxyType({})

    try:
        decoded = json.loads(
            value
        )

    except (
        TypeError,
        ValueError,
    ):
        return MappingProxyType({})

    if not isinstance(
        decoded,
        Mapping,
    ):
        return MappingProxyType({})

    return decoded


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSEventCollectionConfig:
    """Bounded AWS event collection configuration."""

    collect_cloudtrail: bool = True

    collect_health: bool = True

    maximum_cloudtrail_events: int = (
        DEFAULT_MAX_CLOUDTRAIL_EVENTS
    )

    maximum_health_events: int = (
        DEFAULT_MAX_HEALTH_EVENTS
    )

    maximum_health_entities: int = (
        DEFAULT_MAX_HEALTH_ENTITIES
    )

    cloudtrail_event_names: tuple[
        str,
        ...
    ] = ()

    health_services: tuple[
        str,
        ...
    ] = ()

    include_read_only_cloudtrail: bool = False

    def __post_init__(self) -> None:
        for name in (
            "maximum_cloudtrail_events",
            "maximum_health_events",
            "maximum_health_entities",
        ):
            if getattr(
                self,
                name,
            ) <= 0:
                raise ValueError(
                    f"{name} must be positive"
                )

        object.__setattr__(
            self,
            "cloudtrail_event_names",
            tuple(
                dict.fromkeys(
                    value.strip()
                    for value
                    in self.cloudtrail_event_names
                    if value.strip()
                )
            ),
        )

        object.__setattr__(
            self,
            "health_services",
            tuple(
                dict.fromkeys(
                    value.strip()
                    for value
                    in self.health_services
                    if value.strip()
                )
            ),
        )


# ---------------------------------------------------------------------------
# Classification
# ---------------------------------------------------------------------------

_CREATE_ACTIONS = {
    "RunInstances",
    "CreateFunction",
    "CreateBucket",
    "CreateDBInstance",
    "CreateDBCluster",
    "CreateTable",
    "CreateQueue",
    "CreateTopic",
    "CreateRole",
    "CreateUser",
    "CreateGroup",
    "CreateVpc",
    "CreateSubnet",
}

_DELETE_ACTIONS = {
    "TerminateInstances",
    "DeleteFunction",
    "DeleteBucket",
    "DeleteDBInstance",
    "DeleteDBCluster",
    "DeleteTable",
    "DeleteQueue",
    "DeleteTopic",
    "DeleteRole",
    "DeleteUser",
    "DeleteGroup",
    "DeleteVpc",
    "DeleteSubnet",
}

_START_ACTIONS = {
    "StartInstances",
    "StartDBInstance",
    "StartDBCluster",
}

_STOP_ACTIONS = {
    "StopInstances",
    "StopDBInstance",
    "StopDBCluster",
}

_POLICY_ACTIONS = {
    "PutBucketPolicy",
    "DeleteBucketPolicy",
    "PutRolePolicy",
    "DeleteRolePolicy",
    "PutUserPolicy",
    "DeleteUserPolicy",
    "PutGroupPolicy",
    "DeleteGroupPolicy",
    "AttachRolePolicy",
    "DetachRolePolicy",
    "AttachUserPolicy",
    "DetachUserPolicy",
    "AttachGroupPolicy",
    "DetachGroupPolicy",
}

_IDENTITY_ASSIGN_ACTIONS = {
    "AttachRolePolicy",
    "AttachUserPolicy",
    "AttachGroupPolicy",
    "AddUserToGroup",
    "AddRoleToInstanceProfile",
}

_IDENTITY_REVOKE_ACTIONS = {
    "DetachRolePolicy",
    "DetachUserPolicy",
    "DetachGroupPolicy",
    "RemoveUserFromGroup",
    "RemoveRoleFromInstanceProfile",
}

_SECURITY_ACTIONS = {
    "AuthorizeSecurityGroupIngress",
    "AuthorizeSecurityGroupEgress",
    "RevokeSecurityGroupIngress",
    "RevokeSecurityGroupEgress",
    "ModifySecurityGroupRules",
    "PutBucketPolicy",
    "DeleteBucketPolicy",
    "PutPublicAccessBlock",
    "DeletePublicAccessBlock",
}

_LOGIN_ACTIONS = {
    "ConsoleLogin",
}


def classify_cloudtrail_event(
    event_name: str,
    event_source: str | None,
    *,
    read_only: bool | None = None,
) -> tuple[
    CloudEventCategory,
    CloudEventAction,
]:
    """Map CloudTrail activity into canonical category/action."""

    if event_name in _LOGIN_ACTIONS:
        return (
            CloudEventCategory.AUTHENTICATION,
            CloudEventAction.LOGIN,
        )

    if event_name in _CREATE_ACTIONS:
        return (
            CloudEventCategory.LIFECYCLE,
            CloudEventAction.CREATE,
        )

    if event_name in _DELETE_ACTIONS:
        return (
            CloudEventCategory.LIFECYCLE,
            CloudEventAction.DELETE,
        )

    if event_name in _START_ACTIONS:
        return (
            CloudEventCategory.LIFECYCLE,
            CloudEventAction.START,
        )

    if event_name in _STOP_ACTIONS:
        return (
            CloudEventCategory.LIFECYCLE,
            CloudEventAction.STOP,
        )

    if event_name in _SECURITY_ACTIONS:
        return (
            CloudEventCategory.SECURITY,
            (
                CloudEventAction.MODIFY_NETWORK
                if "SecurityGroup"
                in event_name
                else CloudEventAction.MODIFY_POLICY
            ),
        )

    if event_name in _IDENTITY_ASSIGN_ACTIONS:
        return (
            CloudEventCategory.IDENTITY,
            CloudEventAction.ASSIGN,
        )

    if event_name in _IDENTITY_REVOKE_ACTIONS:
        return (
            CloudEventCategory.IDENTITY,
            CloudEventAction.REVOKE,
        )

    if event_name in _POLICY_ACTIONS:
        return (
            CloudEventCategory.CONFIGURATION,
            CloudEventAction.MODIFY_POLICY,
        )

    lowered = event_name.lower()

    if lowered.startswith(
        (
            "update",
            "modify",
            "put",
            "set",
            "associate",
            "disassociate",
        )
    ):
        return (
            CloudEventCategory.CONFIGURATION,
            CloudEventAction.UPDATE,
        )

    if lowered.startswith(
        (
            "create",
            "register",
        )
    ):
        return (
            CloudEventCategory.LIFECYCLE,
            CloudEventAction.CREATE,
        )

    if lowered.startswith(
        (
            "delete",
            "deregister",
        )
    ):
        return (
            CloudEventCategory.LIFECYCLE,
            CloudEventAction.DELETE,
        )

    if read_only is True:
        return (
            CloudEventCategory.AUDIT,
            CloudEventAction.READ,
        )

    if event_source in {
        "iam.amazonaws.com",
        "sso.amazonaws.com",
        "identitystore.amazonaws.com",
    }:
        return (
            CloudEventCategory.IDENTITY,
            CloudEventAction.OTHER,
        )

    return (
        CloudEventCategory.AUDIT,
        CloudEventAction.OTHER,
    )


# ---------------------------------------------------------------------------
# Outcome
# ---------------------------------------------------------------------------

def cloudtrail_outcome(
    payload: Mapping[str, Any],
) -> tuple[
    CloudEventOutcome,
    str | None,
]:
    """Infer CloudTrail outcome without copying provider error messages."""

    error_code = _optional_text(
        payload.get(
            "errorCode"
        )
    )

    if error_code is None:
        return (
            CloudEventOutcome.SUCCESS,
            None,
        )

    lowered = error_code.lower()

    if any(
        fragment
        in lowered
        for fragment
        in (
            "accessdenied",
            "unauthorized",
            "forbidden",
            "notauthorized",
        )
    ):
        return (
            CloudEventOutcome.DENIED,
            error_code,
        )

    return (
        CloudEventOutcome.FAILURE,
        error_code,
    )


# ---------------------------------------------------------------------------
# Actor extraction
# ---------------------------------------------------------------------------

def cloudtrail_actor(
    payload: Mapping[str, Any],
) -> EventActorInput | None:
    """Extract a safe actor identity from CloudTrail."""

    identity = payload.get(
        "userIdentity"
    )

    if not isinstance(
        identity,
        Mapping,
    ):
        return None

    actor_type = _optional_text(
        identity.get(
            "type"
        )
    )

    actor_id = (
        _optional_text(
            identity.get(
                "arn"
            )
        )
        or _optional_text(
            identity.get(
                "principalId"
            )
        )
        or _optional_text(
            identity.get(
                "userName"
            )
        )
    )

    if actor_id is None:
        return None

    # sourceIPAddress is useful for audit/security correlation but can be PII.
    # Keep it in the explicit actor field rather than arbitrary payload data.
    source_ip = _optional_text(
        payload.get(
            "sourceIPAddress"
        )
    )

    user_agent = _optional_text(
        payload.get(
            "userAgent"
        )
    )

    if user_agent is not None:
        user_agent = user_agent[
            :256
        ]

    return EventActorInput(
        actor_id=actor_id,
        actor_type=actor_type,
        display_name=(
            _optional_text(
                identity.get(
                    "userName"
                )
            )
        ),
        source_ip=source_ip,
        user_agent_family=(
            user_agent
        ),
        attributes={
            key: value
            for key, value
            in {
                "aws.account_id":
                    identity.get(
                        "accountId"
                    ),
                "aws.identity_type":
                    actor_type,
                "aws.invoked_by":
                    identity.get(
                        "invokedBy"
                    ),
            }.items()
            if value is not None
        },
    )


# ---------------------------------------------------------------------------
# Resource extraction
# ---------------------------------------------------------------------------

def _cloudtrail_resources(
    wrapper: Mapping[str, Any],
    payload: Mapping[str, Any],
) -> tuple[str, ...]:
    """Extract safe resource identifiers from CloudTrail."""

    resources: list[
        str
    ] = []

    for item in _records(
        wrapper.get(
            "Resources"
        )
    ):
        resource_name = _optional_text(
            item.get(
                "ResourceName"
            )
        )

        if resource_name is not None:
            resources.append(
                resource_name
            )

    # CloudTrail records can sometimes expose a resource ARN at the top level.
    for key in (
        "resources",
        "resourceArn",
    ):
        value = payload.get(
            key
        )

        if isinstance(
            value,
            str,
        ):
            if value.startswith(
                "arn:"
            ):
                resources.append(
                    value
                )

        elif isinstance(
            value,
            (
                list,
                tuple,
            ),
        ):
            for child in value:
                if (
                    isinstance(
                        child,
                        Mapping,
                    )
                    and (
                        arn := _optional_text(
                            child.get(
                                "ARN"
                            )
                            or child.get(
                                "arn"
                            )
                        )
                    )
                ):
                    resources.append(
                        arn
                    )

    return tuple(
        dict.fromkeys(
            resources
        )
    )


# ---------------------------------------------------------------------------
# CloudTrail
# ---------------------------------------------------------------------------

async def collect_cloudtrail_events(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSEventCollectionConfig,
) -> tuple[
    EventNormalizationInput,
    ...
]:
    """Collect bounded CloudTrail LookupEvents activity."""

    if request.window is None:
        raise ValueError(
            "CloudTrail collection requires "
            "a collection window"
        )

    output: list[
        EventNormalizationInput
    ] = []

    next_token: str | None = None

    # LookupEvents supports one lookup attribute at a time. If explicit event
    # names are configured, query them separately and deduplicate by event ID.
    event_names = (
        config.cloudtrail_event_names
        or (
            None,
        )
    )

    seen: set[str] = set()

    for event_name_filter in event_names:
        next_token = None

        while True:
            parameters: dict[
                str,
                Any,
            ] = {
                "StartTime": (
                    request.window.start
                ),
                "EndTime": (
                    request.window.end
                ),
                "MaxResults": 50,
            }

            if (
                event_name_filter
                is not None
            ):
                parameters[
                    "LookupAttributes"
                ] = [
                    {
                        "AttributeKey":
                            "EventName",
                        "AttributeValue":
                            event_name_filter,
                    }
                ]

            if next_token is not None:
                parameters[
                    "NextToken"
                ] = next_token

            response = await adapter.invoke(
                "cloudtrail",
                "lookup_events",
                region=request.scope.region,
                phase=(
                    ProviderCollectionPhase.EVENTS
                ),
                account_id=(
                    request.scope.account_id
                ),
                **parameters,
            )

            for wrapper in response.get(
                "Events",
                (),
            ):
                if not isinstance(
                    wrapper,
                    Mapping,
                ):
                    continue

                event_id = _optional_text(
                    wrapper.get(
                        "EventId"
                    )
                )

                if event_id is None:
                    continue

                if event_id in seen:
                    continue

                payload = _safe_json_mapping(
                    wrapper.get(
                        "CloudTrailEvent"
                    )
                )

                event_name = (
                    _optional_text(
                        wrapper.get(
                            "EventName"
                        )
                    )
                    or _optional_text(
                        payload.get(
                            "eventName"
                        )
                    )
                )

                if event_name is None:
                    continue

                read_only = payload.get(
                    "readOnly"
                )

                if (
                    read_only is True
                    and not config.include_read_only_cloudtrail
                ):
                    continue

                event_source = (
                    _optional_text(
                        wrapper.get(
                            "EventSource"
                        )
                    )
                    or _optional_text(
                        payload.get(
                            "eventSource"
                        )
                    )
                )

                category, action = (
                    classify_cloudtrail_event(
                        event_name,
                        event_source,
                        read_only=(
                            read_only
                            if isinstance(
                                read_only,
                                bool,
                            )
                            else None
                        ),
                    )
                )

                outcome, reason_code = (
                    cloudtrail_outcome(
                        payload
                    )
                )

                resources = _cloudtrail_resources(
                    wrapper,
                    payload,
                )

                primary_resource = (
                    resources[0]
                    if resources
                    else None
                )

                related_resources = (
                    resources[
                        1:
                    ]
                )

                event_time = (
                    wrapper.get(
                        "EventTime"
                    )
                    or payload.get(
                        "eventTime"
                    )
                )

                provider_event_id = (
                    _optional_text(
                        payload.get(
                            "eventID"
                        )
                    )
                    or event_id
                )

                recipient_account = (
                    _optional_text(
                        payload.get(
                            "recipientAccountId"
                        )
                    )
                )

                seen.add(
                    event_id
                )

                output.append(
                    EventNormalizationInput(
                        event_id=event_id,
                        provider_event_id=(
                            provider_event_id
                        ),
                        event_type=(
                            "aws.cloudtrail."
                            + event_name
                        ),
                        timestamp=(
                            event_time
                        ),
                        observed_timestamp=(
                            None
                        ),
                        resource_id=(
                            primary_resource
                        ),
                        related_resource_ids=(
                            related_resources
                        ),
                        category=category,
                        action=action,
                        outcome=outcome,
                        severity=(
                            CloudEventSeverity.HIGH
                            if outcome
                            in {
                                CloudEventOutcome.FAILURE,
                                CloudEventOutcome.DENIED,
                            }
                            else CloudEventSeverity.INFO
                        ),
                        source_type=(
                            CloudEventSourceType.AUDIT_LOG
                        ),
                        actor=(
                            cloudtrail_actor(
                                payload
                            )
                        ),
                        name=event_name,
                        reason_code=(
                            reason_code
                        ),
                        attributes={
                            key: value
                            for key, value
                            in {
                                "aws.event_source":
                                    event_source,
                                "aws.event_version":
                                    payload.get(
                                        "eventVersion"
                                    ),
                                "aws.event_category":
                                    payload.get(
                                        "eventCategory"
                                    ),
                                "aws.management_event":
                                    payload.get(
                                        "managementEvent"
                                    ),
                                "aws.read_only":
                                    read_only,
                                "aws.recipient_account_id":
                                    recipient_account,
                                "aws.region":
                                    payload.get(
                                        "awsRegion"
                                    ),
                                "aws.vpc_endpoint_id":
                                    payload.get(
                                        "vpcEndpointId"
                                    ),
                            }.items()
                            if value is not None
                        },
                        source_operation=(
                            "LookupEvents"
                        ),
                        metadata={
                            "signal.provider": "aws",
                            "signal.source": (
                                "cloudtrail"
                            ),
                        },
                    )
                )

                if (
                    len(
                        output
                    )
                    >= config.maximum_cloudtrail_events
                ):
                    return tuple(
                        output
                    )

            next_token = _optional_text(
                response.get(
                    "NextToken"
                )
            )

            if next_token is None:
                break

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# AWS Health
# ---------------------------------------------------------------------------

def _health_category(
    value: str | None,
) -> CloudEventCategory:
    """Map AWS Health category."""

    normalized = (
        value
        or ""
    ).lower()

    if normalized == "scheduledchange":
        return (
            CloudEventCategory.HEALTH
        )

    if normalized == "issue":
        return (
            CloudEventCategory.HEALTH
        )

    if normalized == "accountnotification":
        return (
            CloudEventCategory.PROVIDER
        )

    if normalized == "investigation":
        return (
            CloudEventCategory.HEALTH
        )

    return (
        CloudEventCategory.HEALTH
    )


def _health_action(
    category: str | None,
) -> CloudEventAction:
    """Map AWS Health event category to canonical action."""

    if (
        category
        and category.lower()
        == "scheduledchange"
    ):
        return (
            CloudEventAction.UPDATE
        )

    return (
        CloudEventAction.OTHER
    )


def _health_severity(
    event: Mapping[str, Any],
) -> CloudEventSeverity:
    """Conservatively map AWS Health event significance."""

    category = (
        _optional_text(
            event.get(
                "eventTypeCategory"
            )
        )
        or ""
    ).lower()

    status = (
        _optional_text(
            event.get(
                "statusCode"
            )
        )
        or ""
    ).lower()

    if (
        category == "issue"
        and status == "open"
    ):
        return (
            CloudEventSeverity.HIGH
        )

    if category == "scheduledchange":
        return (
            CloudEventSeverity.MEDIUM
        )

    return (
        CloudEventSeverity.INFO
    )


async def collect_health_events(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSEventCollectionConfig,
) -> tuple[
    EventNormalizationInput,
    ...
]:
    """
    Collect AWS Health events.

    AWS Health availability varies by account/support context. Permission or
    feature availability failures are treated as absence of Health visibility
    rather than failure of CloudTrail event collection.
    """

    if request.window is None:
        raise ValueError(
            "AWS Health collection requires "
            "a collection window"
        )

    event_filter: dict[
        str,
        Any,
    ] = {
        "startTimes": [
            {
                "from": (
                    request.window.start
                ),
                "to": (
                    request.window.end
                ),
            }
        ],
    }

    if config.health_services:
        event_filter[
            "services"
        ] = list(
            config.health_services
        )

    output: list[
        EventNormalizationInput
    ] = []

    next_token: str | None = None

    try:
        while True:
            parameters: dict[
                str,
                Any,
            ] = {
                "filter": (
                    event_filter
                ),
                "maxResults": 100,
            }

            if next_token is not None:
                parameters[
                    "nextToken"
                ] = next_token

            response = await adapter.invoke(
                "health",
                "describe_events",
                # AWS Health commonly uses a partition-specific central API
                # endpoint. Let the AWS SDK resolve its configured endpoint.
                region=None,
                phase=(
                    ProviderCollectionPhase.EVENTS
                ),
                account_id=(
                    request.scope.account_id
                ),
                **parameters,
            )

            for event in response.get(
                "events",
                (),
            ):
                if not isinstance(
                    event,
                    Mapping,
                ):
                    continue

                event_arn = _optional_text(
                    event.get(
                        "arn"
                    )
                )

                if event_arn is None:
                    continue

                entities = await _health_entities(
                    adapter,
                    request,
                    event_arn,
                    maximum=(
                        config.maximum_health_entities
                    ),
                )

                resource_ids = tuple(
                    dict.fromkeys(
                        identifier
                        for entity
                        in entities
                        if (
                            identifier := (
                                _optional_text(
                                    entity.get(
                                        "entityArn"
                                    )
                                )
                                or _optional_text(
                                    entity.get(
                                        "entityValue"
                                    )
                                )
                            )
                        )
                    )
                )

                category_name = _optional_text(
                    event.get(
                        "eventTypeCategory"
                    )
                )

                service = _optional_text(
                    event.get(
                        "service"
                    )
                )

                status = _optional_text(
                    event.get(
                        "statusCode"
                    )
                )

                output.append(
                    EventNormalizationInput(
                        event_id=event_arn,
                        provider_event_id=(
                            event_arn
                        ),
                        event_type=(
                            "aws.health."
                            + (
                                _optional_text(
                                    event.get(
                                        "eventTypeCode"
                                    )
                                )
                                or "event"
                            )
                        ),
                        timestamp=(
                            event.get(
                                "startTime"
                            )
                            or event.get(
                                "lastUpdatedTime"
                            )
                        ),
                        observed_timestamp=(
                            event.get(
                                "lastUpdatedTime"
                            )
                        ),
                        resource_id=(
                            resource_ids[0]
                            if resource_ids
                            else None
                        ),
                        related_resource_ids=(
                            resource_ids[
                                1:
                            ]
                        ),
                        category=(
                            _health_category(
                                category_name
                            )
                        ),
                        action=(
                            _health_action(
                                category_name
                            )
                        ),
                        outcome=(
                            CloudEventOutcome.IN_PROGRESS
                            if status
                            == "open"
                            else CloudEventOutcome.SUCCESS
                            if status
                            == "closed"
                            else CloudEventOutcome.UNKNOWN
                        ),
                        severity=(
                            _health_severity(
                                event
                            )
                        ),
                        source_type=(
                            CloudEventSourceType.HEALTH_SERVICE
                        ),
                        name=(
                            _optional_text(
                                event.get(
                                    "eventTypeCode"
                                )
                            )
                        ),
                        reason_code=(
                            status
                        ),
                        attributes={
                            key: value
                            for key, value
                            in {
                                "aws.health.service":
                                    service,
                                "aws.health.region":
                                    event.get(
                                        "region"
                                    ),
                                "aws.health.category":
                                    category_name,
                                "aws.health.status":
                                    status,
                                "aws.health.scope_code":
                                    event.get(
                                        "eventScopeCode"
                                    ),
                                "aws.health.entity_count":
                                    len(
                                        entities
                                    ),
                            }.items()
                            if value is not None
                        },
                        source_operation=(
                            "DescribeEvents"
                        ),
                        metadata={
                            "signal.provider": "aws",
                            "signal.source": (
                                "aws_health"
                            ),
                        },
                    )
                )

                if (
                    len(
                        output
                    )
                    >= config.maximum_health_events
                ):
                    return tuple(
                        output
                    )

            next_token = _optional_text(
                response.get(
                    "nextToken"
                )
            )

            if next_token is None:
                break

    except CloudProviderError as exc:
        if exc.info.category in {
            ProviderErrorCategory.AUTHORISATION,
            ProviderErrorCategory.UNSUPPORTED,
        }:
            return ()

        raise

    return tuple(
        output
    )


async def _health_entities(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    event_arn: str,
    *,
    maximum: int,
) -> tuple[
    Mapping[str, Any],
    ...
]:
    """Collect affected AWS Health entities."""

    output: list[
        Mapping[str, Any]
    ] = []

    next_token: str | None = None

    while True:
        parameters: dict[
            str,
            Any,
        ] = {
            "filter": {
                "eventArns": [
                    event_arn,
                ],
            },
            "maxResults": 100,
        }

        if next_token is not None:
            parameters[
                "nextToken"
            ] = next_token

        try:
            response = await adapter.invoke(
                "health",
                "describe_affected_entities",
                region=None,
                phase=(
                    ProviderCollectionPhase.EVENTS
                ),
                account_id=(
                    request.scope.account_id
                ),
                **parameters,
            )

        except CloudProviderError as exc:
            if exc.info.category in {
                ProviderErrorCategory.AUTHORISATION,
                ProviderErrorCategory.NOT_FOUND,
                ProviderErrorCategory.UNSUPPORTED,
            }:
                return tuple(
                    output
                )

            raise

        output.extend(
            _records(
                response.get(
                    "entities"
                )
            )
        )

        if len(
            output
        ) >= maximum:
            return tuple(
                output[
                    :maximum
                ]
            )

        next_token = _optional_text(
            response.get(
                "nextToken"
            )
        )

        if next_token is None:
            break

    return tuple(
        output
    )


# ---------------------------------------------------------------------------
# Combined collection
# ---------------------------------------------------------------------------

async def collect_aws_events(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
    *,
    config: AWSEventCollectionConfig | None = None,
) -> tuple[
    EventNormalizationInput,
    ...
]:
    """Collect AWS provider events."""

    if request.window is None:
        raise ValueError(
            "AWS event collection requires "
            "a collection window"
        )

    config = (
        config
        or AWSEventCollectionConfig()
    )

    cache_material = (
        request.window.start.isoformat()
        + "|"
        + request.window.end.isoformat()
        + "|"
        + repr(
            config.cloudtrail_event_names
        )
        + "|"
        + repr(
            config.health_services
        )
        + "|"
        + str(
            config.collect_cloudtrail
        )
        + "|"
        + str(
            config.collect_health
        )
    )

    cache_key = (
        "aws.events."
        + hashlib.sha256(
            cache_material.encode(
                "utf-8"
            )
        ).hexdigest()[
            :16
        ]
    )

    cached = adapter.collection_cache_get(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key=cache_key,
    )

    if isinstance(
        cached,
        tuple,
    ):
        return cached

    events: list[
        EventNormalizationInput
    ] = []

    if config.collect_cloudtrail:
        events.extend(
            await collect_cloudtrail_events(
                adapter,
                request,
                config=config,
            )
        )

    if config.collect_health:
        events.extend(
            await collect_health_events(
                adapter,
                request,
                config=config,
            )
        )

    # Provider event IDs should already be stable. Deduplicate across
    # collection paths defensively.
    selected: list[
        EventNormalizationInput
    ] = []

    seen: set[str] = set()

    for event in events:
        identifier = str(
            event.event_id
        )

        if identifier in seen:
            continue

        seen.add(
            identifier
        )

        selected.append(
            event
        )

    result = tuple(
        selected
    )

    adapter.collection_cache_set(
        account_id=(
            request.scope.account_id
        ),
        region=(
            request.scope.region
        ),
        key=cache_key,
        value=result,
    )

    return result


# ---------------------------------------------------------------------------
# Adapter plugin
# ---------------------------------------------------------------------------

async def collect_aws_event_inputs(
    adapter: AWSProviderAdapter,
    request: ProviderCollectionRequest,
) -> Sequence[
    EventNormalizationInput
]:
    """AWS event collector plugin."""

    return await collect_aws_events(
        adapter,
        request,
    )


def register_aws_event_collectors(
    adapter: AWSProviderAdapter,
) -> None:
    """Register CloudTrail/AWS Health collection."""

    adapter.register_collector(
        AWSCollectorRegistration(
            service="events",
            phase=(
                ProviderCollectionPhase.EVENTS
            ),
            domains=frozenset(
                {
                    NormalizationDomain.TELEMETRY,
                    NormalizationDomain.SECURITY,
                    NormalizationDomain.IDENTITY,
                    NormalizationDomain.SERVICE,
                }
            ),
            collector=(
                collect_aws_event_inputs
            ),
        )
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWSEventCollectionConfig",
    "DEFAULT_MAX_CLOUDTRAIL_EVENTS",
    "DEFAULT_MAX_HEALTH_ENTITIES",
    "DEFAULT_MAX_HEALTH_EVENTS",
    "classify_cloudtrail_event",
    "cloudtrail_actor",
    "cloudtrail_outcome",
    "collect_aws_event_inputs",
    "collect_aws_events",
    "collect_cloudtrail_events",
    "collect_health_events",
    "register_aws_event_collectors",
]
