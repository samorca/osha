"""
AWS account and region discovery for the OSHA cloud collector.

This module discovers AWS collection scopes from authorized AWS APIs.

Supported discovery paths:

- current caller identity through STS GetCallerIdentity
- enabled AWS regions through EC2 DescribeRegions
- optional AWS Organizations account discovery
- optional organization metadata discovery
- optional account-name and account-status metadata

The default discovery mode is conservative:

- discover the current AWS account
- discover enabled regions
- do not enumerate AWS Organizations accounts unless explicitly enabled

AWS Organizations discovery requires management-account or delegated
administrator permissions. Failure to query Organizations does not need to
invalidate discovery of the current account.

Security boundary:

This module may retain safe identifiers such as:

- AWS account ID
- organization ID
- organizational-unit ID
- account name
- account status/state
- region
- partition
- caller ARN

It must not retain:

- AWS access keys
- secret access keys
- session tokens
- web identity token contents
- role credentials
- request authorization headers
"""

from __future__ import annotations

import asyncio
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from types import MappingProxyType
from typing import Any, TYPE_CHECKING

from ...core.models import (
    CloudProvider,
)
from ..base import (
    ProviderCollectionIssue,
    ProviderCollectionPhase,
    ProviderDiscoveryResult,
    ProviderIssueSeverity,
    ProviderScope,
)
from ..errors import (
    CloudProviderError,
)

if TYPE_CHECKING:
    from .provider import (
        AWSProviderAdapter,
    )


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AWS_DEFAULT_REGION = "us-east-1"

AWS_GLOBAL_REGION = "aws-global"

AWS_STANDARD_PARTITION = "aws"

AWS_GOVCLOUD_PARTITION = "aws-us-gov"

AWS_CHINA_PARTITION = "aws-cn"


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def utc_now() -> datetime:
    """Return timezone-aware UTC time."""

    return datetime.now(
        timezone.utc
    )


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
    value: Any,
) -> str | None:
    """Normalize optional provider text."""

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
    """Return immutable shallow mapping."""

    if not values:
        return MappingProxyType({})

    return MappingProxyType(
        dict(
            values
        )
    )


def partition_from_arn(
    arn: str,
) -> str:
    """Extract AWS partition from an ARN."""

    arn = _require_text(
        "arn",
        arn,
    )

    parts = arn.split(
        ":",
        2,
    )

    if (
        len(
            parts
        )
        >= 2
        and parts[0]
        == "arn"
        and parts[1]
    ):
        return parts[1]

    return AWS_STANDARD_PARTITION


def default_region_for_partition(
    partition: str,
) -> str:
    """Return safe default API region for an AWS partition."""

    normalized = _require_text(
        "partition",
        partition,
    )

    if (
        normalized
        == AWS_GOVCLOUD_PARTITION
    ):
        return "us-gov-west-1"

    if normalized == AWS_CHINA_PARTITION:
        return "cn-north-1"

    return AWS_DEFAULT_REGION


# ---------------------------------------------------------------------------
# Account state
# ---------------------------------------------------------------------------

class AWSAccountState(StrEnum):
    """Normalized AWS Organizations account state."""

    ACTIVE = "active"

    SUSPENDED = "suspended"

    PENDING_CLOSURE = "pending_closure"

    CLOSED = "closed"

    UNKNOWN = "unknown"


# ---------------------------------------------------------------------------
# Organization account
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSDiscoveredAccount:
    """Safe metadata for one discovered AWS account."""

    account_id: str

    partition: str

    name: str | None = None

    email: str | None = None

    state: AWSAccountState = (
        AWSAccountState.UNKNOWN
    )

    status: str | None = None

    joined_method: str | None = None

    joined_at: datetime | None = None

    organization_id: str | None = None

    management_account_id: str | None = None

    parent_id: str | None = None

    delegated: bool = False

    current: bool = False

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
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
            "partition",
            _require_text(
                "partition",
                self.partition,
            ),
        )

        for name in (
            "name",
            "email",
            "status",
            "joined_method",
            "organization_id",
            "management_account_id",
            "parent_id",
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

        if self.joined_at is not None:
            value = self.joined_at

            if (
                value.tzinfo is None
                or value.utcoffset() is None
            ):
                raise ValueError(
                    "joined_at must be timezone-aware"
                )

            object.__setattr__(
                self,
                "joined_at",
                value.astimezone(
                    timezone.utc
                ),
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Discovery configuration
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSDiscoveryConfig:
    """AWS scope-discovery configuration."""

    include_current_account: bool = True

    discover_organization_accounts: bool = False

    discover_account_parents: bool = False

    include_suspended_accounts: bool = False

    include_pending_closure_accounts: bool = False

    include_closed_accounts: bool = False

    include_global_scope: bool = False

    include_disabled_regions: bool = False

    regions: tuple[
        str,
        ...
    ] = ()

    account_ids: tuple[
        str,
        ...
    ] = ()

    maximum_account_concurrency: int = 8

    attributes: Mapping[str, Any] = field(
        default_factory=lambda: MappingProxyType({})
    )

    def __post_init__(self) -> None:
        for name in (
            "regions",
            "account_ids",
        ):
            object.__setattr__(
                self,
                name,
                tuple(
                    dict.fromkeys(
                        _require_text(
                            name,
                            item,
                        )
                        for item
                        in getattr(
                            self,
                            name,
                        )
                    )
                ),
            )

        if self.maximum_account_concurrency <= 0:
            raise ValueError(
                "maximum_account_concurrency "
                "must be greater than zero"
            )

        object.__setattr__(
            self,
            "attributes",
            _freeze_mapping(
                self.attributes
            ),
        )


# ---------------------------------------------------------------------------
# Detailed discovery result
# ---------------------------------------------------------------------------

@dataclass(
    frozen=True,
    slots=True,
    kw_only=True,
)
class AWSDiscoveryDetails:
    """Detailed AWS discovery output."""

    accounts: tuple[
        AWSDiscoveredAccount,
        ...
    ]

    regions: tuple[
        str,
        ...
    ]

    issues: tuple[
        ProviderCollectionIssue,
        ...
    ] = ()

    discovered_at: datetime = field(
        default_factory=utc_now
    )

    def __post_init__(self) -> None:
        object.__setattr__(
            self,
            "accounts",
            tuple(
                self.accounts
            ),
        )

        object.__setattr__(
            self,
            "regions",
            tuple(
                self.regions
            ),
        )

        object.__setattr__(
            self,
            "issues",
            tuple(
                self.issues
            ),
        )

        value = self.discovered_at

        if (
            value.tzinfo is None
            or value.utcoffset() is None
        ):
            raise ValueError(
                "discovered_at must be timezone-aware"
            )

        object.__setattr__(
            self,
            "discovered_at",
            value.astimezone(
                timezone.utc
            ),
        )


# ---------------------------------------------------------------------------
# AWS discovery service
# ---------------------------------------------------------------------------

class AWSDiscovery:
    """Discover AWS accounts and regional collection scopes."""

    __slots__ = (
        "_adapter",
        "_config",
    )

    def __init__(
        self,
        adapter: AWSProviderAdapter,
        *,
        config: AWSDiscoveryConfig | None = None,
    ) -> None:
        self._adapter = adapter

        if config is not None:
            self._config = config

        else:
            provider_config = (
                adapter.config
            )

            self._config = AWSDiscoveryConfig(
                regions=(
                    provider_config.regions
                ),
                include_disabled_regions=(
                    provider_config.include_disabled_regions
                ),
            )

    @property
    def config(
        self,
    ) -> AWSDiscoveryConfig:
        """Return discovery configuration."""

        return self._config

    # ------------------------------------------------------------------
    # Public discovery
    # ------------------------------------------------------------------

    async def discover(
        self,
    ) -> ProviderDiscoveryResult:
        """Discover provider-neutral AWS scopes."""

        details = await self.discover_details()

        scopes: list[
            ProviderScope
        ] = []

        for account in details.accounts:
            account_regions = (
                details.regions
            )

            for region in account_regions:
                scopes.append(
                    ProviderScope(
                        provider=(
                            CloudProvider.AWS
                        ),
                        platform=(
                            self._adapter.platform
                        ),
                        account_id=(
                            account.account_id
                        ),
                        organisation_id=(
                            account.organization_id
                        ),
                        region=region,
                        partition=(
                            account.partition
                        ),
                        attributes={
                            "account_name": (
                                account.name
                            ),
                            "account_state": (
                                account.state.value
                            ),
                            "account_status": (
                                account.status
                            ),
                            "management_account_id": (
                                account.management_account_id
                            ),
                            "parent_id": (
                                account.parent_id
                            ),
                            "current_account": (
                                account.current
                            ),
                            "delegated": (
                                account.delegated
                            ),
                        },
                    )
                )

            if self._config.include_global_scope:
                scopes.append(
                    ProviderScope(
                        provider=(
                            CloudProvider.AWS
                        ),
                        platform=(
                            self._adapter.platform
                        ),
                        account_id=(
                            account.account_id
                        ),
                        organisation_id=(
                            account.organization_id
                        ),
                        region=(
                            AWS_GLOBAL_REGION
                        ),
                        partition=(
                            account.partition
                        ),
                        attributes={
                            "global_scope": True,
                            "account_name": (
                                account.name
                            ),
                            "account_state": (
                                account.state.value
                            ),
                            "current_account": (
                                account.current
                            ),
                        },
                    )
                )

        return ProviderDiscoveryResult(
            scopes=tuple(
                sorted(
                    scopes,
                    key=lambda scope: (
                        scope.account_id,
                        scope.region
                        or "",
                    ),
                )
            ),
            issues=(
                details.issues
            ),
            discovered_at=(
                details.discovered_at
            ),
            metadata={
                "account_count": (
                    len(
                        details.accounts
                    )
                ),
                "region_count": (
                    len(
                        details.regions
                    )
                ),
                "scope_count": (
                    len(
                        scopes
                    )
                ),
                "organization_discovery": (
                    self._config.discover_organization_accounts
                ),
            },
        )

    async def discover_details(
        self,
    ) -> AWSDiscoveryDetails:
        """Discover detailed AWS account and region metadata."""

        issues: list[
            ProviderCollectionIssue
        ] = []

        identity = (
            self._adapter.caller_identity
        )

        if identity is None:
            identity = (
                await self._adapter._get_caller_identity()
            )

        current = AWSDiscoveredAccount(
            account_id=(
                identity.account_id
            ),
            partition=(
                identity.partition
            ),
            state=(
                AWSAccountState.ACTIVE
            ),
            current=True,
            attributes={
                "caller_arn": (
                    identity.arn
                ),
                "caller_user_id": (
                    identity.user_id
                ),
            },
        )

        accounts: list[
            AWSDiscoveredAccount
        ] = []

        if self._config.include_current_account:
            accounts.append(
                current
            )

        if (
            self._config.discover_organization_accounts
        ):
            try:
                organization_accounts = (
                    await self._discover_organization_accounts(
                        current
                    )
                )

                by_id = {
                    account.account_id:
                        account
                    for account
                    in accounts
                }

                for account in (
                    organization_accounts
                ):
                    existing = by_id.get(
                        account.account_id
                    )

                    if existing is not None:
                        account = AWSDiscoveredAccount(
                            account_id=(
                                account.account_id
                            ),
                            partition=(
                                account.partition
                            ),
                            name=account.name,
                            email=account.email,
                            state=account.state,
                            status=account.status,
                            joined_method=(
                                account.joined_method
                            ),
                            joined_at=(
                                account.joined_at
                            ),
                            organization_id=(
                                account.organization_id
                            ),
                            management_account_id=(
                                account.management_account_id
                            ),
                            parent_id=(
                                account.parent_id
                            ),
                            delegated=(
                                account.delegated
                            ),
                            current=True,
                            attributes={
                                **dict(
                                    account.attributes
                                ),
                                **dict(
                                    existing.attributes
                                ),
                            },
                        )

                    by_id[
                        account.account_id
                    ] = account

                accounts = list(
                    by_id.values()
                )

            except CloudProviderError as exc:
                issues.append(
                    self._issue_from_error(
                        exc
                    )
                )

            except Exception as exc:
                issues.append(
                    ProviderCollectionIssue(
                        phase=(
                            ProviderCollectionPhase.DISCOVERY
                        ),
                        code=(
                            "organizations_discovery_failed"
                        ),
                        message=(
                            "AWS Organizations account "
                            "discovery failed."
                        ),
                        severity=(
                            ProviderIssueSeverity.WARNING
                        ),
                        service="organizations",
                        operation="list_accounts",
                        retryable=None,
                        attributes={
                            "exception_type": (
                                type(
                                    exc
                                ).__name__
                            ),
                        },
                    )
                )

        if self._config.account_ids:
            selected = set(
                self._config.account_ids
            )

            accounts = [
                account
                for account
                in accounts
                if account.account_id
                in selected
            ]

        accounts = [
            account
            for account
            in accounts
            if self._include_account(
                account
            )
        ]

        regions = await self._discover_regions(
            identity.account_id,
            issues,
        )

        return AWSDiscoveryDetails(
            accounts=tuple(
                sorted(
                    accounts,
                    key=lambda account: (
                        account.account_id
                    ),
                )
            ),
            regions=regions,
            issues=tuple(
                issues
            ),
        )

    # ------------------------------------------------------------------
    # Regions
    # ------------------------------------------------------------------

    async def _discover_regions(
        self,
        account_id: str,
        issues: list[
            ProviderCollectionIssue
        ],
    ) -> tuple[str, ...]:
        """Discover configured or enabled AWS regions."""

        if self._config.regions:
            return tuple(
                sorted(
                    dict.fromkeys(
                        self._config.regions
                    )
                )
            )

        try:
            response = await self._adapter.invoke(
                "ec2",
                "describe_regions",
                phase=(
                    ProviderCollectionPhase.DISCOVERY
                ),
                account_id=account_id,
                AllRegions=True,
            )

        except CloudProviderError as exc:
            issues.append(
                self._issue_from_error(
                    exc
                )
            )

            fallback = (
                default_region_for_partition(
                    self._adapter.caller_identity.partition
                    if self._adapter.caller_identity
                    else AWS_STANDARD_PARTITION
                )
            )

            return (
                fallback,
            )

        regions: list[str] = []

        for item in response.get(
            "Regions",
            (),
        ):
            if not isinstance(
                item,
                Mapping,
            ):
                continue

            name = _optional_text(
                item.get(
                    "RegionName"
                )
            )

            if name is None:
                continue

            status = _optional_text(
                item.get(
                    "OptInStatus"
                )
            )

            if (
                not self._config.include_disabled_regions
                and status
                not in {
                    None,
                    "opt-in-not-required",
                    "opted-in",
                }
            ):
                continue

            regions.append(
                name
            )

        if not regions:
            fallback = (
                default_region_for_partition(
                    self._adapter.caller_identity.partition
                    if self._adapter.caller_identity
                    else AWS_STANDARD_PARTITION
                )
            )

            issues.append(
                ProviderCollectionIssue(
                    phase=(
                        ProviderCollectionPhase.DISCOVERY
                    ),
                    code="no_regions_discovered",
                    message=(
                        "AWS region discovery returned no "
                        "collectable regions; a partition "
                        "default was used."
                    ),
                    severity=(
                        ProviderIssueSeverity.WARNING
                    ),
                    service="ec2",
                    operation="describe_regions",
                    retryable=False,
                    attributes={
                        "fallback_region": (
                            fallback
                        ),
                    },
                )
            )

            return (
                fallback,
            )

        return tuple(
            sorted(
                dict.fromkeys(
                    regions
                )
            )
        )

    # ------------------------------------------------------------------
    # Organizations
    # ------------------------------------------------------------------

    async def _discover_organization_accounts(
        self,
        current: AWSDiscoveredAccount,
    ) -> tuple[
        AWSDiscoveredAccount,
        ...
    ]:
        """Discover AWS Organizations accounts."""

        organization = await self._adapter.invoke(
            "organizations",
            "describe_organization",
            region=(
                default_region_for_partition(
                    current.partition
                )
            ),
            phase=(
                ProviderCollectionPhase.DISCOVERY
            ),
            account_id=(
                current.account_id
            ),
        )

        organization_data = organization.get(
            "Organization",
            {},
        )

        if not isinstance(
            organization_data,
            Mapping,
        ):
            organization_data = {}

        organization_id = _optional_text(
            organization_data.get(
                "Id"
            )
        )

        management_account_id = _optional_text(
            organization_data.get(
                "ManagementAccountId"
            )
            or organization_data.get(
                "MasterAccountId"
            )
        )

        accounts: list[
            AWSDiscoveredAccount
        ] = []

        next_token: str | None = None

        while True:
            parameters: dict[
                str,
                Any,
            ] = {}

            if next_token is not None:
                parameters[
                    "NextToken"
                ] = next_token

            response = await self._adapter.invoke(
                "organizations",
                "list_accounts",
                region=(
                    default_region_for_partition(
                        current.partition
                    )
                ),
                phase=(
                    ProviderCollectionPhase.DISCOVERY
                ),
                account_id=(
                    current.account_id
                ),
                **parameters,
            )

            records = response.get(
                "Accounts",
                (),
            )

            parsed = await self._parse_accounts(
                records,
                partition=(
                    current.partition
                ),
                organization_id=(
                    organization_id
                ),
                management_account_id=(
                    management_account_id
                ),
            )

            accounts.extend(
                parsed
            )

            token_value = response.get(
                "NextToken"
            )

            next_token = _optional_text(
                token_value
            )

            if next_token is None:
                break

        return tuple(
            accounts
        )

    async def _parse_accounts(
        self,
        records: Any,
        *,
        partition: str,
        organization_id: str | None,
        management_account_id: str | None,
    ) -> tuple[
        AWSDiscoveredAccount,
        ...
    ]:
        """Parse Organizations account records."""

        records = (
            tuple(
                records
            )
            if isinstance(
                records,
                (
                    list,
                    tuple,
                ),
            )
            else ()
        )

        semaphore = asyncio.Semaphore(
            self._config.maximum_account_concurrency
        )

        async def parse(
            record: Any,
        ) -> AWSDiscoveredAccount | None:
            if not isinstance(
                record,
                Mapping,
            ):
                return None

            account_id = _optional_text(
                record.get(
                    "Id"
                )
            )

            if account_id is None:
                return None

            state = self._account_state(
                record
            )

            parent_id: str | None = None

            if (
                self._config.discover_account_parents
            ):
                async with semaphore:
                    parent_id = (
                        await self._discover_account_parent(
                            account_id,
                            partition=partition,
                        )
                    )

            joined_at = record.get(
                "JoinedTimestamp"
            )

            if isinstance(
                joined_at,
                datetime,
            ):
                if (
                    joined_at.tzinfo is None
                    or joined_at.utcoffset()
                    is None
                ):
                    joined_at = joined_at.replace(
                        tzinfo=timezone.utc
                    )

                joined_at = joined_at.astimezone(
                    timezone.utc
                )

            else:
                joined_at = None

            return AWSDiscoveredAccount(
                account_id=account_id,
                partition=partition,
                name=_optional_text(
                    record.get(
                        "Name"
                    )
                ),
                email=_optional_text(
                    record.get(
                        "Email"
                    )
                ),
                state=state,
                status=_optional_text(
                    record.get(
                        "Status"
                    )
                ),
                joined_method=_optional_text(
                    record.get(
                        "JoinedMethod"
                    )
                ),
                joined_at=joined_at,
                organization_id=(
                    organization_id
                ),
                management_account_id=(
                    management_account_id
                ),
                parent_id=parent_id,
                current=(
                    account_id
                    == (
                        self._adapter.caller_identity.account_id
                        if self._adapter.caller_identity
                        else None
                    )
                ),
            )

        parsed = await asyncio.gather(
            *(
                parse(
                    record
                )
                for record
                in records
            )
        )

        return tuple(
            account
            for account
            in parsed
            if account is not None
        )

    async def _discover_account_parent(
        self,
        account_id: str,
        *,
        partition: str,
    ) -> str | None:
        """Discover direct root/OU parent for an account."""

        try:
            response = await self._adapter.invoke(
                "organizations",
                "list_parents",
                region=(
                    default_region_for_partition(
                        partition
                    )
                ),
                phase=(
                    ProviderCollectionPhase.DISCOVERY
                ),
                account_id=account_id,
                ChildId=account_id,
            )

        except CloudProviderError:
            return None

        parents = response.get(
            "Parents",
            (),
        )

        for parent in parents:
            if not isinstance(
                parent,
                Mapping,
            ):
                continue

            parent_id = _optional_text(
                parent.get(
                    "Id"
                )
            )

            if parent_id is not None:
                return parent_id

        return None

    # ------------------------------------------------------------------
    # Filters
    # ------------------------------------------------------------------

    def _include_account(
        self,
        account: AWSDiscoveredAccount,
    ) -> bool:
        """Return whether account should produce scopes."""

        if (
            account.state
            == AWSAccountState.ACTIVE
        ):
            return True

        if (
            account.state
            == AWSAccountState.SUSPENDED
        ):
            return (
                self._config.include_suspended_accounts
            )

        if (
            account.state
            == AWSAccountState.PENDING_CLOSURE
        ):
            return (
                self._config.include_pending_closure_accounts
            )

        if (
            account.state
            == AWSAccountState.CLOSED
        ):
            return (
                self._config.include_closed_accounts
            )

        return True

    @staticmethod
    def _account_state(
        record: Mapping[str, Any],
    ) -> AWSAccountState:
        """Normalize Organizations account state/status."""

        value = _optional_text(
            record.get(
                "State"
            )
            or record.get(
                "Status"
            )
        )

        if value is None:
            return (
                AWSAccountState.UNKNOWN
            )

        normalized = (
            value.strip()
            .lower()
            .replace(
                "-",
                "_",
            )
            .replace(
                " ",
                "_",
            )
        )

        aliases = {
            "active":
                AWSAccountState.ACTIVE,
            "suspended":
                AWSAccountState.SUSPENDED,
            "pending_closure":
                AWSAccountState.PENDING_CLOSURE,
            "pendingclosure":
                AWSAccountState.PENDING_CLOSURE,
            "closed":
                AWSAccountState.CLOSED,
        }

        return aliases.get(
            normalized,
            AWSAccountState.UNKNOWN,
        )

    # ------------------------------------------------------------------
    # Issues
    # ------------------------------------------------------------------

    @staticmethod
    def _issue_from_error(
        error: CloudProviderError,
    ) -> ProviderCollectionIssue:
        """Convert safe provider error to discovery issue."""

        info = error.info

        return ProviderCollectionIssue(
            phase=(
                ProviderCollectionPhase.DISCOVERY
            ),
            code=(
                info.code.value
            ),
            message=(
                info.message
            ),
            severity=(
                info.issue_severity
            ),
            service=(
                info.context.service
            ),
            operation=(
                info.context.operation
            ),
            retryable=(
                info.retryable
            ),
            attributes={
                "category": (
                    info.category.value
                ),
                "provider_code": (
                    info.provider_code
                ),
                "http_status": (
                    info.http_status
                ),
                "disposition": (
                    info.disposition.value
                ),
            },
        )


# ---------------------------------------------------------------------------
# Convenience function
# ---------------------------------------------------------------------------

async def discover_aws_scopes(
    adapter: AWSProviderAdapter,
    *,
    config: AWSDiscoveryConfig | None = None,
) -> ProviderDiscoveryResult:
    """Discover AWS provider scopes."""

    return await AWSDiscovery(
        adapter,
        config=config,
    ).discover()


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------

__all__ = [
    "AWSAccountState",
    "AWSDiscoveredAccount",
    "AWSDiscovery",
    "AWSDiscoveryConfig",
    "AWSDiscoveryDetails",
    "AWS_CHINA_PARTITION",
    "AWS_DEFAULT_REGION",
    "AWS_GLOBAL_REGION",
    "AWS_GOVCLOUD_PARTITION",
    "AWS_STANDARD_PARTITION",
    "default_region_for_partition",
    "discover_aws_scopes",
    "partition_from_arn",
]
