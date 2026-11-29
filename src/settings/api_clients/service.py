"""
Application services for OSHA API Client Settings.

This module coordinates:

1. API defaults
   Stored as a versioned Settings document under:
       api.defaults

2. API clients
   Dedicated machine identities with explicit scopes and
   bounded rate limits.

3. API credentials
   Server-generated bearer credentials whose raw values are
   returned only once.

Security boundaries:

- The browser cannot choose an API credential value.
- Raw credentials are never stored in PostgreSQL.
- Browser-facing schemas never contain secret_hash.
- Audit payloads never contain credential values or hashes.
- High-risk scopes remain controlled by server policy.
- Revoked clients and credentials cannot be reactivated
  through an ordinary update.
"""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from typing import Any
from uuid import UUID
from uuid import uuid4

from pydantic import ValidationError
from sqlalchemy.ext.asyncio import AsyncSession

from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError
from ..repository import SettingsDocument
from ..schemas import OneTimeSecretMetadata
from ..schemas import SettingsPagination
from ..service import SettingsService

from .credentials import ApiCredentialManager
from .credentials import GeneratedApiCredential

from .repository import ApiClientCredentialRecord
from .repository import ApiClientPage
from .repository import ApiClientPosture
from .repository import ApiClientRecordData
from .repository import ApiClientRepository
from .repository import ApiClientScopeRecord

from .schemas import ApiClientCredential
from .schemas import ApiClientIssuedResponse
from .schemas import ApiClientListResponse
from .schemas import ApiClientRateLimit
from .schemas import ApiClientRecord
from .schemas import ApiClientResponse
from .schemas import ApiClientScope
from .schemas import ApiClientSummary
from .schemas import ApiClientSummaryResponse
from .schemas import ApiDefaults
from .schemas import ApiDefaultsResponse
from .schemas import CreateApiClientRequest
from .schemas import IssuedApiCredential
from .schemas import RevokeApiClientResponse
from .schemas import RotateApiClientCredentialRequest
from .schemas import UpdateApiClientRequest


# ============================================================
# API Defaults
# ============================================================

API_DEFAULTS_NAMESPACE = "api.defaults"


DEFAULT_API_DEFAULTS = ApiDefaults()


# ============================================================
# Scope Catalog
# ============================================================


@dataclass(frozen=True, slots=True)
class ApiScopeDefinition:
    """
    Server-owned API scope definition.

    Scope risk and access mode cannot be supplied or altered
    by the browser.
    """

    id: str
    name: str
    access: str
    risk: str

    description: str | None = None

    required: bool = False


DEFAULT_API_SCOPE_DEFINITIONS: tuple[
    ApiScopeDefinition,
    ...,
] = (
    ApiScopeDefinition(
        id="overview:read",
        name="Read overview",
        access="read",
        risk="low",
        description=(
            "Read aggregate console overview and posture "
            "metadata."
        ),
    ),

    ApiScopeDefinition(
        id="findings:read",
        name="Read findings",
        access="read",
        risk="medium",
        description=(
            "Read authorized security finding metadata."
        ),
    ),

    ApiScopeDefinition(
        id="findings:write",
        name="Update findings",
        access="write",
        risk="high",
        description=(
            "Update supported finding workflow fields."
        ),
    ),

    ApiScopeDefinition(
        id="scans:read",
        name="Read scans",
        access="read",
        risk="medium",
        description=(
            "Read authorized scan configuration and results."
        ),
    ),

    ApiScopeDefinition(
        id="scans:execute",
        name="Execute scans",
        access="execute",
        risk="high",
        description=(
            "Start authorized scan workflows."
        ),
    ),

    ApiScopeDefinition(
        id="incidents:read",
        name="Read incidents",
        access="read",
        risk="medium",
        description=(
            "Read authorized incident metadata."
        ),
    ),

    ApiScopeDefinition(
        id="incidents:write",
        name="Update incidents",
        access="write",
        risk="high",
        description=(
            "Create or update supported incident workflows."
        ),
    ),

    ApiScopeDefinition(
        id="integrations:read",
        name="Read integrations",
        access="read",
        risk="medium",
        description=(
            "Read configured integration metadata."
        ),
    ),

    ApiScopeDefinition(
        id="audit:read",
        name="Read audit events",
        access="read",
        risk="high",
        description=(
            "Read authorized administrative audit metadata."
        ),
    ),

    ApiScopeDefinition(
        id="settings:read",
        name="Read settings",
        access="read",
        risk="high",
        description=(
            "Read authorized administrative configuration."
        ),
    ),

    ApiScopeDefinition(
        id="settings:write",
        name="Update settings",
        access="admin",
        risk="critical",
        description=(
            "Update authorized administrative configuration."
        ),
    ),
)


class ApiScopeCatalog:
    """Immutable server-authoritative API scope catalog."""

    def __init__(
        self,
        definitions: tuple[
            ApiScopeDefinition,
            ...,
        ] = DEFAULT_API_SCOPE_DEFINITIONS,
    ) -> None:
        index = {
            definition.id:
                definition
            for definition
            in definitions
        }

        if len(index) != len(
            definitions
        ):
            raise RuntimeError(
                "API scope IDs must be unique."
            )

        self._definitions = definitions
        self._index = index


    def list_definitions(
        self,
    ) -> tuple[
        ApiScopeDefinition,
        ...,
    ]:
        return self._definitions


    def require_scopes(
        self,
        scope_ids: list[str],
        *,
        allow_high_risk: bool,
    ) -> tuple[
        ApiScopeDefinition,
        ...,
    ]:
        """
        Resolve and authorize a set of requested scope IDs.

        Critical scopes require allow_high_risk in addition to
        the router/service permission applied to the operation.
        """

        definitions: list[
            ApiScopeDefinition
        ] = []

        for scope_id in scope_ids:
            definition = self._index.get(
                scope_id
            )

            if definition is None:
                raise SettingsValidationError(
                    field="scope_ids",
                    message=(
                        "Unknown API scope "
                        f"'{scope_id}'."
                    ),
                    code="API_SCOPE_UNKNOWN",
                )

            if (
                definition.risk
                in {
                    "high",
                    "critical",
                }
                and not allow_high_risk
            ):
                raise SettingsOperationNotAllowedError(
                    operation=(
                        "api-client.scope.assign"
                    ),
                    reason=(
                        f"Scope '{scope_id}' is classified "
                        "as high risk and is not allowed by "
                        "the current API policy."
                    ),
                )

            definitions.append(
                definition
            )

        required_definitions = [
            definition
            for definition
            in self._definitions
            if definition.required
        ]

        assigned_ids = set(
            scope_ids
        )

        for definition in required_definitions:
            if definition.id not in assigned_ids:
                definitions.append(
                    definition
                )

        return tuple(
            definitions
        )


DEFAULT_API_SCOPE_CATALOG = (
    ApiScopeCatalog()
)


# ============================================================
# Audit Contract
# ============================================================

AuditWriter = Callable[
    ...,
    Awaitable[None],
]


# ============================================================
# API Defaults Service
# ============================================================


class ApiDefaultsService:
    """Domain service for versioned API defaults."""

    def __init__(
        self,
        settings_service: SettingsService,
    ) -> None:
        self._settings_service = settings_service


    async def get(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        correlation_id: str | None = None,
    ) -> ApiDefaultsResponse:
        document = (
            await self._settings_service.get_or_create(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=API_DEFAULTS_NAMESPACE,
                defaults=DEFAULT_API_DEFAULTS,
                correlation_id=correlation_id,
            )
        )

        return self._document_to_response(
            document
        )


    async def update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        expected_version: int,
        settings: ApiDefaults,
        correlation_id: str | None = None,
    ) -> ApiDefaultsResponse:
        normalized = self._normalize(
            settings
        )

        document = (
            await self._settings_service.update(
                tenant_id=tenant_id,
                actor_id=actor_id,
                namespace=API_DEFAULTS_NAMESPACE,
                expected_version=expected_version,
                settings=normalized,
                correlation_id=correlation_id,
            )
        )

        return self._document_to_response(
            document
        )


    @staticmethod
    def _normalize(
        settings: ApiDefaults,
    ) -> ApiDefaults:
        payload = settings.model_dump(
            mode="json"
        )

        try:
            return ApiDefaults.model_validate(
                payload
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="api.defaults",
                message=(
                    "Normalized API defaults failed "
                    "validation."
                ),
                code="API_DEFAULTS_INVALID",
            ) from error


    @staticmethod
    def _document_to_response(
        document: SettingsDocument,
    ) -> ApiDefaultsResponse:
        try:
            settings = ApiDefaults.model_validate(
                document.document
            )

        except ValidationError as error:
            raise SettingsValidationError(
                field="api.defaults",
                message=(
                    "Stored API defaults are not valid "
                    "under the current schema."
                ),
                code=(
                    "API_DEFAULTS_STORAGE_INVALID"
                ),
            ) from error

        return ApiDefaultsResponse(
            namespace=API_DEFAULTS_NAMESPACE,
            version=document.version,
            settings=settings,
            updated_at=document.updated_at,
            updated_by=document.updated_by,
        )


# ============================================================
# API Client Service
# ============================================================


class ApiClientSettingsService:
    """
    Application service for API clients and credentials.
    """

    def __init__(
        self,
        *,
        session: AsyncSession,
        repository: ApiClientRepository,
        settings_service: SettingsService,
        credential_manager:
            ApiCredentialManager,
        scope_catalog:
            ApiScopeCatalog | None = None,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self._session = session
        self._repository = repository

        self._defaults_service = (
            ApiDefaultsService(
                settings_service
            )
        )

        self._credential_manager = (
            credential_manager
        )

        self._scope_catalog = (
            scope_catalog
            or DEFAULT_API_SCOPE_CATALOG
        )

        self._audit_writer = audit_writer


    # ========================================================
    # Scope Catalog
    # ========================================================

    def list_scopes(
        self,
    ) -> list[
        ApiClientScope
    ]:
        """Return the server-owned API scope catalog."""

        return [
            ApiClientScope(
                id=definition.id,
                name=definition.name,
                description=(
                    definition.description
                ),
                access=definition.access,
                risk=definition.risk,
                granted=False,
                required=definition.required,
            )
            for definition
            in self._scope_catalog
            .list_definitions()
        ]


    # ========================================================
    # Client Read
    # ========================================================

    async def get_client(
        self,
        *,
        tenant_id: UUID,
        client_id: UUID,
    ) -> ApiClientResponse:
        record = await self._repository.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        return ApiClientResponse(
            client=self._client_to_schema(
                record
            )
        )


    async def list_clients(
        self,
        *,
        tenant_id: UUID,
        limit: int = 50,
        offset: int = 0,
        state: str | None = None,
        client_type: str | None = None,
        environment: str | None = None,
    ) -> ApiClientListResponse:
        self._validate_pagination(
            limit=limit,
            offset=offset,
        )

        page = await self._repository.list_clients(
            tenant_id=tenant_id,
            limit=limit,
            offset=offset,
            state=state,
            client_type=client_type,
            environment=environment,
        )

        return self._page_to_schema(
            page
        )


    async def get_summary(
        self,
        *,
        tenant_id: UUID,
        limit: int = 100,
    ) -> ApiClientSummaryResponse:
        """
        Return aggregate posture plus a bounded client list.
        """

        posture = await self._repository.get_posture(
            tenant_id=tenant_id
        )

        page = await self._repository.list_clients(
            tenant_id=tenant_id,
            limit=min(
                max(limit, 1),
                500,
            ),
            offset=0,
        )

        return ApiClientSummaryResponse(
            api=ApiClientSummary(
                active_clients=(
                    posture.active_clients
                ),
                disabled_clients=(
                    posture.disabled_clients
                ),
                revoked_clients=(
                    posture.revoked_clients
                ),
                rotation_required=(
                    posture.rotation_required
                ),
                requests_24h=(
                    posture.requests_24h
                ),
                denied_24h=(
                    posture.denied_24h
                ),
                clients=[
                    self._client_to_schema(
                        record
                    )
                    for record in page.items
                ],
            )
        )


    # ========================================================
    # Client Create
    # ========================================================

    async def create_client(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        request: CreateApiClientRequest,
        correlation_id: str,
    ) -> ApiClientIssuedResponse:
        """
        Create an API client and optionally issue a one-time
        credential.

        Reusable credentials are generated by the backend.
        """

        defaults_response = (
            await self._defaults_service.get(
                tenant_id=tenant_id,
                actor_id=actor_id,
                correlation_id=correlation_id,
            )
        )

        defaults = defaults_response.settings

        if not defaults.enabled:
            raise SettingsOperationNotAllowedError(
                operation="api-client.create",
                reason=(
                    "API access is disabled by the "
                    "current API defaults."
                ),
            )

        self._validate_owner_policy(
            request=request,
            defaults=defaults,
        )

        scope_definitions = (
            self._scope_catalog.require_scopes(
                request.scope_ids,
                allow_high_risk=(
                    defaults.allow_high_risk_scopes
                ),
            )
        )

        rate_limit = (
            request.rate_limit
            or self._default_rate_limit(
                defaults
            )
        )

        lifetime_days = (
            request.credential_lifetime_days
            if request.credential_lifetime_days
            is not None
            else (
                defaults
                .default_credential_lifetime_days
            )
        )

        should_issue_secret = (
            request.credential_type
            in {
                "api-key",
                "client-secret",
            }
        )

        if (
            defaults.require_expiration
            and should_issue_secret
            and lifetime_days is None
        ):
            raise SettingsValidationError(
                field=(
                    "credential_lifetime_days"
                ),
                message=(
                    "Reusable API credentials require "
                    "an expiration period."
                ),
                code=(
                    "API_CREDENTIAL_EXPIRATION_REQUIRED"
                ),
            )

        client_id = uuid4()

        generated: GeneratedApiCredential | None = None

        if should_issue_secret:
            generated = (
                self._credential_manager.generate(
                    lifetime_days=(
                        lifetime_days
                    )
                )
            )

        try:
            client = await self._repository.create_client(
                client_id=client_id,
                tenant_id=tenant_id,
                actor_id=actor_id,
                name=request.name,
                description=request.description,
                client_type=request.type,
                state="active",
                owner=request.owner,
                owner_team=request.owner_team,
                environment=request.environment,
                audience=request.audience,
                requests_per_minute=(
                    rate_limit
                    .requests_per_minute
                ),
                requests_per_hour=(
                    rate_limit
                    .requests_per_hour
                ),
                burst=rate_limit.burst,
                concurrent_requests=(
                    rate_limit
                    .concurrent_requests
                ),
                scopes=(
                    self._scope_definitions_for_storage(
                        scope_definitions
                    )
                ),
                managed=(
                    request.type
                    in {
                        "managed-identity",
                        "federated",
                    }
                ),
                read_only=False,
            )

            if generated is not None:
                await self._repository.create_credential(
                    credential_id=(
                        generated.credential_id
                    ),
                    tenant_id=tenant_id,
                    client_id=client_id,
                    actor_id=actor_id,
                    credential_type=(
                        request.credential_type
                    ),
                    state="current",
                    secret_prefix=(
                        generated.prefix
                    ),
                    secret_hash=(
                        generated.secret_hash
                    ),
                    fingerprint=(
                        generated.fingerprint
                    ),
                    expires_at=(
                        generated.expires_at
                    ),
                    managed=False,
                )

            elif request.credential_type in {
                "managed-identity",
                "federated",
            }:
                await self._repository.create_credential(
                    credential_id=uuid4(),
                    tenant_id=tenant_id,
                    client_id=client_id,
                    actor_id=actor_id,
                    credential_type=(
                        request.credential_type
                    ),
                    state="not-required",
                    secret_prefix=None,
                    secret_hash=None,
                    fingerprint=None,
                    expires_at=None,
                    managed=True,
                )

            client = await self._repository.require_client(
                tenant_id=tenant_id,
                client_id=client_id,
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="api-client.created",
                resource_id=str(client_id),
                correlation_id=correlation_id,
                payload={
                    "client_type":
                        request.type,

                    "environment":
                        request.environment,

                    "scope_ids":
                        [
                            definition.id
                            for definition
                            in scope_definitions
                        ],

                    "credential_type":
                        request.credential_type,

                    "credential_issued":
                        generated is not None,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        issued_credential = None

        if generated is not None:
            issued_credential = (
                self._issued_credential_schema(
                    generated
                )
            )

        return ApiClientIssuedResponse(
            client=self._client_to_schema(
                client
            ),
            credential=issued_credential,
        )


    # ========================================================
    # Client Update
    # ========================================================

    async def update_client(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        client_id: UUID,
        request: UpdateApiClientRequest,
        correlation_id: str,
    ) -> ApiClientResponse:
        existing = await self._repository.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        defaults_response = (
            await self._defaults_service.get(
                tenant_id=tenant_id,
                actor_id=actor_id,
                correlation_id=correlation_id,
            )
        )

        defaults = defaults_response.settings

        scope_records = None

        if request.scope_ids is not None:
            definitions = (
                self._scope_catalog.require_scopes(
                    request.scope_ids,
                    allow_high_risk=(
                        defaults
                        .allow_high_risk_scopes
                    ),
                )
            )

            scope_records = (
                self._scope_definitions_for_storage(
                    definitions
                )
            )

        values = request.model_dump(
            mode="python",
            exclude_unset=True,
            exclude={
                "expected_version",
                "scope_ids",
                "rate_limit",
            },
        )

        if request.rate_limit is not None:
            values.update(
                {
                    "requests_per_minute":
                        request.rate_limit
                        .requests_per_minute,

                    "requests_per_hour":
                        request.rate_limit
                        .requests_per_hour,

                    "burst":
                        request.rate_limit
                        .burst,

                    "concurrent_requests":
                        request.rate_limit
                        .concurrent_requests,
                }
            )

        if defaults.require_owner:
            next_owner = values.get(
                "owner",
                existing.owner,
            )

            next_owner_team = values.get(
                "owner_team",
                existing.owner_team,
            )

            if (
                not next_owner
                and not next_owner_team
            ):
                raise SettingsValidationError(
                    field="owner",
                    message=(
                        "The current API policy requires "
                        "an owner or owner team."
                    ),
                    code=(
                        "API_CLIENT_OWNER_REQUIRED"
                    ),
                )

        try:
            updated = await self._repository.update_client(
                tenant_id=tenant_id,
                client_id=client_id,
                expected_version=(
                    request.expected_version
                ),
                actor_id=actor_id,
                values=values,
                scopes=scope_records,
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="api-client.updated",
                resource_id=str(client_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,

                    "changed_fields":
                        sorted(
                            set(values)
                            | (
                                {"scopes"}
                                if request.scope_ids
                                is not None
                                else set()
                            )
                        ),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return ApiClientResponse(
            client=self._client_to_schema(
                updated
            )
        )


    # ========================================================
    # Credential Rotation
    # ========================================================

    async def rotate_credential(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        client_id: UUID,
        request: RotateApiClientCredentialRequest,
        correlation_id: str,
    ) -> ApiClientIssuedResponse:
        """
        Issue a replacement credential and optionally retain
        old credentials for a bounded overlap window.
        """

        client = (
            await self._repository
            .get_client_for_update(
                tenant_id=tenant_id,
                client_id=client_id,
            )
        )

        if client is None:
            from ..exceptions import SettingsNotFoundError

            raise SettingsNotFoundError(
                namespace=(
                    f"api-client:{client_id}"
                )
            )

        if client.version != (
            request.expected_client_version
        ):
            from ..exceptions import SettingsVersionConflictError

            raise SettingsVersionConflictError(
                namespace=(
                    f"api-client:{client_id}"
                ),
                expected_version=(
                    request
                    .expected_client_version
                ),
                current_version=client.version,
            )

        if client.state != "active":
            raise SettingsOperationNotAllowedError(
                operation=(
                    "api-client.credential.rotate"
                ),
                reason=(
                    "Only active API clients may rotate "
                    "credentials."
                ),
            )

        credential_type = (
            request.credential_type
            or self._current_reusable_credential_type(
                client
            )
        )

        if credential_type not in {
            "api-key",
            "client-secret",
        }:
            raise SettingsOperationNotAllowedError(
                operation=(
                    "api-client.credential.rotate"
                ),
                reason=(
                    "Managed and federated identities "
                    "do not issue reusable local secrets."
                ),
            )

        defaults_response = (
            await self._defaults_service.get(
                tenant_id=tenant_id,
                actor_id=actor_id,
                correlation_id=correlation_id,
            )
        )

        defaults = defaults_response.settings

        lifetime_days = (
            request.credential_lifetime_days
            if request.credential_lifetime_days
            is not None
            else (
                defaults
                .default_credential_lifetime_days
            )
        )

        generated = self._credential_manager.generate(
            lifetime_days=lifetime_days
        )

        now = datetime.now(
            UTC
        )

        overlap_end = (
            now
            + timedelta(
                minutes=(
                    request.overlap_minutes
                )
            )
        )

        try:
            if request.overlap_minutes > 0:
                await self._repository.mark_credentials_rotating(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    overlap_ends_at=overlap_end,
                )

            else:
                await self._repository.revoke_client_credentials(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    actor_id=actor_id,
                    revoked_at=now,
                )

            await self._repository.create_credential(
                credential_id=(
                    generated.credential_id
                ),
                tenant_id=tenant_id,
                client_id=client_id,
                actor_id=actor_id,
                credential_type=credential_type,
                state="current",
                secret_prefix=generated.prefix,
                secret_hash=generated.secret_hash,
                fingerprint=generated.fingerprint,
                expires_at=generated.expires_at,
                managed=False,
            )

            updated = (
                await self._repository
                .mark_rotation_required(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    required=False,
                    actor_id=actor_id,
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "api-client.credential.rotated"
                ),
                resource_id=str(client_id),
                correlation_id=correlation_id,
                payload={
                    "credential_type":
                        credential_type,

                    "credential_id":
                        str(
                            generated.credential_id
                        ),

                    "overlap_minutes":
                        request.overlap_minutes,

                    "expires_at":
                        (
                            generated.expires_at
                            .isoformat()
                            if generated.expires_at
                            is not None
                            else None
                        ),

                    "reason_provided":
                        bool(request.reason),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return ApiClientIssuedResponse(
            client=self._client_to_schema(
                updated
            ),
            credential=(
                self._issued_credential_schema(
                    generated
                )
            ),
        )


    # ========================================================
    # Client Enable / Disable
    # ========================================================

    async def set_client_enabled(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        client_id: UUID,
        expected_version: int,
        enabled: bool,
        correlation_id: str,
    ) -> ApiClientResponse:
        existing = await self._repository.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        if existing.state == "revoked":
            raise SettingsOperationNotAllowedError(
                operation=(
                    "api-client.state.update"
                ),
                reason=(
                    "A revoked API client cannot be "
                    "enabled or disabled."
                ),
            )

        next_state = (
            "active"
            if enabled
            else "disabled"
        )

        try:
            updated = (
                await self._repository.set_client_state(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    expected_version=(
                        expected_version
                    ),
                    actor_id=actor_id,
                    state=next_state,
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type=(
                    "api-client.enabled"
                    if enabled
                    else "api-client.disabled"
                ),
                resource_id=str(client_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        updated.version,
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return ApiClientResponse(
            client=self._client_to_schema(
                updated
            )
        )


    # ========================================================
    # Client Revoke
    # ========================================================

    async def revoke_client(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        client_id: UUID,
        expected_version: int,
        reason: str | None,
        correlation_id: str,
    ) -> RevokeApiClientResponse:
        """
        Revoke the client and all of its credentials.

        Revocation is terminal through this Settings API.
        """

        existing = await self._repository.require_client(
            tenant_id=tenant_id,
            client_id=client_id,
        )

        if existing.state == "revoked":
            raise SettingsOperationNotAllowedError(
                operation="api-client.revoke",
                reason=(
                    "The API client is already revoked."
                ),
            )

        try:
            credentials_revoked = (
                await self._repository
                .revoke_client_credentials(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    actor_id=actor_id,
                )
            )

            revoked = (
                await self._repository.set_client_state(
                    tenant_id=tenant_id,
                    client_id=client_id,
                    expected_version=(
                        expected_version
                    ),
                    actor_id=actor_id,
                    state="revoked",
                )
            )

            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="api-client.revoked",
                resource_id=str(client_id),
                correlation_id=correlation_id,
                payload={
                    "previous_version":
                        existing.version,

                    "new_version":
                        revoked.version,

                    "credentials_revoked":
                        credentials_revoked,

                    "reason_provided":
                        bool(reason),
                },
            )

            await self._session.commit()

        except Exception:
            await self._session.rollback()
            raise

        return RevokeApiClientResponse(
            client=self._client_to_schema(
                revoked
            ),
            revoked=True,
            credentials_revoked=(
                credentials_revoked
            ),
            correlation_id=correlation_id,
        )


    # ========================================================
    # Validation
    # ========================================================

    @staticmethod
    def _validate_pagination(
        *,
        limit: int,
        offset: int,
    ) -> None:
        if limit < 1 or limit > 500:
            raise SettingsValidationError(
                field="limit",
                message=(
                    "Limit must be between 1 and 500."
                ),
                code="API_CLIENT_LIMIT_INVALID",
            )

        if offset < 0:
            raise SettingsValidationError(
                field="offset",
                message=(
                    "Offset must not be negative."
                ),
                code="API_CLIENT_OFFSET_INVALID",
            )


    @staticmethod
    def _validate_owner_policy(
        *,
        request: CreateApiClientRequest,
        defaults: ApiDefaults,
    ) -> None:
        if (
            defaults.require_owner
            and not request.owner
            and not request.owner_team
        ):
            raise SettingsValidationError(
                field="owner",
                message=(
                    "The current API policy requires an "
                    "owner or owner team."
                ),
                code="API_CLIENT_OWNER_REQUIRED",
            )


    @staticmethod
    def _default_rate_limit(
        defaults: ApiDefaults,
    ) -> ApiClientRateLimit:
        return ApiClientRateLimit(
            requests_per_minute=(
                defaults
                .default_requests_per_minute
            ),
            requests_per_hour=(
                defaults
                .default_requests_per_hour
            ),
            burst=defaults.default_burst,
            concurrent_requests=(
                defaults
                .default_concurrent_requests
            ),
        )


    @staticmethod
    def _current_reusable_credential_type(
        client: ApiClientRecordData,
    ) -> str:
        for credential in client.credentials:
            if (
                credential.state
                in {
                    "current",
                    "expiring",
                    "rotating",
                }
                and credential.type
                in {
                    "api-key",
                    "client-secret",
                }
            ):
                return credential.type

        raise SettingsOperationNotAllowedError(
            operation=(
                "api-client.credential.rotate"
            ),
            reason=(
                "The API client has no reusable "
                "credential to rotate."
            ),
        )


    # ========================================================
    # Scope Conversion
    # ========================================================

    @staticmethod
    def _scope_definitions_for_storage(
        definitions: tuple[
            ApiScopeDefinition,
            ...,
        ],
    ) -> list[
        dict[str, Any]
    ]:
        return [
            {
                "scope_id":
                    definition.id,

                "name":
                    definition.name,

                "description":
                    definition.description,

                "access":
                    definition.access,

                "risk":
                    definition.risk,

                "granted":
                    True,

                "required":
                    definition.required,
            }
            for definition
            in definitions
        ]


    # ========================================================
    # Browser Schema Conversion
    # ========================================================

    @staticmethod
    def _scope_to_schema(
        record: ApiClientScopeRecord,
    ) -> ApiClientScope:
        return ApiClientScope(
            id=record.scope_id,
            name=record.name,
            description=record.description,
            access=record.access,
            risk=record.risk,
            granted=record.granted,
            required=record.required,
        )


    @staticmethod
    def _credential_to_schema(
        record: ApiClientCredentialRecord,
    ) -> ApiClientCredential:
        """
        Convert internal credential metadata to a browser-safe
        schema.

        secret_hash is deliberately omitted.
        """

        return ApiClientCredential(
            id=record.id,
            type=record.type,
            state=record.state,
            prefix=record.secret_prefix,
            fingerprint=record.fingerprint,
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            expires_at=record.expires_at,
            last_used_at=record.last_used_at,
            revoked_at=record.revoked_at,
            revoked_by=record.revoked_by,
            rotation_overlap_ends_at=(
                record
                .rotation_overlap_ends_at
            ),
            managed=record.managed,
        )


    @classmethod
    def _client_to_schema(
        cls,
        record: ApiClientRecordData,
    ) -> ApiClientRecord:
        credentials = [
            cls._credential_to_schema(
                credential
            )
            for credential
            in record.credentials
        ]

        active_expirations = [
            credential.expires_at
            for credential
            in record.credentials
            if (
                credential.state
                in {
                    "current",
                    "expiring",
                    "rotating",
                }
                and credential.expires_at
                is not None
            )
        ]

        credential_expires_at = (
            min(active_expirations)
            if active_expirations
            else None
        )

        return ApiClientRecord(
            id=record.id,
            name=record.name,
            description=record.description,
            type=record.type,
            state=record.state,
            owner=record.owner,
            owner_team=record.owner_team,
            environment=record.environment,
            audience=record.audience,
            scopes=[
                cls._scope_to_schema(
                    scope
                )
                for scope
                in record.scopes
            ],
            rate_limit=ApiClientRateLimit(
                requests_per_minute=(
                    record
                    .requests_per_minute
                ),
                requests_per_hour=(
                    record
                    .requests_per_hour
                ),
                burst=record.burst,
                concurrent_requests=(
                    record
                    .concurrent_requests
                ),
            ),
            credentials=credentials,
            requests_24h=record.requests_24h,
            denied_24h=record.denied_24h,
            last_used_at=record.last_used_at,
            rotation_required=(
                record.rotation_required
            ),
            credential_expires_at=(
                credential_expires_at
            ),
            managed=record.managed,
            read_only=record.read_only,
            version=record.version,
            created_at=record.created_at,
            created_by=record.created_by,
            updated_at=record.updated_at,
            updated_by=record.updated_by,
        )


    @classmethod
    def _page_to_schema(
        cls,
        page: ApiClientPage,
    ) -> ApiClientListResponse:
        return ApiClientListResponse(
            items=[
                cls._client_to_schema(
                    record
                )
                for record in page.items
            ],
            pagination=SettingsPagination(
                limit=page.limit,
                offset=page.offset,
                total=page.total,
            ),
        )


    @staticmethod
    def _issued_credential_schema(
        generated: GeneratedApiCredential,
    ) -> IssuedApiCredential:
        return IssuedApiCredential(
            value=generated.value,
            metadata=OneTimeSecretMetadata(
                credential_id=str(
                    generated.credential_id
                ),
                fingerprint=(
                    generated.fingerprint
                ),
                version="1",
                created_at=generated.created_at,
                expires_at=generated.expires_at,
                displayed_once=True,
            ),
        )


    # ========================================================
    # Audit
    # ========================================================

    async def _write_audit(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        event_type: str,
        resource_id: str,
        correlation_id: str,
        payload: dict[str, Any],
    ) -> None:
        """
        Enqueue a non-secret audit event in the active SQL
        transaction.

        Never place generated.value, secret_hash, or a full
        bearer credential in payload.
        """

        if self._audit_writer is None:
            return

        await self._audit_writer(
            session=self._session,
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type=event_type,
            resource_type="api-client",
            resource_id=resource_id,
            correlation_id=correlation_id,
            payload=dict(
                payload
            ),
        )
