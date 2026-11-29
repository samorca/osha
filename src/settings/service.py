"""
Application service for document-backed OSHA Settings.

Responsibilities:

- validate document namespaces
- initialize Settings defaults
- retrieve authoritative configuration
- perform optimistic-concurrency updates
- calculate non-secret changed-field metadata
- coordinate Settings mutations and audit/outbox writes
- own transaction commit / rollback boundaries

The repository deliberately does not commit. This service
does so only after all required writes for the operation have
succeeded.
"""

from __future__ import annotations

from collections.abc import Awaitable
from collections.abc import Callable
from typing import Any
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy.ext.asyncio import AsyncSession

from .exceptions import SettingsNotFoundError
from .exceptions import SettingsValidationError
from .models import SETTINGS_DOCUMENT_NAMESPACES
from .repository import SettingsDocument
from .repository import SettingsRepository


# ============================================================
# Types
# ============================================================

AuditWriter = Callable[
    ...,
    Awaitable[None],
]


# ============================================================
# Sensitive Metadata
# ============================================================

#
# These names are deliberately normalized to lowercase.
#
# Settings document changes should generally contain no
# secret values at all. This list provides a second line of
# defense when constructing audit metadata.
#
SENSITIVE_FIELD_NAMES = frozenset(
    {
        "password",
        "password_hash",
        "secret",
        "secret_value",
        "client_secret",
        "api_key",
        "api_key_value",
        "access_token",
        "refresh_token",
        "bearer_token",
        "token",
        "private_key",
        "private_key_pem",
        "signing_secret",
        "credential",
        "credential_value",
        "connection_string",
        "recovery_code",
        "recovery_codes",
        "mfa_seed",
    }
)


# ============================================================
# Settings Service
# ============================================================


class SettingsService:
    """
    Application service for versioned document Settings.

    Parameters
    ----------
    session:
        Request-scoped SQLAlchemy AsyncSession.

    repository:
        Settings persistence repository.

    audit_writer:
        Optional async callback used to enqueue an audit or
        outbox event in the SAME database transaction.

        The callback is expected to accept keyword arguments:

            session
            tenant_id
            actor_id
            event_type
            resource_type
            resource_id
            correlation_id
            payload

        A concrete audit adapter can be injected later through
        settings/dependencies.py.
    """

    def __init__(
        self,
        *,
        session: AsyncSession,
        repository: SettingsRepository,
        audit_writer: AuditWriter | None = None,
    ) -> None:
        self._session = session
        self._repository = repository
        self._audit_writer = audit_writer


    # ========================================================
    # Read
    # ========================================================

    async def get(
        self,
        *,
        tenant_id: UUID,
        namespace: str,
    ) -> SettingsDocument:
        """
        Return an initialized Settings document.

        Raises SettingsNotFoundError if the namespace does not
        yet exist for the tenant.
        """

        self._validate_namespace(
            namespace
        )


        document = await self._repository.get(
            tenant_id=tenant_id,
            namespace=namespace,
        )


        if document is None:
            raise SettingsNotFoundError(
                namespace
            )


        return document


    async def get_or_create(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        namespace: str,
        defaults: BaseModel,
        correlation_id: str | None = None,
    ) -> SettingsDocument:
        """
        Return an existing Settings document or initialize it
        from validated Pydantic defaults.

        Namespace initialization is committed here.

        An initialization audit event is emitted only when the
        service can determine that the document did not exist
        before this operation.
        """

        self._validate_namespace(
            namespace
        )


        existing = await self._repository.get(
            tenant_id=tenant_id,
            namespace=namespace,
        )


        if existing is not None:
            return existing


        try:
            created = await self._repository.get_or_create(
                tenant_id=tenant_id,
                namespace=namespace,
                defaults=self._model_document(
                    defaults
                ),
                actor_id=actor_id,
            )


            #
            # If another transaction won the initialization
            # race, get_or_create() can return that document.
            #
            # Only emit initialization audit metadata when the
            # actor associated with the returned version-1
            # record is this request's actor. The database
            # audit/outbox architecture can make this even
            # stronger later by moving initialization into one
            # INSERT ... ON CONFLICT transaction.
            #
            if (
                created.version == 1
                and created.updated_by == actor_id
            ):
                await self._write_audit(
                    tenant_id=tenant_id,
                    actor_id=actor_id,
                    event_type=(
                        "settings.initialized"
                    ),
                    resource_id=namespace,
                    correlation_id=correlation_id,
                    payload={
                        "namespace": namespace,
                        "version": created.version,
                    },
                )


            await self._session.commit()


            return created

        except Exception:
            await self._session.rollback()
            raise


    # ========================================================
    # Update
    # ========================================================

    async def update(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        namespace: str,
        expected_version: int,
        settings: BaseModel,
        correlation_id: str | None = None,
    ) -> SettingsDocument:
        """
        Persist a validated Settings document using optimistic
        concurrency.

        The update and audit/outbox write occur in the same
        transaction.

        Raises
        ------
        SettingsNotFoundError
            Namespace has not been initialized.

        SettingsVersionConflictError
            Raised by SettingsRepository when expected_version
            is stale.
        """

        self._validate_namespace(
            namespace
        )

        self._validate_expected_version(
            expected_version
        )


        previous = await self._repository.get(
            tenant_id=tenant_id,
            namespace=namespace,
        )


        if previous is None:
            raise SettingsNotFoundError(
                namespace
            )


        next_document = self._model_document(
            settings
        )


        changed_fields = self._changed_fields(
            previous.document,
            next_document,
        )


        #
        # Avoid creating a new version when the normalized
        # authoritative document has not changed.
        #
        if not changed_fields:
            return previous


        try:
            updated = await self._repository.update(
                tenant_id=tenant_id,
                namespace=namespace,
                expected_version=expected_version,
                document=next_document,
                actor_id=actor_id,
            )


            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="settings.updated",
                resource_id=namespace,
                correlation_id=correlation_id,
                payload={
                    "namespace":
                        namespace,

                    "previous_version":
                        previous.version,

                    "new_version":
                        updated.version,

                    "changed_fields":
                        changed_fields,
                },
            )


            await self._session.commit()


            return updated

        except Exception:
            await self._session.rollback()
            raise


    # ========================================================
    # Reset
    # ========================================================

    async def reset(
        self,
        *,
        tenant_id: UUID,
        actor_id: UUID,
        namespace: str,
        expected_version: int,
        defaults: BaseModel,
        correlation_id: str | None = None,
    ) -> SettingsDocument:
        """
        Reset one document-backed Settings namespace to its
        server-approved defaults.

        Intended for controlled operations such as Advanced
        Settings reset.

        Authorization and destructive confirmation belong in
        the router/application authorization layer. This
        service still performs version validation and atomic
        persistence/audit coordination.
        """

        self._validate_namespace(
            namespace
        )

        self._validate_expected_version(
            expected_version
        )


        previous = await self._repository.get(
            tenant_id=tenant_id,
            namespace=namespace,
        )


        if previous is None:
            raise SettingsNotFoundError(
                namespace
            )


        next_document = self._model_document(
            defaults
        )


        changed_fields = self._changed_fields(
            previous.document,
            next_document,
        )


        if not changed_fields:
            return previous


        try:
            updated = await self._repository.update(
                tenant_id=tenant_id,
                namespace=namespace,
                expected_version=expected_version,
                document=next_document,
                actor_id=actor_id,
            )


            await self._write_audit(
                tenant_id=tenant_id,
                actor_id=actor_id,
                event_type="settings.reset",
                resource_id=namespace,
                correlation_id=correlation_id,
                payload={
                    "namespace":
                        namespace,

                    "previous_version":
                        previous.version,

                    "new_version":
                        updated.version,

                    "changed_fields":
                        changed_fields,
                },
            )


            await self._session.commit()


            return updated

        except Exception:
            await self._session.rollback()
            raise


    # ========================================================
    # Change Detection
    # ========================================================

    @classmethod
    def _changed_fields(
        cls,
        previous: dict[str, Any],
        current: dict[str, Any],
    ) -> list[str]:
        """
        Return changed top-level field names only.

        Values are deliberately omitted from the audit
        metadata.

        Sensitive-looking fields are represented as
        "[sensitive-field]" rather than exposing their names
        when that could itself reveal configuration details.

        Domain-specific services can later provide a richer
        safe recursive diff where appropriate.
        """

        keys = (
            set(previous.keys())
            | set(current.keys())
        )


        changed: set[str] = set()


        for key in keys:
            if (
                previous.get(key)
                == current.get(key)
            ):
                continue


            normalized = (
                key.strip()
                .lower()
            )


            if (
                normalized
                in SENSITIVE_FIELD_NAMES
            ):
                changed.add(
                    "[sensitive-field]"
                )

            else:
                changed.add(
                    key
                )


        return sorted(
            changed
        )


    # ========================================================
    # Serialization
    # ========================================================

    @staticmethod
    def _model_document(
        model: BaseModel,
    ) -> dict[str, Any]:
        """
        Convert a validated Pydantic model to JSON-compatible
        data suitable for PostgreSQL JSONB.

        mode="json" converts UUIDs, datetimes, enums, and
        similar values into JSON-compatible representations.
        """

        document = model.model_dump(
            mode="json",
            exclude_none=False,
        )


        if not isinstance(
            document,
            dict,
        ):
            raise SettingsValidationError(
                field="settings",
                message=(
                    "Settings document must serialize "
                    "to a JSON object."
                ),
            )


        return document


    # ========================================================
    # Validation
    # ========================================================

    @staticmethod
    def _validate_namespace(
        namespace: str,
    ) -> None:
        """
        Reject unknown document namespaces.

        Resource-oriented modules such as integrations,
        clients, rules, and webhooks do not belong in the
        settings_documents table.
        """

        if (
            namespace
            not in SETTINGS_DOCUMENT_NAMESPACES
        ):
            raise SettingsValidationError(
                field="namespace",
                message=(
                    "Unsupported Settings document "
                    f"namespace '{namespace}'."
                ),
                code=(
                    "SETTINGS_NAMESPACE_INVALID"
                ),
            )


    @staticmethod
    def _validate_expected_version(
        expected_version: int,
    ) -> None:
        if (
            isinstance(
                expected_version,
                bool,
            )
            or not isinstance(
                expected_version,
                int,
            )
            or expected_version < 1
        ):
            raise SettingsValidationError(
                field="expected_version",
                message=(
                    "Expected Settings version must "
                    "be a positive integer."
                ),
                code=(
                    "SETTINGS_VERSION_INVALID"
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
        correlation_id: str | None,
        payload: dict[str, Any],
    ) -> None:
        """
        Enqueue an audit event in the current transaction.

        No secret values should ever be passed in payload.

        When no audit adapter is configured, this method is a
        no-op so the Settings foundation can be implemented
        before the audit outbox adapter is connected.

        In production, configure audit_writer rather than
        relying on the no-op behavior.
        """

        if self._audit_writer is None:
            return


        await self._audit_writer(
            session=self._session,
            tenant_id=tenant_id,
            actor_id=actor_id,
            event_type=event_type,
            resource_type="settings",
            resource_id=resource_id,
            correlation_id=(
                correlation_id
                or "unknown"
            ),
            payload=dict(
                payload
            ),
        )
