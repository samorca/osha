"""
Exceptions for the OSHA Settings subsystem.

These exceptions are domain-level errors. They should be
translated into HTTP responses by the FastAPI exception
handlers rather than returning HTTP responses directly from
repositories or services.
"""

from __future__ import annotations


class SettingsError(Exception):
    """Base exception for all Settings domain errors."""


class SettingsNotFoundError(SettingsError):
    """Raised when a requested settings namespace does not exist."""

    def __init__(
        self,
        namespace: str,
    ) -> None:
        self.namespace = namespace

        super().__init__(
            f"Settings namespace '{namespace}' was not found."
        )


class SettingsVersionConflictError(SettingsError):
    """
    Raised when optimistic concurrency validation fails.

    Example:
        Client loaded version 7.
        Another administrator saved version 8.
        Client attempts to save using expected version 7.

        The update must be rejected instead of silently
        overwriting version 8.
    """

    def __init__(
        self,
        namespace: str,
        expected_version: int,
        current_version: int | None = None,
    ) -> None:
        self.namespace = namespace
        self.expected_version = expected_version
        self.current_version = current_version

        if current_version is None:
            message = (
                f"Settings namespace '{namespace}' changed "
                "after it was loaded."
            )
        else:
            message = (
                f"Settings namespace '{namespace}' changed "
                "after it was loaded. "
                f"Expected version {expected_version}, "
                f"but the current version is {current_version}."
            )

        super().__init__(message)


class SettingsValidationError(SettingsError):
    """
    Raised for domain validation failures that cannot be
    represented by Pydantic field validation alone.
    """

    def __init__(
        self,
        field: str,
        message: str,
        *,
        code: str = "SETTINGS_VALIDATION_ERROR",
    ) -> None:
        self.field = field
        self.message = message
        self.code = code

        super().__init__(message)


class SettingsPermissionError(SettingsError):
    """
    Raised when an authenticated actor does not hold a
    permission required by a Settings operation.

    Authentication itself should normally be handled by the
    application's authentication layer.
    """

    def __init__(
        self,
        permission: str,
    ) -> None:
        self.permission = permission

        super().__init__(
            f"Permission '{permission}' is required."
        )


class SettingsImmutableFieldError(SettingsValidationError):
    """
    Raised when a client attempts to modify a server-owned
    or immutable settings field.

    Examples:
        - tenant_id
        - organization_id
        - credential identifiers controlled by the server
    """

    def __init__(
        self,
        field: str,
    ) -> None:
        super().__init__(
            field=field,
            message=(
                f"Settings field '{field}' is immutable."
            ),
            code="SETTINGS_IMMUTABLE_FIELD",
        )


class SettingsReferenceError(SettingsValidationError):
    """
    Raised when one Settings resource references another
    resource that does not exist or is not valid in the
    current tenant.

    Examples:
        environment.owner_team_id -> unknown team
        environment.region_ids -> unknown region
        notification rule -> unknown channel
    """

    def __init__(
        self,
        field: str,
        reference: str,
    ) -> None:
        self.reference = reference

        super().__init__(
            field=field,
            message=(
                f"Settings field '{field}' references "
                f"unknown resource '{reference}'."
            ),
            code="SETTINGS_REFERENCE_ERROR",
        )


class SettingsOperationNotAllowedError(SettingsError):
    """
    Raised when an operation is valid in principle but is
    prohibited by current resource or policy state.

    Examples:
        - disabling a mandatory data-protection rule
        - revoking an already revoked credential
        - enabling fail-open behavior where policy forbids it
    """

    def __init__(
        self,
        operation: str,
        reason: str,
    ) -> None:
        self.operation = operation
        self.reason = reason

        super().__init__(
            f"Settings operation '{operation}' is not allowed: "
            f"{reason}"
        )


class SettingsCredentialError(SettingsError):
    """
    Base exception for Settings credential lifecycle errors.

    Secret values must never be placed in exception messages.
    """

    def __init__(
        self,
        message: str,
        *,
        code: str = "SETTINGS_CREDENTIAL_ERROR",
    ) -> None:
        self.code = code

        super().__init__(message)


class SettingsCredentialNotFoundError(SettingsCredentialError):
    """Raised when credential metadata or its reference is unavailable."""

    def __init__(
        self,
        resource_id: str,
    ) -> None:
        self.resource_id = resource_id

        super().__init__(
            (
                "Credential metadata was not found for "
                f"resource '{resource_id}'."
            ),
            code="SETTINGS_CREDENTIAL_NOT_FOUND",
        )
