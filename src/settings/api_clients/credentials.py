"""
Credential generation and verification for OSHA API clients.

Credential format:

    osha_<public-id>_<secret>

Example structure:

    osha_5f8c1d7a2b3e4a91_<random-secret>

Security design:

1. The complete credential is generated server-side.

2. The public identifier is safe to use for database lookup.

3. PostgreSQL stores only:
       secret_prefix
       secret_hash
       fingerprint
       lifecycle metadata

4. The raw credential is returned only once by an explicit
   create or rotate operation.

5. Verification uses constant-time comparison.

6. Raw credentials must never be placed in:
       logs
       audit payloads
       exception messages
       traces
       metrics labels

This implementation uses HMAC-SHA256 with a server-side
pepper for credential verification.

The pepper must come from protected deployment configuration,
for example:

    Azure Key Vault
    AWS Secrets Manager
    Google Cloud Secret Manager
    HashiCorp Vault

It must not be hard-coded into this source file.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from uuid import UUID
from uuid import uuid4

from ..exceptions import SettingsCredentialError
from ..exceptions import SettingsValidationError


# ============================================================
# Constants
# ============================================================

CREDENTIAL_PREFIX = "osha"

#
# 32 random bytes = 256 bits of entropy before base64url
# encoding. This is appropriate for a randomly generated
# bearer credential.
#
SECRET_BYTES = 32

#
# Public lookup identifier. 16 hex characters = 64 bits.
# This is not secret. Its purpose is fast credential lookup.
#
PUBLIC_ID_BYTES = 8

#
# SHA-256 digest represented as lowercase hexadecimal.
#
HASH_HEX_LENGTH = 64


# ============================================================
# Credential Records
# ============================================================


@dataclass(frozen=True, slots=True)
class GeneratedApiCredential:
    """
    Newly generated credential.

    `value` is sensitive and must only exist transiently.

    `secret_hash` is safe for persistence as a one-way
    verifier when the server-side pepper remains protected.
    """

    credential_id: UUID

    value: str

    prefix: str

    secret_hash: str

    fingerprint: str

    created_at: datetime

    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class ParsedApiCredential:
    """
    Parsed API credential.

    public_id is non-secret.

    secret remains sensitive and must never be logged.
    """

    prefix: str

    public_id: str

    secret: str


# ============================================================
# Credential Manager
# ============================================================


class ApiCredentialManager:
    """
    Generate and verify OSHA API bearer credentials.

    Parameters
    ----------
    pepper:
        Server-side secret used as the HMAC key.

        Use a cryptographically random deployment secret of
        at least 32 bytes.

    prefix:
        Credential namespace. Defaults to "osha".
    """

    def __init__(
        self,
        *,
        pepper: bytes,
        prefix: str = CREDENTIAL_PREFIX,
    ) -> None:
        if not isinstance(
            pepper,
            bytes,
        ):
            raise TypeError(
                "API credential pepper must be bytes."
            )


        if len(pepper) < 32:
            raise ValueError(
                "API credential pepper must contain "
                "at least 32 bytes."
            )


        normalized_prefix = (
            prefix.strip().lower()
        )


        if not normalized_prefix:
            raise ValueError(
                "API credential prefix must not be empty."
            )


        if "_" in normalized_prefix:
            raise ValueError(
                "API credential prefix must not contain "
                "underscores."
            )


        self._pepper = pepper
        self._prefix = normalized_prefix


    # ========================================================
    # Generate
    # ========================================================

    def generate(
        self,
        *,
        lifetime_days: int | None,
    ) -> GeneratedApiCredential:
        """
        Generate a new API credential.

        lifetime_days=None creates a credential without an
        application-level expiration timestamp.

        Client policy should normally require expiration for
        reusable credentials.
        """

        if (
            lifetime_days is not None
            and (
                isinstance(
                    lifetime_days,
                    bool,
                )
                or not isinstance(
                    lifetime_days,
                    int,
                )
                or lifetime_days < 1
                or lifetime_days > 730
            )
        ):
            raise SettingsValidationError(
                field="credential_lifetime_days",
                message=(
                    "Credential lifetime must be between "
                    "1 and 730 days."
                ),
                code=(
                    "API_CREDENTIAL_LIFETIME_INVALID"
                ),
            )


        credential_id = uuid4()

        public_id = secrets.token_hex(
            PUBLIC_ID_BYTES
        )

        secret = secrets.token_urlsafe(
            SECRET_BYTES
        )


        prefix = (
            f"{self._prefix}_"
            f"{public_id}"
        )


        value = (
            f"{prefix}_"
            f"{secret}"
        )


        created_at = datetime.now(
            UTC
        )


        expires_at = None

        if lifetime_days is not None:
            expires_at = (
                created_at
                + timedelta(
                    days=lifetime_days
                )
            )


        secret_hash = self._hash_secret(
            public_id=public_id,
            secret=secret,
        )


        fingerprint = self._fingerprint(
            value
        )


        return GeneratedApiCredential(
            credential_id=credential_id,
            value=value,
            prefix=prefix,
            secret_hash=secret_hash,
            fingerprint=fingerprint,
            created_at=created_at,
            expires_at=expires_at,
        )


    # ========================================================
    # Parse
    # ========================================================

    def parse(
        self,
        value: str,
    ) -> ParsedApiCredential:
        """
        Parse an OSHA API credential.

        Invalid credentials receive a generic error. The
        exception message must not include the submitted value.
        """

        if not isinstance(
            value,
            str,
        ):
            raise SettingsCredentialError(
                "API credential format is invalid.",
                code=(
                    "API_CREDENTIAL_FORMAT_INVALID"
                ),
            )


        #
        # Credential has exactly three logical components:
        #
        #   osha
        #   public-id
        #   secret
        #
        parts = value.split(
            "_",
            2,
        )


        if len(parts) != 3:
            raise SettingsCredentialError(
                "API credential format is invalid.",
                code=(
                    "API_CREDENTIAL_FORMAT_INVALID"
                ),
            )


        prefix, public_id, secret = parts


        if not hmac.compare_digest(
            prefix,
            self._prefix,
        ):
            raise SettingsCredentialError(
                "API credential format is invalid.",
                code=(
                    "API_CREDENTIAL_FORMAT_INVALID"
                ),
            )


        if len(public_id) != (
            PUBLIC_ID_BYTES * 2
        ):
            raise SettingsCredentialError(
                "API credential format is invalid.",
                code=(
                    "API_CREDENTIAL_FORMAT_INVALID"
                ),
            )


        #
        # token_hex() produces lowercase hexadecimal.
        #
        try:
            bytes.fromhex(
                public_id
            )

        except ValueError as error:
            raise SettingsCredentialError(
                "API credential format is invalid.",
                code=(
                    "API_CREDENTIAL_FORMAT_INVALID"
                ),
            ) from error


        #
        # Keep a conservative lower bound. token_urlsafe(32)
        # normally produces substantially more characters.
        #
        if len(secret) < 32:
            raise SettingsCredentialError(
                "API credential format is invalid.",
                code=(
                    "API_CREDENTIAL_FORMAT_INVALID"
                ),
            )


        return ParsedApiCredential(
            prefix=(
                f"{self._prefix}_"
                f"{public_id}"
            ),
            public_id=public_id,
            secret=secret,
        )


    # ========================================================
    # Verify
    # ========================================================

    def verify(
        self,
        *,
        value: str,
        stored_hash: str,
    ) -> bool:
        """
        Verify a submitted credential against a stored HMAC
        verifier.

        Returns False for malformed credentials rather than
        leaking parsing details to authentication callers.
        """

        if (
            not isinstance(
                stored_hash,
                str,
            )
            or len(stored_hash)
            != HASH_HEX_LENGTH
        ):
            return False


        try:
            parsed = self.parse(
                value
            )

        except SettingsCredentialError:
            return False


        candidate_hash = (
            self._hash_secret(
                public_id=(
                    parsed.public_id
                ),
                secret=parsed.secret,
            )
        )


        return hmac.compare_digest(
            candidate_hash,
            stored_hash,
        )


    # ========================================================
    # Lifecycle
    # ========================================================

    @staticmethod
    def is_expired(
        expires_at: datetime | None,
        *,
        now: datetime | None = None,
    ) -> bool:
        """Return whether a credential is expired."""

        if expires_at is None:
            return False


        current = (
            now
            or datetime.now(
                UTC
            )
        )


        #
        # Defensive normalization for timezone-naive values.
        # Database timestamps should normally be timezone-aware.
        #
        if expires_at.tzinfo is None:
            expires_at = (
                expires_at.replace(
                    tzinfo=UTC
                )
            )


        if current.tzinfo is None:
            current = current.replace(
                tzinfo=UTC
            )


        return current >= expires_at


    @staticmethod
    def is_usable_state(
        state: str,
    ) -> bool:
        """
        Credential states accepted by authentication.

        Rotating credentials remain valid until their overlap
        deadline is evaluated separately.
        """

        return state in {
            "current",
            "expiring",
            "rotating",
        }


    @classmethod
    def is_usable(
        cls,
        *,
        state: str,
        expires_at: datetime | None,
        rotation_overlap_ends_at:
            datetime | None = None,
        now: datetime | None = None,
    ) -> bool:
        """
        Evaluate credential lifecycle usability.

        A rotating credential is usable only while the overlap
        deadline remains active.
        """

        current = (
            now
            or datetime.now(
                UTC
            )
        )


        if not cls.is_usable_state(
            state
        ):
            return False


        if cls.is_expired(
            expires_at,
            now=current,
        ):
            return False


        if (
            state == "rotating"
            and rotation_overlap_ends_at
            is not None
        ):
            overlap_end = (
                rotation_overlap_ends_at
            )


            if overlap_end.tzinfo is None:
                overlap_end = (
                    overlap_end.replace(
                        tzinfo=UTC
                    )
                )


            if current.tzinfo is None:
                current = (
                    current.replace(
                        tzinfo=UTC
                    )
                )


            if current >= overlap_end:
                return False


        return True


    # ========================================================
    # Internal Hashing
    # ========================================================

    def _hash_secret(
        self,
        *,
        public_id: str,
        secret: str,
    ) -> str:
        """
        Create the persistent one-way verifier.

        HMAC binds the verifier to:

            protected server pepper
            public lookup ID
            random credential secret

        The raw credential is not persisted.
        """

        message = (
            f"{public_id}:"
            f"{secret}"
        ).encode(
            "utf-8"
        )


        return hmac.new(
            self._pepper,
            message,
            hashlib.sha256,
        ).hexdigest()


    # ========================================================
    # Fingerprint
    # ========================================================

    @staticmethod
    def _fingerprint(
        value: str,
    ) -> str:
        """
        Produce non-secret credential fingerprint metadata.

        This is for operator identification and audit
        correlation, not authentication.
        """

        digest = hashlib.sha256(
            value.encode(
                "utf-8"
            )
        ).hexdigest()


        #
        # A shortened digest is enough for human-facing
        # fingerprint metadata. Do not use this for credential
        # authentication.
        #
        return (
            "sha256:"
            f"{digest[:24]}"
        )


# ============================================================
# Environment Pepper Helper
# ============================================================


def credential_manager_from_environment(
    environment_value: str | None,
) -> ApiCredentialManager:
    """
    Construct the credential manager from an already-loaded
    deployment secret.

    The caller should obtain environment_value from the
    application's secret-aware configuration layer.

    Do not call os.getenv() throughout the authentication
    codebase. Centralize configuration loading.
    """

    if environment_value is None:
        raise RuntimeError(
            "API credential pepper is not configured."
        )


    value = environment_value.strip()


    if not value:
        raise RuntimeError(
            "API credential pepper is empty."
        )


    #
    # This treats the configured secret as UTF-8 bytes.
    # A deployment may instead choose base64-decoded random
    # bytes in its configuration layer.
    #
    pepper = value.encode(
        "utf-8"
    )


    try:
        return ApiCredentialManager(
            pepper=pepper
        )

    except ValueError as error:
        raise RuntimeError(
            "API credential pepper does not meet the "
            "minimum security requirement."
        ) from error
