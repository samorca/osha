"""
Webhook signing primitives for OSHA.

Signing algorithm:

    HMAC-SHA256

Signature input:

    <timestamp>.<raw-request-body>

Example headers:

    X-OSHA-Event-ID
    X-OSHA-Delivery-ID
    X-OSHA-Timestamp
    X-OSHA-Signature

Example signature header:

    X-OSHA-Signature: v1=<hex-digest>

Security boundaries:

- Signing secrets are generated server-side.
- Raw signing secrets are returned only once on creation or
  explicit rotation.
- Raw signing secrets must not be persisted in PostgreSQL.
- Outbound delivery workers resolve signing secrets from a
  protected secret store only when needed.
- The exact serialized request bytes must be signed.
- Signing keys must never appear in logs, audit events,
  exceptions, metrics labels, or traces.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC
from datetime import datetime
from datetime import timedelta
from typing import Protocol
from uuid import UUID
from uuid import uuid4

from ..exceptions import SettingsCredentialError
from ..exceptions import SettingsOperationNotAllowedError
from ..exceptions import SettingsValidationError


# ============================================================
# Constants
# ============================================================

SIGNING_ALGORITHM = "hmac-sha256"

SIGNATURE_VERSION = "v1"

SIGNING_SECRET_BYTES = 32

PUBLIC_ID_BYTES = 8

MAX_CLOCK_SKEW_SECONDS = 300


# ============================================================
# Generated Signing Secret
# ============================================================


@dataclass(frozen=True, slots=True)
class GeneratedWebhookSigningSecret:
    """
    Newly generated webhook signing credential.

    value
        Sensitive signing key returned once.

    reference_hint
        Non-secret public identifier that can participate in
        the protected secret-store path.

    fingerprint
        Non-secret operator-facing fingerprint.

    verifier_hash
        One-way metadata that may be persisted for diagnostics
        or secret-identity verification. It cannot be used to
        produce webhook HMAC signatures.
    """

    credential_id: UUID

    value: str

    reference_hint: str

    fingerprint: str

    verifier_hash: str

    created_at: datetime

    expires_at: datetime | None


# ============================================================
# Protected Secret Store Metadata
# ============================================================


@dataclass(frozen=True, slots=True)
class StoredWebhookSigningSecret:
    """
    Metadata returned after placing a signing secret in the
    protected credential store.

    `reference` is persisted by the database.

    `value` is deliberately absent.
    """

    reference: str

    version: str | None = None

    created_at: datetime | None = None

    updated_at: datetime | None = None


# ============================================================
# Protected Signing-Key Store
# ============================================================


class WebhookSigningSecretStore(
    Protocol
):
    """
    Protected signing-key store.

    Concrete implementations may use services such as:

    - Azure Key Vault
    - AWS Secrets Manager
    - Google Cloud Secret Manager
    - HashiCorp Vault

    The delivery worker is the component that should normally
    resolve secrets.
    """

    async def put(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        credential_id: UUID,
        value: str,
        actor_id: UUID,
    ) -> StoredWebhookSigningSecret:
        """Store a newly generated webhook signing key."""
        ...


    async def resolve_for_signing(
        self,
        *,
        tenant_id: UUID,
        reference: str,
    ) -> str:
        """
        Resolve the raw key for an authorized delivery worker.

        The returned value must remain in memory only for the
        minimum time required to sign the request.
        """
        ...


    async def revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """Revoke protected signing material."""
        ...


    async def delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        """Delete newly stored material during compensation."""
        ...


# ============================================================
# Fail-Closed Secret Store
# ============================================================


class UnconfiguredWebhookSigningSecretStore:
    """
    Fail closed until an approved protected store is wired.
    """

    async def put(
        self,
        *,
        tenant_id: UUID,
        webhook_id: UUID,
        credential_id: UUID,
        value: str,
        actor_id: UUID,
    ) -> StoredWebhookSigningSecret:
        del tenant_id
        del webhook_id
        del credential_id
        del value
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation=(
                "webhook.signing-secret.store"
            ),
            reason=(
                "No protected webhook signing-secret "
                "store is configured."
            ),
        )


    async def resolve_for_signing(
        self,
        *,
        tenant_id: UUID,
        reference: str,
    ) -> str:
        del tenant_id
        del reference

        raise SettingsOperationNotAllowedError(
            operation=(
                "webhook.signing-secret.resolve"
            ),
            reason=(
                "No protected webhook signing-secret "
                "store is configured."
            ),
        )


    async def revoke(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        del tenant_id
        del reference
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation=(
                "webhook.signing-secret.revoke"
            ),
            reason=(
                "No protected webhook signing-secret "
                "store is configured."
            ),
        )


    async def delete(
        self,
        *,
        tenant_id: UUID,
        reference: str,
        actor_id: UUID,
    ) -> None:
        del tenant_id
        del reference
        del actor_id

        raise SettingsOperationNotAllowedError(
            operation=(
                "webhook.signing-secret.delete"
            ),
            reason=(
                "No protected webhook signing-secret "
                "store is configured."
            ),
        )


# ============================================================
# Generated Signature
# ============================================================


@dataclass(frozen=True, slots=True)
class WebhookSignature:
    """Signature metadata attached to an outbound request."""

    algorithm: str

    version: str

    timestamp: int

    digest: str

    header_value: str


# ============================================================
# Signing Manager
# ============================================================


class WebhookSigningManager:
    """
    Generate webhook signing keys and HMAC request signatures.

    Secret generation and request signing are deliberately
    separate operations:

        generate_secret()
            used during webhook creation/rotation

        sign()
            used by the delivery worker
    """


    # ========================================================
    # Generate Signing Secret
    # ========================================================

    @staticmethod
    def generate_secret(
        *,
        lifetime_days: int | None = None,
    ) -> GeneratedWebhookSigningSecret:
        """
        Generate a cryptographically random webhook signing
        secret.

        32 random bytes provide 256 bits of entropy.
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
                field=(
                    "signing_secret_lifetime_days"
                ),
                message=(
                    "Signing-secret lifetime must be "
                    "between 1 and 730 days."
                ),
                code=(
                    "WEBHOOK_SIGNING_LIFETIME_INVALID"
                ),
            )


        credential_id = uuid4()

        public_id = secrets.token_hex(
            PUBLIC_ID_BYTES
        )

        secret = secrets.token_urlsafe(
            SIGNING_SECRET_BYTES
        )


        #
        # Raw signing value.
        #
        # This value is safe to show exactly once during
        # creation/rotation but must never be persisted in
        # PostgreSQL.
        #
        value = (
            f"whsec_{public_id}_{secret}"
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


        fingerprint = (
            WebhookSigningManager
            .fingerprint(
                value
            )
        )


        verifier_hash = (
            WebhookSigningManager
            .verifier_hash(
                value
            )
        )


        return GeneratedWebhookSigningSecret(
            credential_id=credential_id,
            value=value,
            reference_hint=(
                f"whsec_{public_id}"
            ),
            fingerprint=fingerprint,
            verifier_hash=verifier_hash,
            created_at=created_at,
            expires_at=expires_at,
        )


    # ========================================================
    # Sign Request
    # ========================================================

    @staticmethod
    def sign(
        *,
        body: bytes,
        secret: str,
        timestamp: int | None = None,
    ) -> WebhookSignature:
        """
        Sign the EXACT serialized request body.

        Signed bytes:

            <timestamp>.<body>

        The body must already be serialized. Do not parse and
        reserialize JSON between signing and transmission.
        """

        if not isinstance(
            body,
            bytes,
        ):
            raise TypeError(
                "Webhook body must be bytes."
            )


        WebhookSigningManager._validate_secret(
            secret
        )


        if timestamp is None:
            timestamp = int(
                datetime.now(
                    UTC
                ).timestamp()
            )


        if (
            isinstance(
                timestamp,
                bool,
            )
            or not isinstance(
                timestamp,
                int,
            )
            or timestamp <= 0
        ):
            raise SettingsValidationError(
                field="timestamp",
                message=(
                    "Webhook signing timestamp must "
                    "be a positive Unix timestamp."
                ),
                code=(
                    "WEBHOOK_TIMESTAMP_INVALID"
                ),
            )


        signed_payload = (
            str(timestamp).encode(
                "ascii"
            )
            + b"."
            + body
        )


        digest = hmac.new(
            secret.encode(
                "utf-8"
            ),
            signed_payload,
            hashlib.sha256,
        ).hexdigest()


        header_value = (
            f"{SIGNATURE_VERSION}="
            f"{digest}"
        )


        return WebhookSignature(
            algorithm=SIGNING_ALGORITHM,
            version=SIGNATURE_VERSION,
            timestamp=timestamp,
            digest=digest,
            header_value=header_value,
        )


    # ========================================================
    # Verify Signature
    # ========================================================

    @staticmethod
    def verify(
        *,
        body: bytes,
        secret: str,
        timestamp: int,
        signature_header: str,
        now: datetime | None = None,
        maximum_clock_skew_seconds: int = (
            MAX_CLOCK_SKEW_SECONDS
        ),
    ) -> bool:
        """
        Verify a webhook signature in constant time.

        Although OSHA primarily sends these webhooks, this
        helper is useful in integration tests and reference
        verification examples.
        """

        if not isinstance(
            body,
            bytes,
        ):
            return False


        if not isinstance(
            signature_header,
            str,
        ):
            return False


        if (
            isinstance(
                timestamp,
                bool,
            )
            or not isinstance(
                timestamp,
                int,
            )
            or timestamp <= 0
        ):
            return False


        if (
            maximum_clock_skew_seconds
            < 0
        ):
            return False


        try:
            WebhookSigningManager._validate_secret(
                secret
            )

        except SettingsCredentialError:
            return False


        current = (
            now
            or datetime.now(
                UTC
            )
        )


        if current.tzinfo is None:
            current = current.replace(
                tzinfo=UTC
            )


        current_timestamp = int(
            current.timestamp()
        )


        if abs(
            current_timestamp
            - timestamp
        ) > maximum_clock_skew_seconds:
            return False


        expected = WebhookSigningManager.sign(
            body=body,
            secret=secret,
            timestamp=timestamp,
        )


        return hmac.compare_digest(
            expected.header_value,
            signature_header,
        )


    # ========================================================
    # Fingerprint
    # ========================================================

    @staticmethod
    def fingerprint(
        secret: str,
    ) -> str:
        """
        Create operator-facing non-secret fingerprint
        metadata.

        This fingerprint is not used for request signing.
        """

        WebhookSigningManager._validate_secret(
            secret
        )


        digest = hashlib.sha256(
            secret.encode(
                "utf-8"
            )
        ).hexdigest()


        return (
            "sha256:"
            f"{digest[:24]}"
        )


    # ========================================================
    # Verifier Hash
    # ========================================================

    @staticmethod
    def verifier_hash(
        secret: str,
    ) -> str:
        """
        Create a one-way digest useful for confirming signing
        credential identity without exposing the secret.

        IMPORTANT:

        This digest cannot be used to sign outbound webhooks.
        The delivery worker must resolve the signing key from
        the protected secret store.
        """

        WebhookSigningManager._validate_secret(
            secret
        )


        return hashlib.sha256(
            secret.encode(
                "utf-8"
            )
        ).hexdigest()


    @staticmethod
    def verify_secret_identity(
        *,
        secret: str,
        expected_hash: str,
    ) -> bool:
        """
        Confirm that resolved secret material corresponds to
        the expected persisted verifier hash.
        """

        if (
            not isinstance(
                expected_hash,
                str,
            )
            or len(expected_hash) != 64
        ):
            return False


        try:
            candidate = (
                WebhookSigningManager
                .verifier_hash(
                    secret
                )
            )

        except SettingsCredentialError:
            return False


        return hmac.compare_digest(
            candidate,
            expected_hash,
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
        if expires_at is None:
            return False


        current = (
            now
            or datetime.now(
                UTC
            )
        )


        if current.tzinfo is None:
            current = current.replace(
                tzinfo=UTC
            )


        expiration = expires_at

        if expiration.tzinfo is None:
            expiration = expiration.replace(
                tzinfo=UTC
            )


        return current >= expiration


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
        Determine whether a signing credential may be used.

        current
        expiring
            usable until expiration

        rotating
            usable only until overlap deadline

        revoked / expired / missing
            unusable
        """

        if state not in {
            "current",
            "expiring",
            "rotating",
        }:
            return False


        current = (
            now
            or datetime.now(
                UTC
            )
        )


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
                current = current.replace(
                    tzinfo=UTC
                )


            if current >= overlap_end:
                return False


        return True


    # ========================================================
    # Secret Validation
    # ========================================================

    @staticmethod
    def _validate_secret(
        secret: str,
    ) -> None:
        """
        Validate secret shape without including the secret in
        error output.
        """

        if (
            not isinstance(
                secret,
                str,
            )
            or len(secret) < 32
            or len(secret) > 16_384
        ):
            raise SettingsCredentialError(
                "Webhook signing secret is invalid.",
                code=(
                    "WEBHOOK_SIGNING_SECRET_INVALID"
                ),
            )


# ============================================================
# Signing Headers
# ============================================================


def build_webhook_signature_headers(
    *,
    event_id: str,
    delivery_id: UUID,
    signature: WebhookSignature,
) -> dict[str, str]:
    """
    Build the standard OSHA webhook signature headers.

    No secret material is placed in these headers.
    """

    if not event_id:
        raise ValueError(
            "event_id must not be empty."
        )


    return {
        "X-OSHA-Event-ID":
            event_id,

        "X-OSHA-Delivery-ID":
            str(
                delivery_id
            ),

        "X-OSHA-Timestamp":
            str(
                signature.timestamp
            ),

        "X-OSHA-Signature":
            signature.header_value,

        "X-OSHA-Signature-Algorithm":
            signature.algorithm,
    }
